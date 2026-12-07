<?php

namespace Ashtra\LogLens\Http\Controllers;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\Gate;
use Illuminate\Validation\Rule;
use Illuminate\View\View;
use Ashtra\LogLens\Audit\AuditLog;
use Ashtra\LogLens\Index\EntryReader;
use Ashtra\LogLens\Issues\IssueStateStore;
use Ashtra\LogLens\Index\IndexManager;
use Ashtra\LogLens\Index\IndexMissing;
use Ashtra\LogLens\Index\LogIndex;
use Ashtra\LogLens\Index\Paginator;
use Ashtra\LogLens\Index\SecretFinder;
use Ashtra\LogLens\Index\Searcher;
use Ashtra\LogLens\LogFile;
use Ashtra\LogLens\LogFileRepository;
use Ashtra\LogLens\Secrets\SecretScanner;
use RuntimeException;
use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;

class LogLensController extends Controller
{
    /** Quick ranges are relative to the newest entry in the file (no server/browser clock mismatch). */
    private const SINCE = ['15m' => 900, '1h' => 3600, '6h' => 21600, '24h' => 86400, '7d' => 604800, '30d' => 2592000];

    /** Only these fixed templates are used, so config can never inject another URL scheme. */
    private const EDITORS = [
        'vscode' => 'vscode://file/{path}:{line}',
        'vscode-insiders' => 'vscode-insiders://file/{path}:{line}',
        'cursor' => 'cursor://file/{path}:{line}',
        'phpstorm' => 'phpstorm://open?file={path}&line={line}',
        'idea' => 'idea://open?file={path}&line={line}',
        'sublime' => 'subl://open?url=file://{path}&line={line}',
        'zed' => 'zed://file/{path}:{line}',
    ];

    private const RANGE_RULES = [
        'since' => ['sometimes', 'nullable', 'in:15m,1h,6h,24h,7d,30d'],
        'from' => ['sometimes', 'nullable', 'date'],
        'to' => ['sometimes', 'nullable', 'date'],
    ];

    public function __construct(
        private LogFileRepository $files,
        private IndexManager $indexes,
        private Config $config,
    ) {
    }

    public function page(Request $request): View
    {
        $this->audit('open_viewer', [], $request);

        return view('log-lens::app', [
            'perPage' => $this->perPage(),
            'perPageOptions' => $this->perPageOptions(),
            'canDownload' => $this->canDownload(),
            'canDelete' => $this->canDelete(),
            'searchMaxLength' => (int) $this->config->get('log-lens.search_max_length', 200),
            'canScanSecrets' => $this->canScanSecrets(),
            'editorUrl' => $editor = self::EDITORS[(string) $this->config->get('log-lens.editor')] ?? null,
            // The server path is only put in the page when editor links are turned on.
            'editorBase' => $editor === null ? '' : rtrim((string) ($this->config->get('log-lens.editor_base_path') ?: base_path()), '/\\'),
        ]);
    }

    public function files(): JsonResponse
    {
        $all = $this->files->all();
        $this->indexes->prune(array_keys($all));

        return response()->json([
            'files' => array_values(array_map(fn (LogFile $f) => $f->toArray(), $all)),
            'can_download' => $this->canDownload(),
            'can_delete' => $this->canDelete(),
            'can_scan_secrets' => $this->canScanSecrets(),
            'can_manage_issues' => $this->canManageIssues(),
        ]);
    }

    public function entries(Request $request, string $file): JsonResponse
    {
        $data = $request->validate([
            'page' => ['sometimes', 'integer', 'min:1', 'max:100000000'],
            'per_page' => ['sometimes', 'integer', 'min:1', 'max:'.$this->maxPerPage()],
            'level' => ['sometimes', 'nullable', Rule::in(LogIndex::LEVELS)],
            'order' => ['sometimes', Rule::in(['newest', 'oldest'])],
        ] + self::RANGE_RULES);

        $log = $this->findOrFail($file);

        return $this->guard(function () use ($request, $log, $data) {
            [$index, $status] = $this->refresh($log);
            if (! $status['complete']) {
                return $this->indexing($status);
            }
            if ((int) ($data['page'] ?? 1) === 1) {
                $this->audit('view_file', ['file' => $log->name] + $this->auditFilters($data), $request);
            }

            $range = $this->dateRange($index, $data);
            $paginator = new Paginator(app(EntryReader::class));

            return response()->json([
                'indexing' => false,
                'levels' => $this->levelCounts($index, $range),
                'range' => $range['info'],
                'file' => $log->toArray(),
            ] + $paginator->page(
                $index,
                $log->path,
                (int) ($data['page'] ?? 1),
                (int) ($data['per_page'] ?? $this->perPage()),
                $data['level'] ?? null,
                ($data['order'] ?? 'newest') === 'newest',
                $range['entries'],
            ));
        });
    }

    /** One entry with its whole text. $offset guards against the log changing since the list was loaded. */
    public function entry(Request $request, string $file, string $n): JsonResponse
    {
        $data = $request->validate([
            'offset' => ['required', 'integer', 'min:0'],
        ]);
        abort_if(strlen($n) > 12, 404);

        $log = $this->findOrFail($file);

        return $this->guard(function () use ($log, $n, $data) {
            [$index, $status] = $this->refresh($log);
            if (! $status['complete']) {
                return $this->indexing($status);
            }

            $number = (int) $n;
            if ($number >= $index->count()) {
                return response()->json(['message' => 'This entry no longer exists. Reload the page.'], 404);
            }
            if ($index->record($number)[0] !== (int) $data['offset']) {
                return response()->json(['message' => 'The log file changed. Reload the page.'], 409);
            }

            $this->audit('open_entry', ['file' => $log->name, 'entry' => $number], request());

            return response()->json(app(EntryReader::class)->full($index, $log->path, $number));
        });
    }

    public function search(Request $request, string $file): JsonResponse
    {
        $data = $request->validate([
            'q' => ['required', 'string', 'max:'.(int) $this->config->get('log-lens.search_max_length', 200)],
            'level' => ['sometimes', 'nullable', Rule::in(LogIndex::LEVELS)],
            'cursor' => ['sometimes', 'nullable', 'integer', 'min:0'],
            'limit' => ['sometimes', 'integer', 'min:1', 'max:'.$this->maxPerPage()],
            'skip' => ['sometimes', 'integer', 'min:0'],
        ] + self::RANGE_RULES);

        $log = $this->findOrFail($file);

        return $this->guard(function () use ($request, $log, $data) {
            [$index, $status] = $this->refresh($log);
            if (! $status['complete']) {
                return $this->indexing($status);
            }
            if (! isset($data['cursor'])) {
                $this->audit('search', ['file' => $log->name, 'q' => $data['q']] + $this->auditFilters($data), $request);
            }
            $this->buildSkipIndex($index);

            $range = $this->dateRange($index, $data);
            $searcher = new Searcher(
                app(EntryReader::class),
                (int) $this->config->get('log-lens.chunk_size', 4194304),
                app(SecretScanner::class),
            );

            return $this->sized(response()->json(['indexing' => false, 'range' => $range['info']] + $searcher->search(
                $index,
                $log->path,
                $data['q'],
                $data['level'] ?? null,
                isset($data['cursor']) ? (int) $data['cursor'] : null,
                (int) ($data['limit'] ?? $this->perPage()),
                (float) $this->config->get('log-lens.search_time_budget', 1.5),
                $range['bytes'],
                (int) ($data['skip'] ?? 0),
            )));
        });
    }

    /** Matches per level for the whole file (or time range), for the level chips during a search. Resumable. */
    public function searchCount(Request $request, string $file): JsonResponse
    {
        $data = $request->validate([
            'q' => ['required', 'string', 'max:'.(int) $this->config->get('log-lens.search_max_length', 200)],
            'cursor' => ['sometimes', 'nullable', 'integer', 'min:0'],
        ] + self::RANGE_RULES);

        $log = $this->findOrFail($file);

        return $this->guard(function () use ($log, $data) {
            [$index, $status] = $this->refresh($log);
            if (! $status['complete']) {
                return $this->indexing($status);
            }
            $this->buildSkipIndex($index);

            $range = $this->dateRange($index, $data);
            $searcher = new Searcher(
                app(EntryReader::class),
                (int) $this->config->get('log-lens.chunk_size', 4194304),
                app(SecretScanner::class),
            );

            return $this->sized(response()->json(['indexing' => false] + $searcher->count(
                $index,
                $log->path,
                $data['q'],
                isset($data['cursor']) ? (int) $data['cursor'] : null,
                (float) $this->config->get('log-lens.search_time_budget', 1.5),
                $range['bytes'],
            )));
        });
    }

    /** Entries that contain secrets, newest first, resumable with a cursor. */
    public function secrets(Request $request, string $file): JsonResponse
    {
        abort_unless($this->canScanSecrets(), 404);
        $data = $request->validate([
            'cursor' => ['sometimes', 'nullable', 'integer', 'min:0'],
            'limit' => ['sometimes', 'integer', 'min:1', 'max:'.$this->maxPerPage()],
        ] + self::RANGE_RULES);

        $log = $this->findOrFail($file);

        return $this->guard(function () use ($request, $log, $data) {
            [$index, $status] = $this->refresh($log);
            if (! $status['complete']) {
                return $this->indexing($status);
            }
            if (! isset($data['cursor'])) {
                $this->audit('secrets_scan', ['file' => $log->name] + $this->auditFilters($data), $request);
            }

            $range = $this->dateRange($index, $data);
            $finder = new SecretFinder(
                app(EntryReader::class),
                app(SecretScanner::class),
                (int) $this->config->get('log-lens.chunk_size', 4194304),
            );

            return response()->json(['indexing' => false, 'range' => $range['info']] + $finder->scan(
                $index,
                $log->path,
                isset($data['cursor']) ? (int) $data['cursor'] : null,
                (int) ($data['limit'] ?? $this->perPage()),
                (float) $this->config->get('log-lens.search_time_budget', 1.5),
                $range['bytes'],
            ));
        });
    }

    /** Top issues: grouped warnings and errors, most frequent (or most recent) first. */
    public function issues(Request $request, string $file): JsonResponse
    {
        $data = $request->validate([
            'sort' => ['sometimes', Rule::in(['count', 'recent'])],
            'level' => ['sometimes', 'nullable', Rule::in(LogIndex::LEVELS)],
            // active = open + regressed (the default)
            'status' => ['sometimes', Rule::in(['active', 'resolved', 'ignored', 'all'])],
        ] + self::RANGE_RULES);

        $log = $this->findOrFail($file);

        return $this->guard(function () use ($log, $data) {
            [$index, $status] = $this->refresh($log);
            if (! $status['complete']) {
                return $this->indexing($status);
            }

            $saved = $index->issues();
            $range = $this->dateRange($index, $data);
            $from = $range['info']['from'] ?? null;
            $to = $range['info']['to'] ?? null;
            $levelCode = isset($data['level']) ? LogIndex::levelCode($data['level']) : null;
            $wanted = $data['status'] ?? 'active';
            $states = app(IssueStateStore::class)->all();
            $trendDays = $this->trendDays($index);
            $statusCounts = ['active' => 0, 'resolved' => 0, 'ignored' => 0];

            $groups = [];
            foreach ($saved['groups'] ?? [] as $key => $g) {
                $key = (string) $key;
                $issueStatus = IssueStateStore::statusOf($states[$key] ?? null, $g['last_time'] ?? null);
                $bucket = in_array($issueStatus, ['open', 'regressed'], true) ? 'active' : $issueStatus;
                // A time range keeps groups seen inside it; counts stay for the whole file.
                if (($from !== null && ($g['last_time'] ?? '') < $from) || ($to !== null && ($g['first_time'] ?? '') > $to)) {
                    continue;
                }
                if ($levelCode !== null && $g['level'] !== $levelCode) {
                    continue;
                }
                $statusCounts[$bucket]++;
                if ($wanted !== 'all' && $wanted !== $bucket) {
                    continue;
                }
                $trend = array_map(fn ($day) => (int) ($g['days'][$day] ?? 0), $trendDays);
                $today = $trend[6] ?? 0;
                $yesterday = $trend[5] ?? 0;
                $groups[] = [
                    'key' => $key,
                    'status' => $issueStatus,
                    'status_by' => $states[$key]['by'] ?? null,
                    'trend' => $trend,
                    // Percent change of the newest day vs the day before; null when there is nothing to compare.
                    'change' => $yesterday > 0 ? (int) round(($today - $yesterday) / $yesterday * 100) : null,
                    'title' => $g['title'],
                    'level' => LogIndex::LEVELS[$g['level']] ?? 'unknown',
                    'exception' => $g['exception'],
                    'file' => $g['file'],
                    'line' => $g['line'],
                    'count' => $g['count'],
                    'first_time' => $g['first_time'],
                    'last_time' => $g['last_time'] ?? null,
                    'sample' => $g['sample'] ?? '',
                    'query' => $this->issueQuery($g),
                ];
            }

            $sort = $data['sort'] ?? 'count';
            usort($groups, fn ($a, $b) => $sort === 'recent'
                ? [$b['last_time'], $b['count']] <=> [$a['last_time'], $a['count']]
                : [$b['count'], $b['last_time']] <=> [$a['count'], $a['last_time']]);

            $since = (int) ($saved['since_offset'] ?? ($saved === null ? $index->indexedSize() : 0));

            return response()->json([
                'indexing' => false,
                'groups' => array_slice($groups, 0, 100),
                'total_groups' => count($groups),
                'status_counts' => $statusCounts,
                'trend_days' => $trendDays,
                'other' => (int) ($saved['other'] ?? 0),
                // Counting started later than the file start (index rebuilt, or crash between writes).
                'since_time' => $since > 0 && $index->count() > 0 ? $index->entryTime($index->entryContaining(min($since, $index->indexedSize() - 1))) : null,
                'range' => $range['info'],
            ]);
        });
    }

    /** Mark an issue group open, resolved or ignored (shared by everyone, survives log rotation). */
    public function issueStatus(Request $request, string $file, string $key): JsonResponse
    {
        abort_unless($this->canManageIssues(), 403);
        $data = $request->validate(['status' => ['required', Rule::in(IssueStateStore::STATUSES)]]);
        $log = $this->findOrFail($file);

        return $this->guard(function () use ($request, $log, $key, $data) {
            [$index, $status] = $this->refresh($log);
            if (! $status['complete']) {
                return $this->indexing($status);
            }
            $group = $index->issues()['groups'][$key] ?? null;
            abort_if($group === null, 404);

            $user = $request->user();
            $by = $user === null ? null : (string) (is_string($user->name ?? null) ? $user->name : $user->getAuthIdentifier());
            app(IssueStateStore::class)->set($key, $data['status'], $group['last_time'] ?? null, $by);
            $this->audit('issue_status', ['file' => $log->name, 'issue' => $group['title'], 'status' => $data['status']], $request);

            return response()->json(['key' => $key, 'status' => $data['status']]);
        });
    }

    /** The most recent entries of one issue group. */
    public function issue(string $file, string $key): JsonResponse
    {
        $log = $this->findOrFail($file);

        return $this->guard(function () use ($log, $key) {
            [$index, $status] = $this->refresh($log);
            if (! $status['complete']) {
                return $this->indexing($status);
            }

            $group = $index->issues()['groups'][$key] ?? null;
            abort_if($group === null, 404);

            $numbers = array_values(array_filter(array_reverse($group['recent']), fn ($n) => is_int($n) && $n < $index->count()));

            return response()->json([
                'indexing' => false,
                'title' => $group['title'],
                'count' => $group['count'],
                'query' => $this->issueQuery($group),
                'entries' => app(EntryReader::class)->read($index, $log->path, $numbers),
            ]);
        });
    }

    /**
     * Entries per time bucket for the chart. Each bucket edge is a binary search on
     * entry times and level lists, so this never reads the log text.
     */
    public function timeline(Request $request, string $file): JsonResponse
    {
        $data = $request->validate([
            'buckets' => ['sometimes', 'integer', 'min:10', 'max:200'],
        ] + self::RANGE_RULES);

        $log = $this->findOrFail($file);

        return $this->guard(function () use ($log, $data) {
            [$index, $status] = $this->refresh($log);
            if (! $status['complete']) {
                return $this->indexing($status);
            }

            $range = $this->dateRange($index, $data);
            // No range chosen: the chart shows the last N days before the newest entry (config).
            $default = $range['entries'] === null && isset(self::SINCE[(string) $this->config->get('log-lens.timeline_range')]);
            if ($default) {
                $range = $this->dateRange($index, ['since' => (string) $this->config->get('log-lens.timeline_range')]);
            }
            // Edges of the whole file, so the chart knows where scrolling through time stops.
            $fileEdges = [
                'earliest' => $this->firstTime($index, 0, $index->count()),
                'latest' => $index->count() > 0 ? $index->entryTime($index->count() - 1) : null,
            ];
            [$a, $b] = $range['entries'] ?? [0, $index->count()];
            $first = $range['info']['from'] ?? $this->firstTime($index, $a, $b);
            // A file younger than the default span starts at its first entry, not days before it.
            if ($default && $fileEdges['earliest'] !== null && $first !== null && $first < $fileEdges['earliest']) {
                $first = $fileEdges['earliest'];
            }
            $last = $range['info']['to'] ?? ($b > $a ? $index->entryTime($b - 1) : null);

            if ($first === null || $last === null || $b <= $a) {
                return response()->json(['indexing' => false, 'width' => 0, 'buckets' => [], 'range' => $range['info'],
                    'from' => $first, 'to' => $last, 'total' => 0, 'default_range' => $default] + $fileEdges);
            }

            $fromTs = (int) strtotime($first.' UTC');
            $toTs = max($fromTs, (int) strtotime($last.' UTC'));
            $width = $this->bucketWidth($toTs - $fromTs + 1, (int) ($data['buckets'] ?? 60));
            $start = intdiv($fromTs, $width) * $width;

            $levels = array_values(array_filter(LogIndex::LEVELS, fn ($l) => $index->count($l) > 0));
            $edges = [];
            for ($t = $start; $t <= $toTs + $width; $t += $width) {
                $n = min($b, max($a, $index->firstEntryFrom(gmdate('Y-m-d H:i:s', $t))));
                $ranks = [];
                foreach ($levels as $l) {
                    $ranks[$l] = $index->levelRank($l, $n);
                }
                $edges[] = [$t, $n, $ranks];
                if ($t > $toTs) {
                    break;
                }
            }

            $buckets = [];
            for ($k = 0; $k + 1 < count($edges); $k++) {
                $counts = [];
                foreach ($levels as $l) {
                    $c = $edges[$k + 1][2][$l] - $edges[$k][2][$l];
                    if ($c > 0) {
                        $counts[$l] = $c;
                    }
                }
                $buckets[] = [
                    'start' => gmdate('Y-m-d H:i:s', $edges[$k][0]),
                    'end' => gmdate('Y-m-d H:i:s', $edges[$k + 1][0] - 1),
                    'total' => $edges[$k + 1][1] - $edges[$k][1],
                    'levels' => (object) $counts,
                ];
            }

            return response()->json(['indexing' => false, 'width' => $width, 'buckets' => $buckets, 'range' => $range['info'],
                // What the chart covers, for its caption.
                'from' => $first, 'to' => $last, 'total' => $b - $a, 'default_range' => $default,
                'default_span' => $default ? (string) $this->config->get('log-lens.timeline_range') : null] + $fileEdges);
        });
    }

    public function download(Request $request, string $file): BinaryFileResponse
    {
        abort_unless($this->canDownload(), 403);
        $log = $this->findOrFail($file);
        $this->audit('download', ['file' => $log->name, 'bytes' => $log->size], $request);

        return response()->download($log->path, basename($log->name), [
            'Content-Type' => 'text/plain; charset=utf-8',
        ]);
    }

    public function destroy(Request $request, string $file): JsonResponse
    {
        abort_unless($this->canDelete(), 403);
        $log = $this->findOrFail($file);

        // The audit trail must not be removable through the tool it audits.
        $auditPath = realpath(app(AuditLog::class)->path());
        if ($auditPath !== false && $auditPath === $log->path) {
            return response()->json(['message' => 'The audit log cannot be deleted here.'], 403);
        }

        $this->indexes->forget($log);
        if (! @unlink($log->path)) {
            return response()->json(['message' => 'Could not delete the file.'], 500);
        }
        $this->audit('delete', ['file' => $log->name, 'bytes' => $log->size], $request);

        return response()->json(['deleted' => true]);
    }

    private function audit(string $action, array $context, ?Request $request): void
    {
        app(AuditLog::class)->record($action, $context, $request);
    }

    /** Filters worth recording with an action (only the ones that are set). */
    private function auditFilters(array $data): array
    {
        return array_filter([
            'level' => $data['level'] ?? null,
            'since' => $data['since'] ?? null,
            'from' => $data['from'] ?? null,
            'to' => $data['to'] ?? null,
        ], fn ($v) => $v !== null && $v !== '');
    }

    /**
     * Turns since/from/to into entry numbers [a, b) and byte offsets [lo, hi).
     * Times are compared as written in the log ("Y-m-d H:i:s"), so time zones never shift results.
     *
     * @return array{entries: ?array, bytes: ?array, info: ?array}
     */
    private function dateRange(LogIndex $index, array $data): array
    {
        $from = null;
        $to = null;

        if (! empty($data['since'])) {
            $latest = $index->count() > 0 ? $index->entryTime($index->count() - 1) : null;
            if ($latest !== null) {
                $from = gmdate('Y-m-d H:i:s', strtotime($latest.' UTC') - self::SINCE[$data['since']]);
            }
        } else {
            $from = empty($data['from']) ? null : $this->normalizeTime($data['from'], false);
            $to = empty($data['to']) ? null : $this->normalizeTime($data['to'], true);
        }

        if ($from === null && $to === null) {
            return ['entries' => null, 'bytes' => null, 'info' => null];
        }

        $a = $from === null ? 0 : $index->firstEntryFrom($from);
        $b = $to === null ? $index->count() : max($a, $index->firstEntryFrom($to, true));

        return [
            'entries' => [$a, $b],
            'bytes' => [$index->offsetOf($a), $index->offsetOf($b)],
            'info' => ['from' => $from, 'to' => $to, 'entries' => $b - $a],
        ];
    }

    /** "2026-11-17T10:15" -> "2026-11-17 10:15:00" (or ":59" for an end time without seconds). */
    private function normalizeTime(string $value, bool $end): string
    {
        $value = trim(str_replace('T', ' ', $value));
        $ts = strtotime($value.' UTC');
        $hasSeconds = preg_match('/\d{1,2}:\d{2}:\d{2}/', $value) === 1;
        $hasTime = preg_match('/\d{1,2}:\d{2}/', $value) === 1;
        if ($end && ! $hasTime) {
            $ts += 86399; // a date alone means the whole day
        } elseif ($end && ! $hasSeconds) {
            $ts += 59;
        }

        return gmdate('Y-m-d H:i:s', $ts);
    }

    /** @return array<string, int> */
    private function levelCounts(LogIndex $index, array $range): array
    {
        if ($range['entries'] === null) {
            return $index->levelCounts();
        }

        [$a, $b] = $range['entries'];
        $out = [];
        foreach (LogIndex::LEVELS as $level) {
            $out[$level] = $index->count($level) === 0 ? 0 : $index->levelRank($level, $b) - $index->levelRank($level, $a);
        }

        return $out;
    }

    /** First entry with a time in [a, b) (entry 0 can be text without a header). */
    private function firstTime(LogIndex $index, int $a, int $b): ?string
    {
        for ($n = $a; $n < min($b, $a + 5); $n++) {
            if (($t = $index->entryTime($n)) !== null) {
                return $t;
            }
        }

        return null;
    }

    /** The 7 calendar days (log time) ending with the newest entry's day. */
    private function trendDays(LogIndex $index): array
    {
        $latest = $index->count() > 0 ? $index->entryTime($index->count() - 1) : null;
        $end = $latest === null ? time() : (int) strtotime(substr($latest, 0, 10).' UTC');
        $days = [];
        for ($k = 6; $k >= 0; $k--) {
            $days[] = gmdate('Y-m-d', $end - $k * 86400);
        }

        return $days;
    }

    /** A readable bucket size (1m, 5m, 15m, 1h, ...) giving at most about $target buckets. */
    private function bucketWidth(int $span, int $target): int
    {
        foreach ([1, 5, 10, 30, 60, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800, 2592000] as $w) {
            if (intdiv($span + $w - 1, $w) <= $target) {
                return $w;
            }
        }

        return (int) ceil($span / $target / 86400) * 86400;
    }

    /** Text to search for every occurrence of an issue (all of them, not just the recent ones). */
    private function issueQuery(array $group): string
    {
        if (! empty($group['file']) && ! empty($group['line'])) {
            return basename(str_replace('\\', '/', (string) $group['file'])).':'.$group['line'];
        }

        // Longest literal part of the normalized message. Partial words next to a
        // placeholder ("s)" from "(#s)") are dropped; a shorter piece still matches every entry.
        $parts = preg_split('/#|\*|"…"|\'…\'|\[REDACTED:[a-z-]+\]/u', (string) $group['title']) ?: [];
        $last = count($parts) - 1;
        foreach ($parts as $i => $part) {
            if ($i > 0 && ($space = strpos($part, ' ')) !== false) {
                $part = substr($part, $space + 1);
            }
            if ($i < $last && ($space = strrpos($part, ' ')) !== false) {
                $part = substr($part, 0, $space);
            }
            $parts[$i] = trim($part);
        }
        usort($parts, fn ($x, $y) => strlen($y) <=> strlen($x));

        return mb_substr($parts[0] !== '' ? $parts[0] : (string) $group['title'], 0, 200);
    }

    /**
     * Builds a little more of the skip index on each search, within its own time budget.
     * Runs after the response is sent (PHP-FPM), so the viewer never waits for it.
     */
    private function buildSkipIndex(LogIndex $index): void
    {
        if (! $this->config->get('log-lens.skip_index.enabled', true)) {
            return;
        }
        $budget = (float) $this->config->get('log-lens.skip_index.time_budget', 1.0);
        app()->terminating(static function () use ($index, $budget) {
            try {
                $index->buildBlocks($budget);
            } catch (\Throwable $e) {
                report($e); // a failed build only means slower searches; the response is already out
            }
        });
    }

    /**
     * A known length lets the browser finish reading as soon as the body arrives, even on
     * servers without fastcgi_finish_request() (php artisan serve, mod_php), so work in
     * terminating callbacks (the skip index) never delays the viewer.
     */
    private function sized(JsonResponse $response): JsonResponse
    {
        $response->headers->set('Content-Length', (string) strlen((string) $response->getContent()));

        return $response;
    }

    private function findOrFail(string $id): LogFile
    {
        $file = $this->files->find($id);
        abort_if($file === null, 404);

        return $file;
    }

    /** @return array{0: LogIndex, 1: array{complete: bool, progress: float}} */
    private function refresh(LogFile $file): array
    {
        $index = $this->indexes->for($file);
        $status = $index->refresh((float) $this->config->get('log-lens.index_time_budget', 2.0));

        return [$index, $status];
    }

    private function indexing(array $status): JsonResponse
    {
        return response()->json([
            'indexing' => true,
            'progress' => round($status['progress'], 4),
        ], 202);
    }

    /** Index errors become a clean JSON message, never a stack trace with paths. */
    private function guard(callable $fn): JsonResponse
    {
        try {
            return $fn();
        } catch (HttpExceptionInterface $e) {
            throw $e; // abort(404) etc. keep their status (they extend RuntimeException too)
        } catch (IndexMissing $e) {
            return $this->indexing(['progress' => 0.0]); // the page asks again by itself
        } catch (RuntimeException $e) {
            report($e);

            return response()->json(['message' => $e->getMessage()], 409);
        }
    }

    private function perPage(): int
    {
        return max(1, min((int) $this->config->get('log-lens.per_page', 50), $this->maxPerPage()));
    }

    /** @return int[] valid page sizes for the picker, sorted, always including the default */
    private function perPageOptions(): array
    {
        $raw = $this->config->get('log-lens.per_page_options', [25, 50, 100, 200]);
        $values = is_string($raw) ? explode(',', $raw) : (array) $raw;

        $options = [$this->perPage()];
        foreach ($values as $value) {
            $value = is_string($value) ? trim($value) : $value;
            if (is_int($value) || (is_string($value) && ctype_digit($value))) {
                $n = (int) $value;
                if ($n >= 1 && $n <= $this->maxPerPage()) {
                    $options[] = $n;
                }
            }
        }
        $options = array_values(array_unique($options));
        sort($options);

        return $options;
    }

    private function maxPerPage(): int
    {
        return max(1, (int) $this->config->get('log-lens.max_per_page', 200));
    }

    private function canDownload(): bool
    {
        return (bool) $this->config->get('log-lens.allow_download') && Gate::allows('downloadLogLens');
    }

    private function canManageIssues(): bool
    {
        return Gate::allows('manageLogLensIssues');
    }

    private function canScanSecrets(): bool
    {
        return (bool) $this->config->get('log-lens.secrets.scan', false);
    }

    private function canDelete(): bool
    {
        return (bool) $this->config->get('log-lens.allow_delete') && Gate::allows('deleteLogLens');
    }
}
