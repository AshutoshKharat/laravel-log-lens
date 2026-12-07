<?php

namespace Ashtra\LogLens\Alerts;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Mail;
use Ashtra\LogLens\Audit\AuditLog;
use Ashtra\LogLens\Index\IndexManager;
use Ashtra\LogLens\Index\LogIndex;
use Ashtra\LogLens\Issues\IssueStateStore;
use Ashtra\LogLens\LogFile;
use Ashtra\LogLens\LogFileRepository;
use Throwable;

/**
 * Sends alerts for: new issues, resolved issues that came back (regressed), and
 * error spikes. Runs from the scheduler after indexing.
 *
 * - The first run for a file only records what exists (no flood of old issues).
 * - Each issue is announced once; a regression once per "resolved" mark.
 * - Spikes compare the last window with the 4 windows before it, in log time
 *   (newest entry), with a cooldown so a long incident sends one message.
 * - Text comes from the index, which is built from masked text: no secrets or
 *   personal data in alerts. Only https webhooks are called.
 */
final class AlertService
{
    private const MAX_KNOWN = 10000;

    public function __construct(
        private LogFileRepository $files,
        private IndexManager $indexes,
        private IssueStateStore $states,
        private AuditLog $audit,
        private Config $config,
    ) {
    }

    /** @return int number of alerts sent */
    public function run(): int
    {
        $state = $this->loadState();
        $issueStates = $this->states->all();
        $minLevel = LogIndex::levelCode((string) $this->config->get('log-lens.alerts.min_level', 'error'));
        $sent = 0;

        foreach ($this->files->all() as $file) {
            $index = $this->indexes->for($file);
            $index->refresh(5.0);
            $issues = $index->issues();
            if ($issues === null || $index->count() === 0) {
                continue;
            }

            $s = $state[$file->id] ?? null;
            $first = $s === null;
            $s ??= ['known' => [], 'regressed' => [], 'spike_at' => null];

            $new = [];
            $regressed = [];
            foreach ($issues['groups'] as $key => $g) {
                $key = (string) $key;
                if (! isset($s['known'][$key])) {
                    $s['known'][$key] = 1;
                    if (! $first && $g['level'] >= $minLevel) {
                        $new[$key] = $g;
                    }
                }
                $st = $issueStates[$key] ?? null;
                if ($st !== null && IssueStateStore::statusOf($st, $g['last_time'] ?? null) === 'regressed'
                    && ($s['regressed'][$key] ?? null) !== $st['at']) {
                    $s['regressed'][$key] = $st['at'];
                    if (! $first) {
                        $regressed[$key] = $g;
                    }
                }
            }
            if (count($s['known']) > self::MAX_KNOWN) {
                $s['known'] = array_slice($s['known'], -self::MAX_KNOWN, null, true);
            }

            if ($new !== []) {
                $sent += $this->send('new_issue', $file, 'New issue'.(count($new) > 1 ? 's' : ''), $new);
            }
            if ($regressed !== []) {
                $sent += $this->send('regressed', $file, 'Regressed (resolved, but seen again)', $regressed);
            }
            if (! $first && ($spike = $this->spike($index, $minLevel, $s['spike_at'])) !== null) {
                $s['spike_at'] = $spike['at'];
                $sent += $this->sendSpike($file, $spike);
            }

            $state[$file->id] = $s;
        }

        $this->saveState($state);

        return $sent;
    }

    /** Errors in the last window vs. the average of the 4 windows before it (log time). */
    private function spike(LogIndex $index, int $minLevel, ?int $lastSpikeAt): ?array
    {
        $cfg = (array) $this->config->get('log-lens.alerts.spike', []);
        $window = max(1, (int) ($cfg['window_minutes'] ?? 15)) * 60;
        $factor = max(1.0, (float) ($cfg['factor'] ?? 3));
        $minCount = max(1, (int) ($cfg['min_count'] ?? 20));
        $cooldown = max(0, (int) $this->config->get('log-lens.alerts.cooldown_minutes', 60)) * 60;

        $newest = $index->entryTime($index->count() - 1);
        if ($newest === null) {
            return null;
        }
        $now = (int) strtotime($newest.' UTC');
        if ($lastSpikeAt !== null && $now - $lastSpikeAt < $cooldown) {
            return null;
        }

        $levels = array_slice(LogIndex::LEVELS, $minLevel);
        $countSince = function (int $ts) use ($index, $levels): int {
            $n = $index->firstEntryFrom(gmdate('Y-m-d H:i:s', $ts), true);
            $total = 0;
            foreach ($levels as $level) {
                if ($index->count($level) > 0) {
                    $total += $index->count($level) - $index->levelRank($level, $n);
                }
            }

            return $total;
        };

        $current = $countSince($now - $window);
        $before = $countSince($now - 5 * $window) - $current;
        $usual = $before / 4;

        if ($current < $minCount || $current < $factor * max(1.0, $usual)) {
            return null;
        }

        return ['at' => $now, 'count' => $current, 'usual' => $usual, 'minutes' => intdiv($window, 60), 'from' => gmdate('Y-m-d H:i:s', $now - $window), 'to' => $newest];
    }

    private function send(string $event, LogFile $file, string $title, array $groups): int
    {
        $limit = max(1, (int) $this->config->get('log-lens.alerts.max_issues_per_message', 10));
        $items = [];
        $lines = ["[Log Lens] {$title} in {$file->name}".$this->appSuffix()];
        foreach (array_slice($groups, 0, $limit, true) as $key => $g) {
            $link = $this->link($file, ['v' => 'issues', 'i' => $key]);
            $level = strtoupper(LogIndex::LEVELS[$g['level']] ?? 'error');
            $lines[] = "• {$level} · ".($g['sample'] ?: $g['title'])." · {$g['count']}× · last ".($g['last_time'] ?? '?');
            $lines[] = "  {$link}";
            $items[] = [
                'key' => $key, 'title' => $g['title'], 'sample' => $g['sample'] ?? null, 'level' => strtolower($level),
                'count' => $g['count'], 'first_time' => $g['first_time'] ?? null, 'last_time' => $g['last_time'] ?? null, 'link' => $link,
            ];
        }
        if (count($groups) > $limit) {
            $lines[] = '… and '.(count($groups) - $limit).' more.';
        }

        return $this->deliver($event, $file, $title, implode("\n", $lines), ['issues' => $items]);
    }

    private function sendSpike(LogFile $file, array $spike): int
    {
        $link = $this->link($file, ['from' => $spike['from'], 'to' => $spike['to']]);
        $text = "[Log Lens] Error spike in {$file->name}".$this->appSuffix()."\n"
            ."{$spike['count']} errors in the last {$spike['minutes']} minutes (usual: about ".round($spike['usual'], 1).")\n"
            ."  {$link}";

        return $this->deliver('spike', $file, 'Error spike', $text, [
            'count' => $spike['count'], 'usual' => round($spike['usual'], 2), 'window_minutes' => $spike['minutes'],
            'from' => $spike['from'], 'to' => $spike['to'], 'link' => $link,
        ]);
    }

    /** Sends to every configured channel. One failing channel never stops the others. */
    private function deliver(string $event, LogFile $file, string $title, string $text, array $payload): int
    {
        $delivered = 0;
        $slack = $this->httpsUrl($this->config->get('log-lens.alerts.slack_webhook'));
        $hook = $this->httpsUrl($this->config->get('log-lens.alerts.webhook'));
        $mailTo = $this->addresses($this->config->get('log-lens.alerts.mail_to'));

        if ($slack !== null) {
            $delivered += $this->attempt(fn () => Http::timeout(5)->asJson()->post($slack, ['text' => self::slackEscape($text)])->throw());
        }
        if ($hook !== null) {
            $delivered += $this->attempt(fn () => Http::timeout(5)->asJson()->post($hook, ['event' => $event, 'file' => $file->name, 'app' => config('app.name'), 'message' => $text] + $payload)->throw());
        }
        if ($mailTo !== []) {
            $delivered += $this->attempt(fn () => Mail::to($mailTo)->send(new AlertMail("[Log Lens] {$title} in {$file->name}", $text)));
        }

        if ($delivered > 0) {
            $this->audit->record('alert_sent', ['event' => $event, 'file' => $file->name, 'channels' => $delivered]);
        }

        return $delivered > 0 ? 1 : 0;
    }

    /**
     * Log text is attacker-influenced. Slack reads "<!channel>", "<@user>" and "<url|label>"
     * as mentions and links; escaping & < > (Slack's own rule) shows them as plain text.
     */
    private static function slackEscape(string $text): string
    {
        return str_replace(['&', '<', '>'], ['&amp;', '&lt;', '&gt;'], $text);
    }

    private function attempt(callable $fn): int
    {
        try {
            $fn();

            return 1;
        } catch (Throwable $e) {
            report($e);

            return 0;
        }
    }

    /** Only https URLs: no plain http, file://, or other schemes (SSRF / data leaks). */
    private function httpsUrl(mixed $url): ?string
    {
        if (! is_string($url) || $url === '' || filter_var($url, FILTER_VALIDATE_URL) === false) {
            return null;
        }

        return strtolower((string) parse_url($url, PHP_URL_SCHEME)) === 'https' ? $url : null;
    }

    /** @return string[] */
    private function addresses(mixed $value): array
    {
        $list = is_array($value) ? $value : explode(',', (string) $value);

        return array_values(array_filter(array_map('trim', $list), fn ($a) => filter_var($a, FILTER_VALIDATE_EMAIL) !== false));
    }

    private function link(LogFile $file, array $params): string
    {
        $base = rtrim((string) $this->config->get('app.url', ''), '/').'/'.trim((string) $this->config->get('log-lens.route_prefix', 'log-lens'), '/');

        return $base.'#'.http_build_query(['f' => $file->id] + $params);
    }

    private function appSuffix(): string
    {
        $name = (string) $this->config->get('app.name', '');

        return $name !== '' ? " ({$name})" : '';
    }

    private function statePath(): string
    {
        return rtrim((string) ($this->config->get('log-lens.state_path') ?: storage_path('app/log-lens')), '/').'/alerts.json';
    }

    private function loadState(): array
    {
        $raw = is_file($this->statePath()) ? @file_get_contents($this->statePath()) : false;
        $data = $raw ? json_decode($raw, true) : null;

        return is_array($data) ? $data : [];
    }

    private function saveState(array $state): void
    {
        $dir = dirname($this->statePath());
        if (! is_dir($dir)) {
            @mkdir($dir, 0755, true);
        }
        $tmp = $this->statePath().'.'.bin2hex(random_bytes(4));
        file_put_contents($tmp, json_encode($state, JSON_UNESCAPED_SLASHES));
        rename($tmp, $this->statePath());
    }
}
