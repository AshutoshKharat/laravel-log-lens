<?php

namespace Ashtra\LogLens\Index;

/**
 * "Top issues": groups warning-and-worse entries by fingerprint while the log is
 * indexed, so the summary costs nothing at view time.
 *
 * Stored in issues.json next to the index. "size" must match the index meta;
 * if it does not (a crash between the two writes), counting restarts from the
 * current position and "since_offset" tells the UI the counts are partial.
 */
final class IssueTracker
{
    private const RECENT = 10;
    private const DAYS = 14; // daily counts kept per group, for trends

    private array $data;

    private bool $dirty = false;

    /**
     * @param  int[]  $levelCodes  levels that are tracked
     */
    public function __construct(
        private string $path,
        private EntryParser $parser,
        private array $levelCodes,
        private int $maxGroups = 2000,
    ) {
        $this->data = self::fresh(0);
    }

    public function tracks(int $level): bool
    {
        return in_array($level, $this->levelCodes, true);
    }

    /** Load the saved groups that belong to an index of $indexedSize bytes. */
    public function load(int $indexedSize): void
    {
        $data = self::readFile($this->path);
        if ($data === null || $data['size'] !== $indexedSize) {
            $data = self::fresh($indexedSize);
            $data['since_offset'] = $indexedSize;
        }
        $this->data = $data;
    }

    public function add(string $raw, int $n, int $level): void
    {
        $fields = $this->parser->issueFields($raw);
        $fp = $this->parser->fingerprint($fields + ['secrets' => []]);
        $key = $fp['key'];
        $groups = &$this->data['groups'];

        if (! isset($groups[$key])) {
            if (count($groups) >= $this->maxGroups) {
                $this->data['other']++;
                $this->dirty = true;

                return;
            }
            $groups[$key] = [
                'title' => $fp['title'],
                'exception' => $fields['exception'],
                'file' => $fields['file'],
                'line' => $fields['line'],
                'level' => $level,
                'count' => 0,
                'first_time' => $fields['datetime'],
                'first_n' => $n,
                'recent' => [],
            ];
        }

        $g = &$groups[$key];
        $g['count']++;
        $g['level'] = max($g['level'], $level);
        $g['last_time'] = $fields['datetime'];
        $g['last_n'] = $n;
        $g['sample'] = $fields['summary'];
        $g['recent'][] = $n;
        if (count($g['recent']) > self::RECENT) {
            array_shift($g['recent']);
        }
        $day = is_string($fields['datetime']) && preg_match('/^\d{4}-\d{2}-\d{2}/', $fields['datetime']) ? substr($fields['datetime'], 0, 10) : null;
        if ($day !== null) {
            $g['days'][$day] = ($g['days'][$day] ?? 0) + 1;
            if (count($g['days']) > self::DAYS) {
                ksort($g['days']);
                $g['days'] = array_slice($g['days'], -self::DAYS, null, true);
            }
        }
        $this->dirty = true;
    }

    public function save(int $indexedSize): void
    {
        if (! $this->dirty && ($this->data['size'] ?? -1) === $indexedSize) {
            return;
        }
        $this->data['size'] = $indexedSize;
        $tmp = $this->path.'.'.bin2hex(random_bytes(4));
        file_put_contents($tmp, json_encode($this->data, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE));
        rename($tmp, $this->path);
        $this->dirty = false;
    }

    public static function readFile(string $path): ?array
    {
        $raw = is_file($path) ? @file_get_contents($path) : false;
        $data = $raw ? json_decode($raw, true) : null;

        return is_array($data) && isset($data['size'], $data['groups']) && is_array($data['groups']) ? $data : null;
    }

    private static function fresh(int $size): array
    {
        return ['size' => $size, 'since_offset' => 0, 'other' => 0, 'groups' => []];
    }
}
