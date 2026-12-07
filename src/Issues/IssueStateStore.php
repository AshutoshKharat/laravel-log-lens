<?php

namespace Ashtra\LogLens\Issues;

/**
 * Resolved / ignored state of issue groups, shared by everyone using the viewer.
 *
 * Keyed by the group fingerprint (not by file), so the state survives log rotation
 * and applies to the same problem in every daily file. Stored outside the index
 * folder because indexes are throw-away and rebuilt.
 */
final class IssueStateStore
{
    public const STATUSES = ['open', 'resolved', 'ignored'];

    public function __construct(private string $dir)
    {
    }

    /** @return array<string, array{status: string, last_time: ?string, at: string, by: ?string}> */
    public function all(): array
    {
        $raw = is_file($this->path()) ? @file_get_contents($this->path()) : false;
        $data = $raw ? json_decode($raw, true) : null;

        return is_array($data) ? $data : [];
    }

    /**
     * @param  string|null  $lastTime  newest occurrence when resolved: a later one means "regressed"
     */
    public function set(string $key, string $status, ?string $lastTime, ?string $by): void
    {
        if (! is_dir($this->dir) && ! @mkdir($this->dir, 0755, true) && ! is_dir($this->dir)) {
            throw new \RuntimeException('Cannot create the Log Lens state folder.');
        }

        $lock = fopen($this->dir.'/states.lock', 'c');
        if ($lock === false) {
            throw new \RuntimeException('Cannot lock the issue state file.');
        }
        flock($lock, LOCK_EX); // short critical section, so waiting is fine here

        try {
            $all = $this->all();
            if ($status === 'open') {
                unset($all[$key]);
            } else {
                $all[$key] = ['status' => $status, 'last_time' => $lastTime, 'at' => gmdate('Y-m-d H:i:s'), 'by' => $by];
            }
            $tmp = $this->path().'.'.bin2hex(random_bytes(4));
            file_put_contents($tmp, json_encode($all, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
            rename($tmp, $this->path());
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** "open", "resolved", "ignored" or "regressed" (resolved, then seen again). */
    public static function statusOf(?array $state, ?string $groupLastTime): string
    {
        if ($state === null) {
            return 'open';
        }
        if ($state['status'] === 'resolved' && $groupLastTime !== null && $state['last_time'] !== null && $groupLastTime > $state['last_time']) {
            return 'regressed';
        }

        return $state['status'];
    }

    private function path(): string
    {
        return $this->dir.'/issue-states.json';
    }
}
