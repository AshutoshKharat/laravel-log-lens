<?php

namespace Ashtra\LogLens\Audit;

use Illuminate\Http\Request;

/**
 * Who did what in the viewer: opened a file, searched, opened an entry,
 * downloaded, deleted, changed an issue status, sent an alert.
 *
 * Written in the Laravel log line format, so the audit file shows up in the
 * viewer itself. Values are JSON encoded on one line, so a search text with a
 * newline cannot fake extra audit entries.
 */
final class AuditLog
{
    public function __construct(private bool $enabled, private string $path)
    {
    }

    public function path(): string
    {
        return $this->path;
    }

    public function record(string $action, array $context = [], ?Request $request = null): void
    {
        if (! $this->enabled || $this->path === '') {
            return;
        }

        $user = $request?->user();
        $who = $user === null ? ['user' => null] : array_filter([
            'user' => $user->getAuthIdentifier(),
            'name' => is_string($user->name ?? null) ? mb_substr($user->name, 0, 100) : null,
        ], fn ($v) => $v !== null);

        $data = $who + ($request === null ? ['by' => 'system'] : ['ip' => $request->ip()]) + array_map(
            fn ($v) => is_string($v) ? mb_substr($v, 0, 300) : $v,
            $context,
        );

        $line = '['.date('Y-m-d H:i:s').'] log-lens.INFO: '.preg_replace('/[^a-z_]/', '', $action).' '
            .json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE)."\n";

        $dir = dirname($this->path);
        if (! is_dir($dir)) {
            @mkdir($dir, 0755, true);
        }
        // Never break the viewer because the audit file is not writable; report it instead.
        if (@file_put_contents($this->path, $line, FILE_APPEND | LOCK_EX) === false) {
            report(new \RuntimeException('Log Lens could not write the audit log.'));
        }
    }
}
