<?php

namespace Ashtra\LogLens\Index;

use Ashtra\LogLens\Secrets\SecretScanner;
use RuntimeException;

/**
 * Lists entries that contain secrets, newest first.
 *
 * Works like Searcher: reads the log backwards in chunks with a time budget
 * and returns a byte cursor so the next call continues where this one stopped.
 * Each chunk is read with extra bytes on both sides, so a secret that crosses a
 * chunk edge is still found, and is counted only in the chunk where it starts.
 */
final class SecretFinder
{
    private const BEFORE = 1024;
    private const AFTER = SecretScanner::MAX_SECRET_BYTES + 1024;

    public function __construct(
        private EntryReader $reader,
        private SecretScanner $scanner,
        private int $chunkSize = 4194304,
    ) {
    }

    /**
     * @param  array{0: int, 1: int}|null  $range  byte range [from, to) from a date filter
     * @return array{entries: array, next_cursor: ?int, progress: float, scanned_bytes: int}
     */
    public function scan(LogIndex $index, string $logPath, ?int $cursor, int $limit, float $budgetSeconds, ?array $range = null): array
    {
        $end = $index->indexedSize();
        $rangeLo = max(0, min($range[0] ?? 0, $end));
        $rangeHi = max($rangeLo, min($range[1] ?? $end, $end));
        $hi = $index->count() === 0 ? $rangeLo : ($cursor === null ? $rangeHi : max($rangeLo, min($cursor, $rangeHi)));
        $deadline = microtime(true) + $budgetSeconds;

        $found = [];   // entry number => rule ids
        $lastStart = null;
        $scanned = 0;

        $fh = $hi > $rangeLo ? @fopen($logPath, 'rb') : null;
        if ($fh === false) {
            throw new RuntimeException('Cannot read the log file.');
        }

        try {
            while ($hi > $rangeLo) {
                if ($scanned > 0 && microtime(true) >= $deadline) {
                    break;
                }

                $lo = max($rangeLo, $hi - $this->chunkSize);
                $readFrom = max(0, $lo - self::BEFORE);
                $readTo = min($end, $hi + self::AFTER);
                fseek($fh, $readFrom);
                $data = (string) fread($fh, $readTo - $readFrom);
                $scanned += $hi - $lo;

                // Only secrets that start inside [lo, hi) belong to this chunk.
                $spans = array_filter(
                    $this->scanner->find($data),
                    fn ($s) => $readFrom + $s[0] >= $lo && $readFrom + $s[0] < $hi,
                );
                unset($data);

                foreach (array_reverse($spans) as [$start, , $rule]) {
                    $n = $index->entryContaining($readFrom + $start);
                    $entryStart = $index->record($n)[0];

                    if ($entryStart === $lastStart) {
                        $found[$n][$rule] = true;
                        continue;
                    }
                    if (count($found) >= $limit) {
                        break 2; // $lastStart is the cursor; this entry is next time's first.
                    }
                    $found[$n] = [$rule => true];
                    $lastStart = $entryStart;
                }

                $hi = $lo;
            }
        } finally {
            if (is_resource($fh)) {
                fclose($fh);
            }
        }

        $next = $lastStart !== null ? min($hi, $lastStart) : $hi;
        $span = $rangeHi - $rangeLo;

        $entries = $this->reader->read($index, $logPath, array_keys($found));
        foreach ($entries as &$entry) {
            $entry['secrets'] = array_values(array_unique(array_merge($entry['secrets'] ?? [], array_keys($found[$entry['n']]))));
        }
        unset($entry);

        return [
            'entries' => $entries,
            'next_cursor' => $next > $rangeLo ? $next : null,
            'progress' => $span > 0 ? round(1 - ($next - $rangeLo) / $span, 4) : 1.0,
            'scanned_bytes' => $scanned,
        ];
    }
}
