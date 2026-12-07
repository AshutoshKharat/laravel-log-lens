<?php

namespace Ashtra\LogLens\Index;

use Ashtra\LogLens\Secrets\SecretScanner;
use RuntimeException;

/**
 * Case-insensitive plain text search, newest entries first.
 *
 * Scans the log backwards in chunks with a time budget and returns a cursor
 * (byte offset) so the next call continues where this one stopped. Plain text
 * only: user supplied regex is not accepted (ReDoS risk). No shell commands.
 *
 * Three ways it reads less of the file:
 *   - a date range limits the bytes searched (found by binary search on entry times),
 *   - a level filter reads only entries of that level,
 *   - the skip index rules out 1 MB blocks that lack a trigram of the query.
 *
 * When secrets are masked, a match inside a secret is ignored. Otherwise search
 * would be an oracle: guessing "sk_live_a", "sk_live_ab", ... reveals the key.
 */
final class Searcher
{
    public function __construct(
        private EntryReader $reader,
        private int $chunkSize = 4194304,
        private ?SecretScanner $secrets = null,
        private int $markEvery = 500,
    ) {
    }

    /** Gaps between wanted entries smaller than this are read anyway (one read beats many seeks). */
    private const MERGE_GAP = 32768;

    /**
     * @param  array{0: int, 1: int}|null  $range  byte range [from, to) to search, from a date filter
     * @param  int  $skip  matches to pass over first (jump to a page); pass "skip_left" back with the cursor
     * @return array{entries: array, start: int, skip_left: int, next_cursor: ?int, progress: float, scanned_bytes: int, skipped_bytes: int}
     */
    public function search(
        LogIndex $index,
        string $logPath,
        string $query,
        ?string $level,
        ?int $cursor,
        int $limit,
        float $budgetSeconds,
        ?array $range = null,
        int $skip = 0,
    ): array {
        $needle = strtolower($query);
        $needleLength = strlen($needle);
        if ($needleLength === 0) {
            throw new RuntimeException('Search text is empty.');
        }

        $end = $index->indexedSize();
        $rangeLo = max(0, min($range[0] ?? 0, $end));
        $rangeHi = max($rangeLo, min($range[1] ?? $end, $end));
        $hi = $cursor === null ? $rangeHi : max($rangeLo, min($cursor, $rangeHi));
        $startAt = $hi;
        $levelCode = $level === null ? null : LogIndex::levelCode($level);
        $deadline = microtime(true) + $budgetSeconds;

        // Skip index: blocks missing a trigram of the query cannot contain it.
        $trigrams = $needleLength <= LogIndex::BLOCK_OVERLAP ? LogIndex::trigrams($needle) : [];
        $blockSize = $index->blockSize();

        $found = [];
        $lastStart = null; // start offset of the lowest entry already returned
        $scanned = 0;
        $skipped = 0;
        $steps = 0;

        if ($index->count() === 0 || ($levelCode !== null && $index->count($level) === 0)) {
            $hi = $rangeLo;
        }

        $fh = $hi > $rangeLo ? @fopen($logPath, 'rb') : null;
        if ($fh === false) {
            throw new RuntimeException('Cannot read the log file.');
        }

        try {
            while ($hi > $rangeLo) {
                if ($steps++ > 0 && microtime(true) >= $deadline) {
                    break;
                }

                // A window never crosses a skip-index block edge.
                $lo = max($rangeLo, $hi - $this->chunkSize, intdiv($hi - 1, $blockSize) * $blockSize);

                if (! $index->blockMayContain(intdiv($lo, $blockSize), $trigrams)) {
                    $skipped += $hi - $lo;
                    $hi = $lo;
                    continue;
                }

                $parts = $levelCode === null ? [[$lo, $hi]] : $this->levelParts($index, $lo, $hi, $levelCode);

                foreach (array_reverse($parts) as [$partLo, $partHi]) {
                    // Read a little past the edge so matches that cross a window edge are found.
                    $readEnd = min($partHi + $needleLength - 1, $end);
                    fseek($fh, $partLo);
                    $haystack = strtolower((string) fread($fh, $readEnd - $partLo));
                    $scanned += $partHi - $partLo;

                    // Matches must start inside [partLo, partHi). Each byte is checked once overall.
                    $p = $this->lastMatch($haystack, $needle, $partHi - $partLo - 1);
                    if ($p === false) {
                        continue;
                    }

                    $first = $index->entryContaining($partLo);
                    [$offsets, $levels] = $index->records($first, $index->entryContaining($partLo + $p));
                    $j = count($offsets) - 1;

                    while ($p !== false) {
                        $absolute = $partLo + $p;
                        while ($offsets[$j] > $absolute) {
                            $j--;
                        }
                        $entryStart = $offsets[$j];

                        if ($entryStart !== $lastStart && ($levelCode === null || $levels[$j] === $levelCode)) {
                            if ($this->insideSecret($index, $fh, $entryStart, $absolute, $needleLength)) {
                                // Look for an earlier match in the same entry instead.
                                $p = $p > 0 ? $this->lastMatch($haystack, $needle, $p - 1) : false;
                                continue;
                            }
                            $lastStart = $entryStart;
                            if ($skip > 0) {
                                $skip--;
                            } else {
                                $found[] = $first + $j;
                                if (count($found) >= $limit) {
                                    break 3;
                                }
                            }
                        }

                        // Jump to the previous entry: other matches in this one do not matter.
                        $next = $entryStart - $partLo - 1;
                        $p = $next >= 0 ? $this->lastMatch($haystack, $needle, $next) : false;
                    }
                }

                unset($haystack);
                $hi = $lo;
            }
        } finally {
            if (is_resource($fh)) {
                fclose($fh);
            }
        }

        // Bytes between the last returned entry's start and $hi belong to that entry.
        $next = $lastStart !== null ? min($hi, $lastStart) : $hi;
        $span = $rangeHi - $rangeLo;

        return [
            'entries' => $this->reader->read($index, $logPath, $found),
            'start' => $startAt,
            'skip_left' => $skip,
            'next_cursor' => $next > $rangeLo ? $next : null,
            'progress' => $span > 0 ? round(1 - ($next - $rangeLo) / $span, 4) : 1.0,
            'scanned_bytes' => $scanned,
            'skipped_bytes' => $skipped,
        ];
    }

    /**
     * Counts matching entries per level (one per entry), for the level chips during a search.
     *
     * Same rules as search(): newest first in windows, the skip index rules out blocks,
     * an entry is counted once, and matches inside a hidden secret do not count (so the
     * count is no oracle either). Time-boxed and resumable with the returned cursor.
     *
     * "marks" are bookmarks for jumping to a search page: [matches counted in this call, cursor],
     * one per $markEvery matches, for "all" and for each level.
     *
     * @param  array{0: int, 1: int}|null  $range  byte range [from, to) from a date filter
     * @return array{levels: array<string, int>, marks: array<string, array<int, array{0: int, 1: int}>>, next_cursor: ?int, progress: float, scanned_bytes: int, skipped_bytes: int}
     */
    public function count(LogIndex $index, string $logPath, string $query, ?int $cursor, float $budgetSeconds, ?array $range = null): array
    {
        $needle = strtolower($query);
        $needleLength = strlen($needle);
        if ($needleLength === 0) {
            throw new RuntimeException('Search text is empty.');
        }

        $end = $index->indexedSize();
        $rangeLo = max(0, min($range[0] ?? 0, $end));
        $rangeHi = max($rangeLo, min($range[1] ?? $end, $end));
        $hi = $index->count() === 0 ? $rangeLo : ($cursor === null ? $rangeHi : max($rangeLo, min($cursor, $rangeHi)));
        $deadline = microtime(true) + $budgetSeconds;
        $trigrams = $needleLength <= LogIndex::BLOCK_OVERLAP ? LogIndex::trigrams($needle) : [];
        $blockSize = $index->blockSize();

        $counts = array_fill(0, count(LogIndex::LEVELS), 0);
        $total = 0;
        $marks = [];
        $lastStart = null;
        $scanned = 0;
        $skipped = 0;
        $steps = 0;

        $fh = $hi > $rangeLo ? @fopen($logPath, 'rb') : null;
        if ($fh === false) {
            throw new RuntimeException('Cannot read the log file.');
        }

        try {
            while ($hi > $rangeLo) {
                if ($steps++ > 0 && microtime(true) >= $deadline) {
                    break;
                }

                $lo = max($rangeLo, $hi - $this->chunkSize, intdiv($hi - 1, $blockSize) * $blockSize);
                if (! $index->blockMayContain(intdiv($lo, $blockSize), $trigrams)) {
                    $skipped += $hi - $lo;
                    $hi = $lo;
                    continue;
                }

                // Secret positions: from the index when it covers this window (fast), otherwise
                // scan the original bytes with enough context for a secret's prefix.
                $stored = $this->secrets !== null && $index->secretSpansCover($hi + $needleLength + 4096);
                $scanHere = $this->secrets !== null && ! $stored;
                $readFrom = $scanHere ? max(0, $lo - SecretScanner::MAX_SECRET_BYTES - 1024) : $lo;
                $readTo = min($end, $hi + $needleLength - 1 + ($scanHere ? 4096 : 0));
                fseek($fh, $readFrom);
                $original = (string) fread($fh, $readTo - $readFrom);
                $haystack = strtolower(substr($original, $lo - $readFrom, min($hi + $needleLength - 1, $end) - $lo));
                if (! $scanHere) {
                    $original = '';
                }
                $scanned += $hi - $lo;

                $p = $this->lastMatch($haystack, $needle, $hi - $lo - 1);
                if ($p !== false) {
                    $first = $index->entryContaining($lo);
                    [$offsets, $levels] = $index->records($first, $index->entryContaining($lo + $p));
                    $j = count($offsets) - 1;
                    $spans = null; // secret spans of this window, found once, only if there is a match

                    while ($p !== false) {
                        $absolute = $lo + $p;
                        while ($offsets[$j] > $absolute) {
                            $j--;
                        }
                        $entryStart = $offsets[$j];

                        if ($entryStart !== $lastStart) {
                            if ($this->secrets !== null) {
                                // Spans in absolute offsets either way.
                                $spans ??= $stored
                                    ? $index->spansBetween($lo - SecretScanner::MAX_SECRET_BYTES - 1024, $hi + $needleLength)
                                    : array_map(fn ($sp) => [$sp[0] + $readFrom, $sp[1] + $readFrom], $this->secrets->find($original));
                                if ($this->overlapsSpan($spans, $absolute, $absolute + $needleLength)) {
                                    $p = $p > 0 ? $this->lastMatch($haystack, $needle, $p - 1) : false;
                                    continue;
                                }
                            }
                            $lastStart = $entryStart;
                            if (++$counts[$levels[$j]] % $this->markEvery === 0) {
                                $marks[LogIndex::LEVELS[$levels[$j]]][] = [$counts[$levels[$j]], $entryStart];
                            }
                            if (++$total % $this->markEvery === 0) {
                                $marks['all'][] = [$total, $entryStart];
                            }
                        }

                        $next = $entryStart - $lo - 1;
                        $p = $next >= 0 ? $this->lastMatch($haystack, $needle, $next) : false;
                    }
                }

                unset($haystack, $original);
                $hi = $lo;
            }
        } finally {
            if (is_resource($fh)) {
                fclose($fh);
            }
        }

        // The rest of an entry already counted lies in [lastStart, hi): never count it twice.
        $next = $lastStart !== null ? min($hi, $lastStart) : $hi;
        $span = $rangeHi - $rangeLo;
        $byName = [];
        foreach ($counts as $code => $n) {
            if ($n > 0) {
                $byName[LogIndex::LEVELS[$code]] = $n;
            }
        }

        return [
            'levels' => $byName,
            'marks' => $marks,
            'next_cursor' => $next > $rangeLo ? $next : null,
            'progress' => $span > 0 ? round(1 - ($next - $rangeLo) / $span, 4) : 1.0,
            'scanned_bytes' => $scanned,
            'skipped_bytes' => $skipped,
        ];
    }

    /**
     * True if [$start, $end) touches any span. Spans are sorted by start; spans found in
     * neighbouring blocks may overlap each other, so this checks every span that starts
     * before $end, from the nearest backwards (spans are at most MAX_SECRET_BYTES long).
     *
     * @param  array<int, array{0: int, 1: int}>  $spans
     */
    private function overlapsSpan(array $spans, int $start, int $end): bool
    {
        // Last span with start < $end.
        $lo = 0;
        $hi = count($spans);
        while ($lo < $hi) {
            $mid = ($lo + $hi) >> 1;
            if ($spans[$mid][0] < $end) {
                $lo = $mid + 1;
            } else {
                $hi = $mid;
            }
        }
        for ($i = $lo - 1; $i >= 0; $i--) {
            if ($spans[$i][1] > $start) {
                return true;
            }
            if ($spans[$i][0] < $start - SecretScanner::MAX_SECRET_BYTES - 1024) {
                break;
            }
        }

        return false;
    }

    /**
     * Byte ranges inside [lo, hi) that belong to entries of one level, merged when close.
     *
     * @return array<int, array{0: int, 1: int}>
     */
    private function levelParts(LogIndex $index, int $lo, int $hi, int $levelCode): array
    {
        $first = $index->entryContaining($lo);
        $last = $index->entryContaining($hi - 1);
        $level = LogIndex::LEVELS[$levelCode];
        if ($index->levelRank($level, $last + 1) === $index->levelRank($level, $first)) {
            return []; // No entry of this level here: nothing to read.
        }

        $count = $index->count();
        [$offsets, $levels] = $index->records($first, min($last + 1, $count - 1));
        $parts = [];
        for ($j = 0, $n = $last - $first; $j <= $n; $j++) {
            if ($levels[$j] !== $levelCode) {
                continue;
            }
            $start = max($offsets[$j], $lo);
            $stop = min($first + $j + 1 < $count ? $offsets[$j + 1] : $index->indexedSize(), $hi);
            if ($start >= $stop) {
                continue;
            }
            $lastPart = count($parts) - 1;
            if ($lastPart >= 0 && $start - $parts[$lastPart][1] <= self::MERGE_GAP) {
                $parts[$lastPart][1] = $stop;
            } else {
                $parts[] = [$start, $stop];
            }
        }

        return $parts;
    }

    /** True if bytes [$at, $at + $length) of the log are part of a secret. */
    private function insideSecret(LogIndex $index, $fh, int $entryStart, int $at, int $length): bool
    {
        if ($this->secrets === null) {
            return false;
        }
        if ($index->secretSpansCover($at + $length + 4096)) {
            return $this->overlapsSpan($index->spansBetween($at - SecretScanner::MAX_SECRET_BYTES - 1024, $at + $length), $at, $at + $length);
        }

        // Enough context before the match for a secret's prefix (or a private key header),
        // and after it for the rest of the secret. Never before the entry start.
        $from = max($entryStart, $at - SecretScanner::MAX_SECRET_BYTES - 1024);
        fseek($fh, $from);
        $window = (string) fread($fh, ($at - $from) + $length + 4096);

        return $this->secrets->overlaps($window, $at - $from, $at - $from + $length);
    }

    /** Largest match position <= $maxStart, or false. */
    private function lastMatch(string $haystack, string $needle, int $maxStart): int|false
    {
        $length = strlen($haystack);
        if ($maxStart < 0 || $length === 0) {
            return false;
        }
        $maxStart = min($maxStart, $length - 1);

        return strrpos($haystack, $needle, $maxStart - $length);
    }
}
