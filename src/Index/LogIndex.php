<?php

namespace Ashtra\LogLens\Index;

use Ashtra\LogLens\Secrets\SecretScanner;
use RuntimeException;

/**
 * Byte-offset index for one log file.
 *
 * The log is scanned once (in chunks, with a time budget per call). For every
 * entry we store its start offset and level. Later calls only scan bytes that
 * were appended since the last run. Reading page N is then a direct seek.
 *
 * Files in the index directory:
 *   meta.json        progress, counts, rotation fingerprint
 *   entries.bin      9 bytes per entry: uint64 BE offset + uint8 level
 *   level-<n>.bin    4 bytes per entry of that level: uint32 BE entry number
 *   blocks.bin       skip index: one 6332 byte bitmap per block (see buildBlocks)
 *   issues.json      top issues: warning-and-worse entries grouped (see IssueTracker)
 *   secrets.bin      positions of hidden secrets / personal data, found while building blocks
 */
final class LogIndex
{
    public const LEVELS = ['unknown', 'debug', 'info', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency'];

    private const VERSION = 7;
    private const SPAN_BYTES = 16; // secrets.bin: uint64 start, uint64 end (absolute, sorted by start)
    private const ISSUE_SAMPLE_BYTES = 8192;
    private const RECORD_BYTES = 9;
    private const HEAD_BYTES = 1024;
    public const MIN_CHUNK = 1024;

    /**
     * Skip index. Block i covers log bytes [i*B, (i+1)*B + BLOCK_OVERLAP) and stores
     * a bitmap of every 3-character run of [a-z0-9_] in that text (lowercased).
     * 37^3 = 50653 possible trigrams, so the bitmap is exact (no hashing).
     * A search match up to BLOCK_OVERLAP bytes long that starts in the block lies
     * fully inside its text, so a missing trigram proves the block has no match.
     */
    public const BLOCK_OVERLAP = 1024;
    private const SECRET_CONTEXT = SecretScanner::MAX_SECRET_BYTES + 1024;
    private const BLOOM_BYTES = 6332;
    private const TRIGRAM_CHARS = 'abcdefghijklmnopqrstuvwxyz0123456789_';
    private static ?array $trigramMap = null;

    /** Laravel / Monolog line format: "[2026-11-17 10:00:00] production.ERROR: message" */
    /** Quantifiers are bounded so a crafted line cannot cause heavy backtracking. */
    private const HEADER_PATTERN = '/^\[\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^\]\n]{0,40}\] [\w.-]{1,100}\.([A-Za-z]{3,9}):/m';

    /** Max bytes of a line start checked by the line-by-line fallback. */
    private const HEADER_MAX_BYTES = 256;

    private static ?array $levelCodes = null;

    private array $meta;

    /** @var resource|null */
    private $entriesHandle = null;

    /** @var array<int, resource> */
    private array $levelHandles = [];

    /** @var resource|null */
    private $blocksHandle = null;

    private ?IssueTracker $issues = null;

    /** @var resource|null */
    private $logHandle = null;

    /** @var resource|null */
    private $spansHandle = null;

    public function __construct(
        private string $logPath,
        private string $dir,
        private int $chunkSize = 4194304,
        private int $blockSize = 1048576,
        private ?SecretScanner $secrets = null,
        ?EntryParser $parser = null,
        array $issueLevels = [],
    ) {
        if ($parser !== null && $issueLevels !== []) {
            $this->issues = new IssueTracker(
                $this->dir.'/issues.json',
                $parser,
                array_values(array_unique(array_map(fn ($l) => self::levelCode((string) $l), $issueLevels))),
            );
        }
        if ($blockSize < 2048) {
            throw new RuntimeException('Block size must be at least 2048 bytes.');
        }
        // A header must fit in one chunk, so very small chunks are not allowed.
        if ($chunkSize < self::MIN_CHUNK) {
            throw new RuntimeException('Chunk size must be at least '.self::MIN_CHUNK.' bytes.');
        }
        $this->meta = $this->loadMeta();
    }

    public function __destruct()
    {
        $this->closeReaders();
    }

    public static function levelCode(string $level): int
    {
        self::$levelCodes ??= array_flip(self::LEVELS);

        return self::$levelCodes[strtolower($level)] ?? 0;
    }

    /**
     * Index new bytes for up to $budgetSeconds.
     *
     * @return array{complete: bool, progress: float}
     */
    public function refresh(float $budgetSeconds): array
    {
        $this->ensureDir();

        $lock = fopen($this->dir.'/lock', 'c');
        if ($lock === false) {
            throw new RuntimeException('Cannot open the log index lock file.');
        }

        try {
            if (! flock($lock, LOCK_EX | LOCK_NB)) {
                // Another request holds the lock (indexing new bytes or building the skip index).
                // If the last scan finished, the saved index is valid: serve it (at most a few
                // appended bytes behind) instead of making every viewer wait.
                $this->meta = $this->loadMeta();
                if ($this->meta['mask_sig'] !== $this->maskSignature()) {
                    return ['complete' => false, 'progress' => 0.0]; // made with old masking rules, being rebuilt
                }
                $progress = $this->progress();

                return ['complete' => $progress >= 1.0, 'progress' => $progress];
            }

            try {
                return $this->scan($budgetSeconds);
            } finally {
                flock($lock, LOCK_UN);
            }
        } finally {
            fclose($lock);
        }
    }

    /** Index the whole file, ignoring time budgets (artisan command). */
    public function build(?callable $onProgress = null, bool $withBlocks = false): void
    {
        do {
            $status = $this->refresh(5.0);
            if ($onProgress) {
                $onProgress($status['progress']);
            }
            if (! $status['complete']) {
                usleep(10000);
            }
        } while (! $status['complete']);

        while ($withBlocks && ! $this->buildBlocks(5.0)) {
            usleep(10000);
        }
    }

    /**
     * Build skip-index bitmaps for finished blocks, for up to $budgetSeconds.
     * Only blocks whose whole text (with overlap) is already indexed are built,
     * so the growing end of the file is always scanned normally.
     *
     * @return bool true when every finished block has a bitmap
     */
    public function buildBlocks(float $budgetSeconds): bool
    {
        $this->ensureDir();
        $lock = fopen($this->dir.'/lock', 'c');
        if ($lock === false) {
            throw new RuntimeException('Cannot open the log index lock file.');
        }

        try {
            if (! flock($lock, LOCK_EX | LOCK_NB)) {
                return false;
            }

            try {
                $this->meta = $this->loadMeta();
                $this->repairBlocks();
                $deadline = microtime(true) + $budgetSeconds;
                $target = $this->finishedBlocks();
                $done = $this->meta['blocks'];
                if ($done >= $target) {
                    return true;
                }

                $log = fopen($this->logPath, 'rb');
                if ($log === false) {
                    throw new RuntimeException('Cannot read the log file.');
                }
                $out = $this->openWriter($this->blocksPath());
                $spanOut = $this->openWriter($this->spansPath());
                $spanCount = $this->meta['spans'];

                try {
                    while ($done < $target) {
                        if ($done > $this->meta['blocks'] && microtime(true) >= $deadline) {
                            break;
                        }
                        [$text, $from] = $this->blockText($log, $done);
                        if ($this->secrets === null) {
                            fwrite($out, self::bitmap($text));
                        } else {
                            // One scan: the spans mask the bitmap text and are kept for search and counts.
                            $spans = $this->secrets->find($text);
                            fwrite($out, self::bitmap($this->secrets->maskSpans($text, $spans)[0]));
                            $blockStart = $done * $this->blockSize;
                            $blockEnd = $blockStart + $this->blockSize;
                            $packed = '';
                            foreach ($spans as [$s, $e]) {
                                $abs = $from + $s;
                                if ($abs >= $blockStart && $abs < $blockEnd) {
                                    $packed .= pack('JJ', $abs, $from + $e);
                                    $spanCount++;
                                }
                            }
                            if ($packed !== '') {
                                fwrite($spanOut, $packed);
                            }
                        }
                        $done++;
                    }
                } finally {
                    fflush($out);
                    fclose($out);
                    fflush($spanOut);
                    fclose($spanOut);
                    fclose($log);
                }

                $meta = $this->meta;
                $meta['blocks'] = $done;
                $meta['spans'] = $spanCount;
                $this->saveMeta($meta);

                return $done >= $target;
            } finally {
                flock($lock, LOCK_UN);
            }
        } finally {
            fclose($lock);
        }
    }

    /**
     * Text whose trigrams go into block $i's bitmap.
     *
     * Secrets are masked first, so the skip index never answers "is this guess part of a
     * hidden key?" (search ignores matches inside secrets anyway). Extra context on both
     * sides lets the scanner see whole secrets at the block edges. Extra text only adds
     * trigrams, which can only make a block be read, never skipped wrongly.
     */
    /** @return array{0: string, 1: int} [raw text, absolute offset where it starts] */
    private function blockText($log, int $i): array
    {
        $context = $this->secrets === null ? 0 : self::SECRET_CONTEXT;
        $from = max(0, $i * $this->blockSize - $context);
        $to = ($i + 1) * $this->blockSize + self::BLOCK_OVERLAP + $context;
        fseek($log, $from);

        return [(string) fread($log, $to - $from), $from];
    }

    /**
     * True when the stored secret positions are complete for bytes below $end
     * (every block up to there was built with the scanner).
     */
    public function secretSpansCover(int $end): bool
    {
        return $this->secrets !== null && $this->blockCount() > 0 && $end <= $this->blockCount() * $this->blockSize;
    }

    /**
     * Stored secret spans whose start is in [$from, $to), absolute offsets.
     *
     * @return array<int, array{0: int, 1: int}>
     */
    public function spansBetween(int $from, int $to): array
    {
        $count = (int) $this->meta['spans'];
        if ($count === 0 || $to <= $from) {
            return [];
        }
        $fh = $this->spansHandle ??= $this->openReader($this->spansPath());

        // First span with start >= $from (binary search on disk).
        $lo = 0;
        $hi = $count;
        while ($lo < $hi) {
            $mid = ($lo + $hi) >> 1;
            fseek($fh, $mid * self::SPAN_BYTES);
            if (unpack('J', (string) fread($fh, 8))[1] < $from) {
                $lo = $mid + 1;
            } else {
                $hi = $mid;
            }
        }

        $out = [];
        fseek($fh, $lo * self::SPAN_BYTES);
        while ($lo < $count) {
            $batch = (string) fread($fh, min(256, $count - $lo) * self::SPAN_BYTES);
            if ($batch === '') {
                break;
            }
            for ($i = 0, $n = intdiv(strlen($batch), self::SPAN_BYTES); $i < $n; $i++) {
                $pair = unpack('Js/Je', $batch, $i * self::SPAN_BYTES);
                if ($pair['s'] >= $to) {
                    return $out;
                }
                $out[] = [$pair['s'], $pair['e']];
            }
            $lo += $n;
        }

        return $out;
    }

    public function blockSize(): int
    {
        return $this->blockSize;
    }

    /** Number of blocks that have a skip-index bitmap. */
    public function blockCount(): int
    {
        return $this->meta['block_size'] === $this->blockSize ? $this->meta['blocks'] : 0;
    }

    /** False only if block $i surely does not contain text with all of these trigrams. */
    public function blockMayContain(int $i, array $trigrams): bool
    {
        if ($trigrams === [] || $i < 0 || $i >= $this->blockCount()) {
            return true;
        }

        $fh = $this->blocksHandle ??= $this->openReader($this->blocksPath());
        fseek($fh, $i * self::BLOOM_BYTES);
        $bits = (string) fread($fh, self::BLOOM_BYTES);
        if (strlen($bits) !== self::BLOOM_BYTES) {
            return true;
        }

        foreach ($trigrams as $idx) {
            if ((ord($bits[$idx >> 3]) & (1 << ($idx & 7))) === 0) {
                return false;
            }
        }

        return true;
    }

    /**
     * Trigram ids a matching text must contain. Only runs of [a-z0-9_] count,
     * other bytes (spaces, symbols, UTF-8) never rule a block out.
     *
     * @return int[]
     */
    public static function trigrams(string $query): array
    {
        $map = self::trigramMap();
        $out = [];
        if (preg_match_all('/[a-z0-9_]{3,}/', strtolower($query), $m)) {
            foreach ($m[0] as $run) {
                for ($i = 0, $n = strlen($run) - 2; $i < $n; $i++) {
                    $out[$map[$run[$i]] * 1369 + $map[$run[$i + 1]] * 37 + $map[$run[$i + 2]]] = true;
                }
            }
        }

        return array_keys($out);
    }

    /** Bitmap of all trigrams in $text. Heavy lifting stays in C (preg, implode, str_split). */
    public static function bitmap(string $text): string
    {
        $map = self::trigramMap();
        $bits = str_repeat("\0", self::BLOOM_BYTES);
        if (! preg_match_all('/[a-z0-9_]{3,}/', strtolower($text), $m)) {
            return $bits;
        }

        // Unique runs, joined with a separator; every 3-char window is in one of 3 shifted splits.
        $joined = implode('|', array_keys(array_flip($m[0])));
        unset($m);
        $seen = [];
        for ($shift = 0; $shift < 3; $shift++) {
            foreach (str_split(substr($joined, $shift), 3) as $t) {
                $seen[$t] = true;
            }
        }

        foreach ($seen as $t => $_) {
            $t = (string) $t;
            if (strlen($t) !== 3 || str_contains($t, '|')) {
                continue;
            }
            $idx = $map[$t[0]] * 1369 + $map[$t[1]] * 37 + $map[$t[2]];
            $byte = $idx >> 3;
            $bits[$byte] = chr(ord($bits[$byte]) | (1 << ($idx & 7)));
        }

        return $bits;
    }

    /** First entry number whose time is >= $time (or > $time when $strict). count() if none. */
    public function firstEntryFrom(string $time, bool $strict = false): int
    {
        $lo = 0;
        $hi = $this->meta['count'];
        while ($lo < $hi) {
            $mid = ($lo + $hi) >> 1;
            $t = $this->entryTime($mid) ?? '';
            if ($strict ? $t > $time : $t >= $time) {
                $hi = $mid;
            } else {
                $lo = $mid + 1;
            }
        }

        return $lo;
    }

    /** "Y-m-d H:i:s" of entry $n as written in the log, or null if it has no header. */
    public function entryTime(int $n): ?string
    {
        if ($n < 0 || $n >= $this->meta['count']) {
            return null;
        }
        $this->logHandle ??= @fopen($this->logPath, 'rb') ?: null;
        if ($this->logHandle === null) {
            throw new RuntimeException('Cannot read the log file.');
        }
        fseek($this->logHandle, $this->record($n)[0]);
        $head = (string) fread($this->logHandle, 21);

        return preg_match('/^\[(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})/', $head, $m) === 1 ? $m[1].' '.$m[2] : null;
    }

    /** How many entries of $level have an entry number below $n. */
    public function levelRank(string $level, int $n): int
    {
        $code = self::levelCode($level);
        $lo = 0;
        $hi = $this->meta['levels'][$code] ?? 0;
        if ($hi === 0) {
            return 0;
        }
        $fh = $this->levelHandles[$code] ??= $this->openReader($this->levelPath($code));
        while ($lo < $hi) {
            $mid = ($lo + $hi) >> 1;
            fseek($fh, $mid * 4);
            if (unpack('N', (string) fread($fh, 4))[1] < $n) {
                $lo = $mid + 1;
            } else {
                $hi = $mid;
            }
        }

        return $lo;
    }

    /** Start offset of entry $n, or the indexed size when $n is past the end. */
    public function offsetOf(int $n): int
    {
        return $n < $this->meta['count'] ? $this->record($n)[0] : $this->meta['size'];
    }

    public function count(?string $level = null): int
    {
        if ($level === null) {
            return $this->meta['count'];
        }

        return $this->meta['levels'][self::levelCode($level)] ?? 0;
    }

    /** @return array<string, int> */
    public function levelCounts(): array
    {
        $out = [];
        foreach (self::LEVELS as $code => $name) {
            $out[$name] = $this->meta['levels'][$code] ?? 0;
        }

        return $out;
    }

    /** Bytes of the log that are covered by the index. */
    public function indexedSize(): int
    {
        return $this->meta['size'];
    }

    /** @return array{0: int, 1: int} [start offset, level code] */
    public function record(int $n): array
    {
        [$offsets, $levels] = $this->records($n, $n);

        return [$offsets[0], $levels[0]];
    }

    /**
     * Records for entries $from..$to (inclusive) in one read.
     *
     * @return array{0: int[], 1: int[]}
     */
    public function records(int $from, int $to): array
    {
        if ($from < 0 || $to >= $this->meta['count'] || $from > $to) {
            throw new RuntimeException('Entry number out of range.');
        }

        $fh = $this->entriesReader();
        fseek($fh, $from * self::RECORD_BYTES);
        $bytes = (string) fread($fh, ($to - $from + 1) * self::RECORD_BYTES);

        $offsets = [];
        $levels = [];
        $len = strlen($bytes);
        for ($i = 0; $i + self::RECORD_BYTES <= $len; $i += self::RECORD_BYTES) {
            $offsets[] = unpack('J', $bytes, $i)[1];
            $levels[] = ord($bytes[$i + 8]);
        }

        if (count($offsets) !== $to - $from + 1) {
            throw new RuntimeException('Log index is damaged. Rebuild it with "php artisan log-lens:index --fresh".');
        }

        return [$offsets, $levels];
    }

    /** Entry number of the $k-th entry (0 based) with the given level. */
    public function entryNumberForLevel(string $level, int $k): int
    {
        $code = self::levelCode($level);
        if ($k < 0 || $k >= ($this->meta['levels'][$code] ?? 0)) {
            throw new RuntimeException('Entry number out of range.');
        }

        $fh = $this->levelHandles[$code] ??= $this->openReader($this->levelPath($code));
        fseek($fh, $k * 4);

        return unpack('N', (string) fread($fh, 4))[1];
    }

    /** Entry number that contains byte $offset (binary search on disk). */
    public function entryContaining(int $offset): int
    {
        $lo = 0;
        $hi = $this->meta['count'] - 1;
        if ($hi < 0) {
            throw new RuntimeException('Log index is empty.');
        }

        $fh = $this->entriesReader();
        while ($lo < $hi) {
            $mid = ($lo + $hi + 1) >> 1;
            fseek($fh, $mid * self::RECORD_BYTES);
            $start = unpack('J', (string) fread($fh, 8))[1];
            if ($start <= $offset) {
                $lo = $mid;
            } else {
                $hi = $mid - 1;
            }
        }

        return $lo;
    }

    /** Remove every index file for this log. */
    public function destroy(): void
    {
        $this->reset();
        @unlink($this->dir.'/lock');
        @rmdir($this->dir);
    }

    private function scan(float $budgetSeconds): array
    {
        $deadline = microtime(true) + $budgetSeconds;
        $this->meta = $this->loadMeta();

        clearstatcache(true, $this->logPath);
        $stat = @stat($this->logPath);
        if ($stat === false) {
            $this->reset();

            return ['complete' => true, 'progress' => 1.0];
        }
        $size = (int) $stat['size'];

        $log = fopen($this->logPath, 'rb');
        if ($log === false) {
            throw new RuntimeException('Cannot read the log file.');
        }

        try {
            // Rotated file, or masking rules changed (issues and skip index hold masked text): start over.
            if ($this->rotated($log, $stat) || $this->meta['mask_sig'] !== $this->maskSignature()) {
                $this->reset();
            }
            $this->repair();

            $pos = $this->meta['size'];
            $midLine = $this->meta['mid_line'];
            $count = $this->meta['count'];
            $levels = $this->meta['levels'];
            $complete = true;

            $entries = null;
            $levelWriters = [];
            $startPos = $pos;
            // Issues must move forward together with the index, even through chunks without
            // warnings; otherwise sizes would differ and the counts would be reset.
            $issuesLoaded = $this->issues !== null && $pos < $size;
            if ($issuesLoaded) {
                $this->issues->load($startPos);
            }
            while ($pos < $size) {
                // Always do at least one chunk so every call makes progress.
                if ($pos > $startPos && microtime(true) >= $deadline) {
                    $complete = false;
                    break;
                }

                fseek($log, $pos);
                $data = fread($log, min($this->chunkSize, $size - $pos));
                if ($data === false || $data === '') {
                    break;
                }

                $len = strlen($data);
                $lastNewline = strrpos($data, "\n");
                if ($lastNewline === false) {
                    if ($pos + $len >= $size) {
                        break; // Last line is still being written. Wait for its newline.
                    }
                    $usable = $len; // One very long line: keep going mid-line.
                } else {
                    $usable = $lastNewline + 1;
                }
                $chunk = $usable === $len ? $data : substr($data, 0, $usable);
                unset($data);

                if (preg_match_all(self::HEADER_PATTERN, $chunk, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === false) {
                    // PCRE limit hit. Never drop the chunk silently: check each line start on its own.
                    $matches = $this->matchLineByLine($chunk);
                }

                $records = '';
                $levelBuffers = [];

                // Text before the first header still becomes an entry.
                if ($pos === 0 && $count === 0 && ($matches === [] || $matches[0][0][1] !== 0)) {
                    $records .= pack('J', 0)."\0";
                    $levelBuffers[0] = pack('N', $count);
                    $levels[0]++;
                    $count++;
                }

                $headers = [];
                foreach ($matches as $match) {
                    $offset = $match[0][1];
                    if ($offset === 0 && $midLine) {
                        continue; // Chunk starts in the middle of a line, not a real header.
                    }
                    $level = self::levelCode($match[1][0]);
                    $records .= pack('J', $pos + $offset).chr($level);
                    $levelBuffers[$level] = ($levelBuffers[$level] ?? '').pack('N', $count);
                    $levels[$level]++;
                    $headers[] = [$offset, $level, $count];
                    $count++;
                }

                // Top issues: group tracked levels using the text already in memory.
                if ($issuesLoaded) {
                    for ($h = 0, $hc = count($headers); $h < $hc; $h++) {
                        [$offset, $level, $number] = $headers[$h];
                        if (! $this->issues->tracks($level)) {
                            continue;
                        }
                        $stop = $h + 1 < $hc ? $headers[$h + 1][0] : strlen($chunk);
                        $this->issues->add(substr($chunk, $offset, min($stop - $offset, self::ISSUE_SAMPLE_BYTES)), $number, $level);
                    }
                }
                unset($matches, $chunk, $headers);

                if ($records !== '') {
                    $entries ??= $this->openWriter($this->entriesPath());
                    fwrite($entries, $records);
                    foreach ($levelBuffers as $level => $buffer) {
                        $levelWriters[$level] ??= $this->openWriter($this->levelPath($level));
                        fwrite($levelWriters[$level], $buffer);
                    }
                }

                $pos += $usable;
                $midLine = $lastNewline === false;
            }

            foreach (array_filter([$entries, ...$levelWriters]) as $writer) {
                fflush($writer);
                fclose($writer);
            }

            // Written before meta: if we crash in between, sizes differ and counting restarts (never double counts).
            if ($issuesLoaded) {
                $this->issues->save($pos);
            }

            $meta = $this->meta;
            if ($meta['head_len'] < self::HEAD_BYTES) {
                $headLen = min(self::HEAD_BYTES, $size);
                fseek($log, 0);
                $meta['head'] = $headLen > 0 ? sha1((string) fread($log, $headLen)) : '';
                $meta['head_len'] = $headLen;
            }

            $meta['inode'] = (int) $stat['ino'];
            $meta['size'] = $pos;
            $meta['mid_line'] = $midLine;
            $meta['count'] = $count;
            $meta['levels'] = $levels;
            $meta['file_size'] = $size;
            $this->saveMeta($meta);

            return [
                'complete' => $complete,
                'progress' => $complete ? 1.0 : ($size > 0 ? $pos / $size : 1.0),
            ];
        } finally {
            fclose($log);
        }
    }

    /** Same result shape as preg_match_all(PREG_SET_ORDER | PREG_OFFSET_CAPTURE), one bounded match per line. */
    private function matchLineByLine(string $chunk): array
    {
        $matches = [];
        $length = strlen($chunk);
        $offset = 0;
        while ($offset < $length) {
            if ($chunk[$offset] === '['
                && preg_match(self::HEADER_PATTERN, substr($chunk, $offset, self::HEADER_MAX_BYTES), $m, PREG_OFFSET_CAPTURE) === 1) {
                $matches[] = [[$m[0][0], $offset], [$m[1][0], $offset + $m[1][1]]];
            }
            $newline = strpos($chunk, "\n", $offset);
            if ($newline === false) {
                break;
            }
            $offset = $newline + 1;
        }

        return $matches;
    }

    /** True if the log was rotated, truncated or replaced since the last scan. */
    private function rotated($log, array $stat): bool
    {
        if ($this->meta['size'] === 0 && $this->meta['count'] === 0) {
            return false;
        }

        if ($this->meta['inode'] !== (int) $stat['ino'] || (int) $stat['size'] < $this->meta['size']) {
            return true;
        }

        if ($this->meta['head_len'] > 0) {
            fseek($log, 0);

            return sha1((string) fread($log, $this->meta['head_len'])) !== $this->meta['head'];
        }

        return false;
    }

    /** Drop bytes written after the last saved meta (crash in the middle of a scan). */
    private function repair(): void
    {
        $expected = [$this->entriesPath() => $this->meta['count'] * self::RECORD_BYTES];
        foreach ($this->meta['levels'] as $code => $n) {
            $expected[$this->levelPath($code)] = $n * 4;
        }

        foreach ($expected as $path => $bytes) {
            clearstatcache(true, $path);
            $actual = is_file($path) ? filesize($path) : 0;
            if ($actual === $bytes) {
                continue;
            }
            if ($actual < $bytes) {
                $this->reset(); // Missing data. Start over.

                return;
            }
            $fh = fopen($path, 'r+b');
            ftruncate($fh, $bytes);
            fclose($fh);
        }
    }

    /** Blocks depend on the block size and must not outnumber what the file holds. */
    private function finishedBlocks(): int
    {
        $usable = $this->meta['size'] - self::BLOCK_OVERLAP;

        return $usable < $this->blockSize ? 0 : intdiv($usable, $this->blockSize);
    }

    private function repairBlocks(): void
    {
        if ($this->meta['block_size'] !== $this->blockSize) {
            $this->dropBlocks();
            $this->meta['block_size'] = $this->blockSize;
        }

        // Both files only grow together with meta; extra bytes come from a crash and are cut off.
        foreach ([[$this->blocksPath(), $this->meta['blocks'] * self::BLOOM_BYTES, self::BLOOM_BYTES],
            [$this->spansPath(), $this->meta['spans'] * self::SPAN_BYTES, self::SPAN_BYTES]] as [$path, $expected, $unit]) {
            clearstatcache(true, $path);
            $actual = is_file($path) ? filesize($path) : 0;
            if ($actual < $expected || $actual % $unit !== 0) {
                $this->dropBlocks();

                return;
            }
            if ($actual > $expected) {
                $fh = fopen($path, 'r+b');
                ftruncate($fh, $expected);
                fclose($fh);
            }
        }
    }

    private function dropBlocks(): void
    {
        $this->closeReaders();
        @unlink($this->blocksPath());
        @unlink($this->spansPath());
        @unlink($this->spansPath());
        $this->meta['blocks'] = 0;
        $this->meta['spans'] = 0;
    }

    private function spansPath(): string
    {
        return $this->dir.'/secrets.bin';
    }

    private function maskSignature(): string
    {
        return $this->secrets?->signature() ?? '';
    }

    private function blocksPath(): string
    {
        return $this->dir.'/blocks.bin';
    }

    private static function trigramMap(): array
    {
        return self::$trigramMap ??= array_flip(str_split(self::TRIGRAM_CHARS));
    }

    /**
     * Saved top issues, or null if none were recorded yet.
     *
     * The file may be one scan ahead of the meta we loaded (another request is between
     * writing issues.json and meta.json). That is still the best answer, so it is
     * returned instead of nothing. A stale file is reset by the next scan (IssueTracker::load).
     */
    public function issues(): ?array
    {
        return IssueTracker::readFile($this->dir.'/issues.json');
    }

    private function reset(): void
    {
        $this->closeReaders();
        @unlink($this->dir.'/meta.json'); // first: other requests must not trust it while the rest is deleted
        @unlink($this->dir.'/issues.json');
        @unlink($this->blocksPath());
        @unlink($this->spansPath());
        @unlink($this->entriesPath());
        foreach (array_keys(self::LEVELS) as $code) {
            @unlink($this->levelPath($code));
        }
        $this->meta = $this->freshMeta();
    }

    private function progress(): float
    {
        $size = $this->meta['file_size'] ?? 0;

        return $size > 0 ? min(1.0, $this->meta['size'] / $size) : 0.0;
    }

    private function freshMeta(): array
    {
        return [
            'version' => self::VERSION,
            'inode' => null,
            'size' => 0,
            'file_size' => 0,
            'mid_line' => false,
            'count' => 0,
            'levels' => array_fill(0, count(self::LEVELS), 0),
            'head' => '',
            'head_len' => 0,
            'blocks' => 0,
            'spans' => 0,
            'block_size' => $this->blockSize,
            'mask_sig' => $this->maskSignature(),
        ];
    }

    private function loadMeta(): array
    {
        $path = $this->dir.'/meta.json';
        $raw = is_file($path) ? @file_get_contents($path) : false;
        $meta = $raw ? json_decode($raw, true) : null;

        if (! is_array($meta) || ($meta['version'] ?? null) !== self::VERSION) {
            return $this->freshMeta();
        }

        return $meta + $this->freshMeta();
    }

    private function saveMeta(array $meta): void
    {
        $tmp = $this->dir.'/meta.json.'.bin2hex(random_bytes(4));
        file_put_contents($tmp, json_encode($meta, JSON_THROW_ON_ERROR));
        rename($tmp, $this->dir.'/meta.json');
        $this->meta = $meta;
        $this->closeReaders();
    }

    private function ensureDir(): void
    {
        if (! is_dir($this->dir) && ! @mkdir($this->dir, 0755, true) && ! is_dir($this->dir)) {
            throw new RuntimeException('Cannot create the log index directory.');
        }

        $parent = dirname($this->dir);
        if (! is_file($parent.'/.gitignore')) {
            @file_put_contents($parent.'/.gitignore', "*\n!.gitignore\n");
        }
    }

    private function entriesPath(): string
    {
        return $this->dir.'/entries.bin';
    }

    private function levelPath(int $code): string
    {
        return $this->dir.'/level-'.$code.'.bin';
    }

    /** @return resource */
    private function entriesReader()
    {
        return $this->entriesHandle ??= $this->openReader($this->entriesPath());
    }

    /** @return resource */
    private function openReader(string $path)
    {
        $fh = @fopen($path, 'rb');
        if ($fh === false) {
            clearstatcache(true, $path);
            throw is_file($path)
                ? new RuntimeException('Cannot read the log index.')
                : new IndexMissing('Log index is missing. Reload the page to rebuild it.');
        }

        return $fh;
    }

    /** @return resource */
    private function openWriter(string $path)
    {
        $fh = fopen($path, 'ab');
        if ($fh === false) {
            throw new RuntimeException('Cannot write the log index.');
        }

        return $fh;
    }

    private function closeReaders(): void
    {
        foreach (array_filter([$this->entriesHandle, $this->blocksHandle, $this->logHandle, $this->spansHandle, ...$this->levelHandles]) as $fh) {
            @fclose($fh);
        }
        $this->entriesHandle = null;
        $this->blocksHandle = null;
        $this->spansHandle = null;
        $this->logHandle = null;
        $this->levelHandles = [];
    }
}
