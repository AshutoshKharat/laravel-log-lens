<?php

namespace Ashtra\LogLens\Index;

use Ashtra\LogLens\Secrets\SecretScanner;
use RuntimeException;

/**
 * Reads entries from the log by entry number, using the index for offsets.
 *
 * read()  small rows for lists: header, one-line summary, exception class, file and line.
 *         Only the first $previewBytes of each entry are read, so pages stay fast.
 * full()  one entry with its whole text (up to $maxEntryBytes), loaded when a row is opened.
 */
final class EntryReader
{
    private EntryParser $parser;

    public function __construct(
        private int $previewBytes = 16384,
        private int $maxEntryBytes = 5242880,
        ?string $basePath = null,
        private ?SecretScanner $secrets = null,
    ) {
        $this->parser = new EntryParser($basePath, $secrets);
    }

    /**
     * @param  int[]  $numbers
     * @return array<int, array<string, mixed>>
     */
    public function read(LogIndex $index, string $logPath, array $numbers): array
    {
        if ($numbers === []) {
            return [];
        }

        return $this->withFile($logPath, function ($fh) use ($index, $logPath, $numbers) {
            $tailEnd = $this->tailEnd($fh, $logPath, $index);
            $out = [];
            foreach ($numbers as $n) {
                [$start, $level, $length] = $this->bounds($index, $n, $tailEnd);
                $raw = $this->readBytes($fh, $start, min($length, $this->previewBytes));
                $out[] = $this->row($n, $start, $level, $length, $raw)[0];
            }

            return $out;
        });
    }

    /** One entry with its whole text (capped at $maxEntryBytes). */
    public function full(LogIndex $index, string $logPath, int $n): array
    {
        return $this->withFile($logPath, function ($fh) use ($index, $logPath, $n) {
            [$start, $level, $length] = $this->bounds($index, $n, $this->tailEnd($fh, $logPath, $index));
            $raw = $this->readBytes($fh, $start, min($length, $this->maxEntryBytes));
            $truncated = $length > strlen($raw);

            [$row, $body] = $this->row($n, $start, $level, $length, $raw);
            $row['message'] = $this->parser->mask($truncated ? $body : rtrim($body, "\r\n "))[0];
            $row['truncated'] = $truncated;
            // Parsed from the masked text, so frames and context never show a secret.
            $row['details'] = $this->parser->details($row['message']);

            return $row;
        });
    }

    private function withFile(string $logPath, callable $fn): mixed
    {
        $fh = @fopen($logPath, 'rb');
        if ($fh === false) {
            throw new RuntimeException('Cannot read the log file.');
        }

        try {
            return $fn($fh);
        } finally {
            fclose($fh);
        }
    }

    /** @return array{0: int, 1: int, 2: int} [start offset, level code, length in bytes] */
    private function bounds(LogIndex $index, int $n, int $tailEnd): array
    {
        if ($n + 1 < $index->count()) {
            [$offsets, $levels] = $index->records($n, $n + 1);
            $end = $offsets[1];
        } else {
            [$offsets, $levels] = $index->records($n, $n);
            $end = $tailEnd;
        }

        return [$offsets[0], $levels[0], max(0, $end - $offsets[0])];
    }

    private function readBytes($fh, int $start, int $length): string
    {
        if ($length <= 0) {
            return '';
        }
        fseek($fh, $start);

        return (string) fread($fh, $length);
    }

    /**
     * End of the last entry. Bytes after the indexed part belong to it, unless
     * they start a new entry that is still being written. Continuation lines
     * like "[stacktrace]" also start with "[", so the full header is checked.
     */
    private function tailEnd($fh, string $logPath, LogIndex $index): int
    {
        clearstatcache(true, $logPath);
        $size = (int) @filesize($logPath);
        $indexed = $index->indexedSize();

        if ($size <= $indexed) {
            return $indexed;
        }

        fseek($fh, $indexed);
        $head = (string) fread($fh, 256);

        return preg_match(EntryParser::HEADER, $head) === 1 ? $indexed : $size;
    }

    /** @return array{0: array<string, mixed>, 1: string} [row, message body] */
    private function row(int $n, int $start, int $level, int $length, string $raw): array
    {
        [$fields, $body] = $this->parser->summarize($raw);

        return [[
            'n' => $n,
            'offset' => $start,
            'level' => LogIndex::LEVELS[$level] ?? 'unknown',
            'datetime' => $fields['datetime'],
            'channel' => $fields['channel'],
            'summary' => $fields['summary'],
            'exception' => $fields['exception'],
            'file' => $fields['file'],
            'line' => $fields['line'],
            'bytes' => $length,
            'secrets' => $fields['secrets'],
        ], $body];
    }
}
