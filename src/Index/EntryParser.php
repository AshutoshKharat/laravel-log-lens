<?php

namespace Ashtra\LogLens\Index;

use Ashtra\LogLens\Secrets\SecretScanner;

/**
 * Parses one Laravel / Monolog log entry. Shared by the reader (rows, opened
 * entries) and the indexer (top issues), so both see entries the same way.
 *
 * All regexes use bounded quantifiers, so crafted lines stay cheap.
 */
final class EntryParser
{
    public const HEADER = '/^\[([^\]\n]{10,60})\] ([\w.-]{1,100})\.([A-Za-z]{3,9}): ?/';

    /** Laravel exception context: [object] (Class(code: 0): message at /path/File.php:123) */
    private const EXCEPTION_MARKER = '"exception":"[object] (';
    private const EXCEPTION_CLASS = '/^\[object\] \(([\w\\\\]{1,300})\(code: /';
    private const EXCEPTION_AT = '/ at ((?:[A-Za-z]:)?[^\s"]{1,500}?):(\d{1,7})\)/';

    /** Plain PHP errors: "... in /path/File.php on line 12" or "in /path/File.php:12" */
    private const PHP_ERROR_AT = '/ in ((?:[A-Za-z]:)?[^\s"]{1,500}?\.php)(?::| on line )(\d{1,7})\b/';

    /** Stack frame: "#3 /path/File.php(42): Class->method()" or "#4 [internal function]: ..." or "#5 {main}" */
    private const FRAME = '/^#(\d{1,5}) (?:(.{1,500}?)\((\d{1,7})\): (.{0,2000})|\[internal function\]: (.{0,2000})|(\{main\}))$/';

    public const SUMMARY_CHARS = 500;

    private string $basePath;

    /** @var array<string, string> */
    private array $maskCache = [];

    public function __construct(?string $basePath = null, private ?SecretScanner $secrets = null)
    {
        $this->basePath = $basePath === null ? '' : rtrim(str_replace('\\', '/', $basePath), '/').'/';
    }

    /**
     * Row fields for one entry (masked).
     *
     * @return array{0: array<string, mixed>, 1: string} [fields, message body (not masked)]
     */
    public function summarize(string $raw): array
    {
        // Logs can hold any bytes (user input, binary data, a cut multibyte char).
        // Invalid UTF-8 would make the JSON response fail and hide the whole page.
        $raw = self::scrub($raw);

        $datetime = null;
        $channel = null;
        $body = $raw;
        if (preg_match(self::HEADER, $raw, $m) === 1) {
            $datetime = $m[1];
            $channel = $m[2];
            $body = substr($raw, strlen($m[0]));
        }

        [$exception, $file, $line, $contextStart] = $this->location($body);
        [$summary, $found] = $this->mask($this->firstLine($body, $contextStart));
        // Every field shown in a row is masked, not only the message.
        [$exception, $inClass] = $exception === null ? [null, []] : $this->mask($exception);
        [$file, $inFile] = $file === null ? [null, []] : $this->mask($file);
        $found = array_values(array_unique(array_merge($found, $inClass, $inFile, $this->mask($body)[1])));

        return [[
            'datetime' => $datetime,
            'channel' => $channel,
            'summary' => $this->shorten($summary),
            'exception' => $exception,
            'file' => $file,
            'line' => $line,
            'secrets' => $found,
        ], $body];
    }

    /**
     * Cheap version of summarize() for the indexer: only the fields a group needs,
     * masking only those short strings (not the whole body).
     *
     * @return array{datetime: ?string, summary: string, exception: ?string, file: ?string, line: ?int}
     */
    public function issueFields(string $raw): array
    {
        $raw = self::scrub($raw);
        $datetime = null;
        $body = $raw;
        if (preg_match(self::HEADER, $raw, $m) === 1) {
            $datetime = $m[1];
            $body = substr($raw, strlen($m[0]));
        }
        [$exception, $file, $line, $contextStart] = $this->location($body);

        return [
            'datetime' => $datetime,
            'summary' => $this->shorten($this->mask($this->firstLine($body, $contextStart))[0]),
            // Class and file repeat across thousands of entries: masked once each.
            'exception' => $exception === null ? null : $this->maskRepeated($exception),
            'file' => $file === null ? null : $this->maskRepeated($file),
            'line' => $line,
        ];
    }

    /**
     * Groups similar entries. Exceptions group by class + file + line. Other
     * messages group by their text with numbers, ids and quoted values removed.
     *
     * @param  array<string, mixed>  $fields  from summarize()
     * @return array{key: string, title: string}
     */
    public function fingerprint(array $fields): array
    {
        if ($fields['exception'] !== null || $fields['file'] !== null) {
            $title = trim(($fields['exception'] ?? 'Error').' at '.($fields['file'] ?? '?').':'.($fields['line'] ?? '?'));

            return ['key' => substr(sha1('x|'.$title), 0, 16), 'title' => $title];
        }

        // Monolog appends " {context} [extra]" to the message; it is data, not the kind of problem.
        $text = $this->normalize($this->withoutContext((string) $fields['summary']));

        return ['key' => substr(sha1('m|'.$text), 0, 16), 'title' => $text];
    }

    /** "Order placed {"id":5} []" -> "Order placed". Only a trailing, valid JSON object counts as context. */
    private function withoutContext(string $text): string
    {
        $text = preg_replace('/ \[\]$/', '', rtrim($text)) ?? $text;
        if (! str_ends_with($text, '}') || ($start = strrpos($text, ' {')) === false) {
            return $text;
        }
        $json = substr($text, $start + 1);

        return strlen($json) <= 65536 && is_array(json_decode($json, true, 16)) ? rtrim(substr($text, 0, $start)) : $text;
    }

    /** "Order 4821 failed for 3f2a...c9" -> "Order # failed for *" */
    public function normalize(string $text): string
    {
        $text = preg_replace([
            '/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i',
            '/\b[0-9a-f]{12,128}\b/i',
            '/"[^"\n]{0,300}"/',
            "/'[^'\n]{0,300}'/",
            '/\d+(?:[.,:]\d+)*/',
            '/\s+/',
        ], ['*', '*', '"…"', "'…'", '#', ' '], $text) ?? $text;

        return mb_substr(trim($text), 0, 200);
    }

    /**
     * Structured view of a (masked) message body: stack frames, extra context
     * and previous exceptions. Missing parts are empty.
     *
     * @return array{frames: array, previous: array, context: ?array}
     */
    public function details(string $body): array
    {
        $frames = [];
        $previous = [];
        $current = &$frames;

        foreach (explode("\n", $body) as $lineText) {
            $lineText = rtrim($lineText, "\r");
            if (str_starts_with($lineText, '[previous exception] [object] (')) {
                $region = substr($lineText, strlen('[previous exception] '));
                $class = preg_match(self::EXCEPTION_CLASS, $region, $c) === 1 ? $this->unescape($c[1]) : null;
                $file = null;
                $line = null;
                if (preg_match_all(self::EXCEPTION_AT, $region, $all, PREG_SET_ORDER) > 0) {
                    $last = end($all);
                    $file = $this->relative($this->unescape($last[1]));
                    $line = (int) $last[2];
                }
                $message = preg_replace('/^\[object\] \([\w\\\\]{1,300}\(code: [^)]{0,50}\): /', '', $region) ?? $region;
                $message = preg_replace('/ at (?:[A-Za-z]:)?[^\s"]{1,500}:\d{1,7}\)$/', '', $message) ?? $message;
                unset($current);
                $previous[] = ['exception' => $class, 'message' => mb_substr($message, 0, 2000), 'file' => $file, 'line' => $line, 'frames' => []];
                $current = &$previous[count($previous) - 1]['frames'];

                continue;
            }

            if (strlen($lineText) > 2600 || $lineText === '' || $lineText[0] !== '#' || preg_match(self::FRAME, $lineText, $m) !== 1) {
                continue;
            }

            if (($m[6] ?? '') === '{main}') {
                $current[] = ['n' => (int) $m[1], 'file' => null, 'line' => null, 'call' => '{main}', 'vendor' => true];
            } elseif (($m[5] ?? '') !== '') {
                $current[] = ['n' => (int) $m[1], 'file' => null, 'line' => null, 'call' => $this->unescape($m[5]), 'vendor' => true];
            } else {
                $file = $this->relative($this->unescape($m[2]));
                $current[] = [
                    'n' => (int) $m[1],
                    'file' => $file,
                    'line' => (int) $m[3],
                    'call' => $this->unescape($m[4]),
                    'vendor' => $this->isVendor($file),
                ];
            }
        }
        unset($current);

        return ['frames' => $frames, 'previous' => $previous, 'context' => $this->context($body)];
    }

    /**
     * Finds the exception class and the file and line where it was thrown.
     *
     * @return array{0: ?string, 1: ?string, 2: ?int, 3: ?int} [class, file, line, offset where the exception context starts]
     */
    public function location(string $body): array
    {
        $marker = strpos($body, self::EXCEPTION_MARKER);
        if ($marker !== false) {
            $from = $marker + strlen(self::EXCEPTION_MARKER) - strlen('[object] (');
            // The thrown exception ends before its stack trace (or the context end when traces are off).
            $to = strpos($body, "\n[stacktrace]", $from);
            if ($to === false) {
                $close = strpos($body, ')"}', $from);
                $to = $close === false ? strlen($body) : $close + 1;
            }
            $region = substr($body, $from, $to - $from);

            $class = preg_match(self::EXCEPTION_CLASS, $region, $c) === 1 ? $this->unescape($c[1]) : null;
            $file = null;
            $line = null;
            // The message can itself contain " at x:1)", so the last match is the real location.
            if (preg_match_all(self::EXCEPTION_AT, $region, $all, PREG_SET_ORDER) > 0) {
                $last = end($all);
                $file = $this->relative($this->unescape($last[1]));
                $line = (int) $last[2];
            }

            $contextStart = strrpos(substr($body, 0, $marker), ' {');

            return [$class, $file, $line, $contextStart === false ? $marker : $contextStart];
        }

        $firstLine = strtok($body, "\n");
        if ($firstLine !== false && preg_match(self::PHP_ERROR_AT, $firstLine, $p) === 1) {
            return [null, $this->relative($p[1]), (int) $p[2], null];
        }

        return [null, null, null, null];
    }

    /** @return array{0: string, 1: string[]} */
    public function mask(string $text): array
    {
        return $this->secrets === null ? [$text, []] : $this->secrets->mask($text);
    }

    /** mask() for short strings that repeat (exception classes, file paths). Same result, cached. */
    private function maskRepeated(string $text): string
    {
        if ($this->secrets === null || strlen($text) > 1024) {
            return $this->mask($text)[0];
        }
        if (! isset($this->maskCache[$text])) {
            if (count($this->maskCache) >= 2048) {
                $this->maskCache = [];
            }
            $this->maskCache[$text] = $this->secrets->mask($text)[0];
        }

        return $this->maskCache[$text];
    }

    /** Valid UTF-8 is returned as is: checking is ~25x cheaper than mb_scrub() on every entry. */
    private static function scrub(string $text): string
    {
        return mb_check_encoding($text, 'UTF-8') ? $text : mb_scrub($text, 'UTF-8');
    }

    public function relative(string $path): string
    {
        if ($this->basePath !== '' && str_starts_with(str_replace('\\', '/', $path), $this->basePath)) {
            return substr($path, strlen($this->basePath));
        }

        return $path;
    }

    /**
     * Extra context keys logged with the message, e.g. {"userId":5,"exception":...} -> {"userId":5}.
     * Only a flat, valid JSON object on the first line is shown; anything else stays in the raw text.
     */
    private function context(string $body): ?array
    {
        $first = strtok($body, "\n");
        if ($first === false) {
            return null;
        }

        $marker = strpos($first, self::EXCEPTION_MARKER);
        if ($marker !== false) {
            $start = strrpos(substr($first, 0, $marker), ' {');
            if ($start === false) {
                return null;
            }
            $json = rtrim(substr($first, $start + 1, $marker - $start - 1), ',').'}';
        } else {
            // Monolog line format ends with " {context} [extra]"; take the last object before that.
            $trimmed = preg_replace('/ \[\]$/', '', rtrim($first)) ?? $first;
            $start = strrpos($trimmed, ' {');
            if ($start === false || ! str_ends_with($trimmed, '}')) {
                return null;
            }
            $json = substr($trimmed, $start + 1);
        }

        if (strlen($json) > 65536) {
            return null;
        }
        $data = json_decode($json, true, 16);

        // A JSON object, not a list (array_is_list() needs PHP 8.1).
        return is_array($data) && $data !== [] && array_keys($data) !== range(0, count($data) - 1) ? $data : null;
    }

    private function isVendor(string $file): bool
    {
        $file = str_replace('\\', '/', $file);

        return str_starts_with($file, 'vendor/') || str_contains($file, '/vendor/') || str_starts_with($file, 'bootstrap/cache/');
    }

    /** First line of the message, without the trailing context JSON. */
    private function firstLine(string $body, ?int $contextStart): string
    {
        $text = $contextStart === null ? $body : substr($body, 0, $contextStart);
        $newline = strpos($text, "\n");

        return trim($newline === false ? $text : substr($text, 0, $newline));
    }

    /** Shortened after masking, so a cut can never leave half a secret visible. */
    private function shorten(string $text): string
    {
        return mb_strlen($text) > self::SUMMARY_CHARS ? mb_substr($text, 0, self::SUMMARY_CHARS).'…' : $text;
    }

    /** Monolog JSON-escapes backslashes in class names and Windows paths. */
    private function unescape(string $value): string
    {
        return str_replace('\\\\', '\\', $value);
    }
}
