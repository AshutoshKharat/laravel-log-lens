<?php

namespace Ashtra\LogLens\Secrets;

/**
 * Finds and masks secrets (API keys, tokens, passwords, private keys) in log text.
 *
 * Rules are in the style of gitleaks, written for PHP PCRE with bounded
 * quantifiers so crafted log lines cannot cause heavy backtracking. A cheap
 * keyword check runs first, so most rules never touch a given text.
 *
 * Group "s" is the secret. Text matched outside it (a public prefix such as
 * "ghp_" or "AKIA", or "password=") stays visible so you can tell what leaked.
 */
final class SecretScanner
{
    /** Longest span plus prefix a rule can match. Secret spans never cross a log entry header. */
    public const MAX_SECRET_BYTES = 16384;

    /** @var array<string, array{keywords: string[], ci: bool, patterns: string[], requires?: array<int, string>}> */
    private const RULES = [
        'private-key' => [
            'keywords' => ['PRIVATE KEY'], 'ci' => false,
            // Key bodies (base64, also with JSON-escaped "\n") never contain [ ] or quotes, so the
            // match stops before the next log entry header ("\n[2026-...") or the end of a JSON string.
            // A span therefore always stays inside one entry.
            'patterns' => ['/-----BEGIN[A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-----(?<s>[^\[\]"\']{1,16384}?(?=-----END[A-Z ]{0,30}PRIVATE KEY)|[^\[\]"\']{1,16384})/'],
        ],
        'aws-access-key' => [
            'keywords' => ['AKIA', 'ASIA', 'ABIA', 'ACCA'], 'ci' => false,
            'patterns' => ['/\b(?:AKIA|ASIA|ABIA|ACCA)(?<s>[A-Z0-9]{16})\b/'],
        ],
        'github-token' => [
            'keywords' => ['gh', 'github_pat_'], 'ci' => false,
            'patterns' => ['/\bgh[pousr]_(?<s>[A-Za-z0-9]{36,255})\b/', '/\bgithub_pat_(?<s>[A-Za-z0-9_]{22,255})/'],
        ],
        'gitlab-token' => [
            'keywords' => ['glpat-'], 'ci' => false,
            'patterns' => ['/\bglpat-(?<s>[A-Za-z0-9_-]{20,64})/'],
        ],
        'stripe-key' => [
            'keywords' => ['_live_', '_test_'], 'ci' => false,
            'patterns' => ['/\b(?:sk|rk)_(?:live|test)_(?<s>[A-Za-z0-9]{10,99})\b/'],
        ],
        'razorpay-key' => [
            'keywords' => ['rzp_'], 'ci' => false,
            'patterns' => ['/\brzp_(?:live|test)_(?<s>[A-Za-z0-9]{14,40})\b/'],
        ],
        'slack-token' => [
            'keywords' => ['xox', 'hooks.slack.com'], 'ci' => false,
            'patterns' => ['/\bxox[baprse]-(?<s>[A-Za-z0-9-]{10,250})/', '/hooks\.slack\.com\/services\/(?<s>[A-Za-z0-9\/_-]{20,120})/'],
        ],
        'google-api-key' => [
            'keywords' => ['AIza'], 'ci' => false,
            'patterns' => ['/\bAIza(?<s>[0-9A-Za-z_-]{35})/'],
        ],
        'ai-api-key' => [
            'keywords' => ['sk-'], 'ci' => false,
            'patterns' => ['/\bsk-(?:ant-[a-z0-9]{2,8}-|proj-|svcacct-|admin-)?(?<s>[A-Za-z0-9_-]{32,250})/'],
        ],
        'sendgrid-key' => [
            'keywords' => ['SG.'], 'ci' => false,
            'patterns' => ['/\bSG\.(?<s>[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})/'],
        ],
        'jwt' => [
            'keywords' => ['eyJ'], 'ci' => false,
            'patterns' => ['/\beyJ(?<s>[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{8,2000})/'],
        ],
        'bearer-token' => [
            'keywords' => ['bearer'], 'ci' => true,
            'patterns' => ['/\b[Bb]earer\s{1,5}(?<s>[A-Za-z0-9._~+\/=-]{20,4000})/'],
        ],
        'laravel-app-key' => [
            'keywords' => ['base64:'], 'ci' => false,
            'patterns' => ['/\bbase64:(?<s>[A-Za-z0-9+\/]{43}=)/'],
        ],
        'url-credentials' => [
            'keywords' => ['://'], 'ci' => false,
            'patterns' => ['/\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:\/@"\']{1,100}:(?<s>[^\s@\/"\']{1,200})@/i'],
            // The pattern cannot start at a fixed character (scheme first), so PCRE tries every byte.
            // This cheaper one starts at ":" and is a necessary condition: no hit, no full scan.
            'requires' => ['/:\/\/[^\s:\/@"\']{1,100}:[^\s@\/"\']{1,200}@/'],
        ],
        'credential' => [
            'keywords' => ['pass', 'pwd', 'secret', 'key', 'token'], 'ci' => true,
            'patterns' => ['/["\']?\b(?:[a-z_]{0,20}(?:password|passwd|pwd)|secret|client_secret|api_?key|access_?token|auth_?token|refresh_?token|private_?key)["\']?\s{0,3}(?:=>|[:=])\s{0,3}["\']?(?!(?:null|true|false)\b)(?<s>[^\s"\',;&{}\[\]]{4,200})/i'],
            // Every name above ends in one of these words, followed by the same separator.
            'requires' => ['/(?:passwd|password|pwd|secret|key|token)["\']?\s{0,3}(?:=>|[:=])/i'],
        ],
    ];

    private const RULES_VERSION = 'v3'; // v2: e-mail "%40", lower case PAN. v3: e-mail with a digit or "_" after the domain

    /** Personal data rules (opt-in per rule, see config "pii"). */
    public const PII_RULES = ['email', 'phone', 'pan', 'aadhaar', 'card'];

    /**
     * Personal data. Same shape as RULES plus an optional checksum ("validate") that
     * keeps ordinary numbers (order ids, timestamps) from being masked.
     */
    private const PII = [
        'email' => [
            'keywords' => ['@', '%40'], 'ci' => true,
            // Only the part before "@" is hidden, so the domain stays useful for debugging.
            // No word boundary at the end: a typo like "name@example.com1" is still an e-mail.
            // Request logs often carry e-mails URL-encoded ("%40"), so that form is covered too.
            'patterns' => [
                '/(?<![A-Za-z0-9._%+-])(?<s>[A-Za-z0-9._%+-]{1,64})@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}/',
                '/(?<![A-Za-z0-9._+-])(?<s>[A-Za-z0-9._+-]{1,64})%40[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}/i',
            ],
            'requires' => ['/@/', '/%40/i'],
        ],
        'phone' => [
            'keywords' => [], 'ci' => false,
            'patterns' => [
                '/(?<![\d+])(?<s>(?:(?:\+|00)91[\s-]?)?[6-9]\d{4}[\s-]?\d{5})(?!\d)/',      // India
                '/(?<![\w+])(?<s>\+(?!91)[1-9]\d{0,2}[\s-]?\d{6,12})(?!\d)/',              // other countries, with +code
            ],
            'requires' => ['/\d/', '/\+[1-9]/'],
        ],
        'pan' => [
            'keywords' => [], 'ci' => false,
            // Also lower case: people type it that way into forms that get logged.
            'patterns' => ['/\b(?<s>[A-Za-z]{3}[ABCFGHLJPTabcfghljpt][A-Za-z]\d{4}[A-Za-z])\b/'],
            'requires' => ['/\d/'],
        ],
        'aadhaar' => [
            'keywords' => [], 'ci' => false,
            'patterns' => ['/(?<![\d.])(?<s>[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4})(?![\d.])/'],
            'requires' => ['/\d/'],
            'validate' => 'verhoeff',
        ],
        'card' => [
            'keywords' => [], 'ci' => false,
            'patterns' => ['/(?<![\d.])(?<s>\d(?:[ -]?\d){12,18})(?![\d.])/'],
            'requires' => ['/\d/'],
            'validate' => 'luhn',
        ],
    ];

    /** @var array<string, array> */
    private array $rules;

    /** @param string[] $pii personal data rules to use, from PII_RULES */
    public function __construct(array $pii = [])
    {
        $enabled = array_values(array_intersect(self::PII_RULES, $pii));
        $rules = self::RULES;
        foreach ($enabled as $rule) {
            $rules[$rule] = self::PII[$rule];
        }
        $this->rules = $rules;
    }

    /** Changes when the rule set changes, so derived indexes know to rebuild. */
    public function signature(): string
    {
        $names = array_keys($this->rules);
        sort($names);

        // Bump the version whenever a pattern changes, so indexes built with the old patterns are rebuilt.
        return substr(sha1(self::RULES_VERSION.'|'.implode(',', $names)), 0, 12);
    }

    /**
     * Secret spans in $text, sorted, merged where they overlap.
     *
     * @return array<int, array{0: int, 1: int, 2: string}> [start, end (exclusive), rule]
     */
    public function find(string $text): array
    {
        $spans = [];
        foreach ($this->rules as $rule => $def) {
            if ($def['keywords'] !== [] && ! $this->mayContain($text, $def['keywords'], $def['ci'])) {
                continue;
            }
            $validate = $def['validate'] ?? null;
            foreach ($def['patterns'] as $p => $pattern) {
                // "requires": a cheap regex every match must also contain (a necessary condition),
                // so text without it skips the expensive pattern. Never changes the result.
                $required = $def['requires'][$p] ?? null;
                if ($required !== null && preg_match($required, $text) !== 1) {
                    continue;
                }
                if (! preg_match_all($pattern, $text, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                    continue;
                }
                foreach ($matches as $m) {
                    if (isset($m['s']) && $m['s'][1] >= 0 && $m['s'][0] !== '' && ($validate === null || self::$validate($m['s'][0]))) {
                        $spans[] = [$m['s'][1], $m['s'][1] + strlen($m['s'][0]), $rule];
                    }
                }
            }
        }

        if ($spans === []) {
            return [];
        }

        usort($spans, fn ($a, $b) => [$a[0], $b[1]] <=> [$b[0], $a[1]]);
        $merged = [array_shift($spans)];
        foreach ($spans as $span) {
            $last = &$merged[count($merged) - 1];
            if ($span[0] < $last[1]) {
                $last[1] = max($last[1], $span[1]);
            } else {
                $merged[] = $span;
            }
            unset($last);
        }

        return $merged;
    }

    /**
     * @return array{0: string, 1: string[]} [masked text, rule ids found]
     */
    public function mask(string $text): array
    {
        return $this->maskSpans($text, $this->find($text));
    }

    /**
     * Mask with spans already found by find() (no second scan).
     *
     * @param  array<int, array{0: int, 1: int, 2: string}>  $spans
     * @return array{0: string, 1: string[]}
     */
    public function maskSpans(string $text, array $spans): array
    {
        if ($spans === []) {
            return [$text, []];
        }

        // One pass: copy the text between spans once (rebuilding the string per span is quadratic).
        $rules = [];
        $parts = [];
        $pos = 0;
        foreach ($spans as [$start, $end, $rule]) {
            $parts[] = substr($text, $pos, $start - $pos);
            $parts[] = '[REDACTED:'.$rule.']';
            $pos = $end;
            $rules[$rule] = true;
        }
        $parts[] = substr($text, $pos);

        return [implode('', $parts), array_keys($rules)];
    }

    /** True if the range [$start, $end) of $text overlaps a secret. */
    public function overlaps(string $text, int $start, int $end): bool
    {
        foreach ($this->find($text) as [$s, $e]) {
            if ($start < $e && $end > $s) {
                return true;
            }
        }

        return false;
    }

    /** Card numbers: 13-19 digits with a valid Luhn check digit. */
    private static function luhn(string $value): bool
    {
        $digits = preg_replace('/\D/', '', $value) ?? '';
        $length = strlen($digits);
        if ($length < 13 || $length > 19 || preg_match('/^(\d)\1+$/', $digits)) {
            return false;
        }
        $sum = 0;
        for ($i = 0; $i < $length; $i++) {
            $d = (int) $digits[$length - 1 - $i];
            if ($i % 2 === 1) {
                $d *= 2;
                if ($d > 9) {
                    $d -= 9;
                }
            }
            $sum += $d;
        }

        return $sum % 10 === 0;
    }

    /** Aadhaar: 12 digits with a valid Verhoeff check digit. */
    private static function verhoeff(string $value): bool
    {
        static $d = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],
            [5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]];
        static $p = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
            [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]];
        $digits = preg_replace('/\D/', '', $value) ?? '';
        if (strlen($digits) !== 12) {
            return false;
        }
        $c = 0;
        foreach (array_reverse(str_split($digits)) as $i => $n) {
            $c = $d[$c][$p[$i % 8][(int) $n]];
        }

        return $c === 0;
    }

    /** @param string[] $keywords */
    private function mayContain(string $text, array $keywords, bool $ci): bool
    {
        foreach ($keywords as $keyword) {
            if (($ci ? stripos($text, $keyword) : strpos($text, $keyword)) !== false) {
                return true;
            }
        }

        return false;
    }
}
