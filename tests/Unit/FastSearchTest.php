<?php

namespace Ashtra\LogLens\Tests\Unit;

use Ashtra\LogLens\Index\EntryReader;
use Ashtra\LogLens\Index\LogIndex;
use Ashtra\LogLens\Index\Paginator;
use Ashtra\LogLens\Index\Searcher;
use Ashtra\LogLens\Secrets\SecretScanner;
use Ashtra\LogLens\Tests\TempDir;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Date range, level-aware reads and the skip index must never change results,
 * only how much of the file is read. Every case is checked against brute force.
 */
class FastSearchTest extends TestCase
{
    use TempDir;

    private const LEVELS = ['ERROR', 'INFO', 'DEBUG', 'WARNING'];

    private string $log;

    /** @var array<int, array{time: string, level: string, text: string}> */
    private array $entries = [];

    protected function setUp(): void
    {
        $this->makeTempDir();
        $this->log = $this->tmp.'/logs/laravel.log';
    }

    protected function tearDown(): void
    {
        $this->removeTempDir();
    }

    /** About 300 KB: many 2 KB skip blocks, rare and common words, long traces. */
    private function fixture(int $n = 1500): void
    {
        mt_srand(11);
        $words = ['order', 'payment', 'cache', 'queue', 'user', 'invoice', 'shipment', 'refund'];
        $content = '';
        for ($i = 0; $i < $n; $i++) {
            $time = date('Y-m-d H:i:s', 1_700_000_000 + intdiv($i, 3) * 60); // 3 entries per minute, same second repeats
            $level = self::LEVELS[mt_rand(0, 9) < 6 ? 1 : mt_rand(0, 3)];
            $msg = $words[mt_rand(0, 7)].' '.$words[mt_rand(0, 7)].' #'.mt_rand(1, 999);
            if (mt_rand(0, 150) === 0) {
                $msg .= ' RareNeedle-'.mt_rand(1, 3);
            }
            $extra = mt_rand(0, 4) === 0 ? str_repeat("#0 /app/Services/".$words[mt_rand(0, 7)]."Service.php(12): run()\n", mt_rand(1, 20)) : '';
            $line = "[{$time}] local.{$level}: {$msg}\n{$extra}";
            $this->entries[] = ['time' => $time, 'level' => strtolower($level), 'text' => $line];
            $content .= $line;
        }
        file_put_contents($this->log, $content);
    }

    private function index(int $blockSize = 2048): LogIndex
    {
        $index = new LogIndex($this->log, $this->tmp.'/index/x', 4096, $blockSize);
        $index->build(null, true);

        return $index;
    }

    /** Expected entry numbers, newest first. */
    private function brute(string $needle, ?string $level, ?string $from, ?string $to): array
    {
        $out = [];
        foreach ($this->entries as $n => $e) {
            if ($level !== null && $e['level'] !== $level) {
                continue;
            }
            if (($from !== null && $e['time'] < $from) || ($to !== null && $e['time'] > $to)) {
                continue;
            }
            // Same rule as the searcher: the match starts inside the entry.
            if (stripos($e['text'], $needle) !== false) {
                $out[] = $n;
            }
        }

        return array_reverse($out);
    }

    private function range(LogIndex $index, ?string $from, ?string $to): array
    {
        $a = $from === null ? 0 : $index->firstEntryFrom($from);
        $b = $to === null ? $index->count() : $index->firstEntryFrom($to, true);

        return [[$index->offsetOf($a), $index->offsetOf(max($a, $b))], [$a, max($a, $b)]];
    }

    private function searchAll(LogIndex $index, int $chunk, string $needle, ?string $level, ?array $range, int $limit, ?int &$skipped = 0): array
    {
        $searcher = new Searcher(new EntryReader(), $chunk);
        $found = [];
        $cursor = null;
        $skipped = 0;
        $calls = 0;
        do {
            $res = $searcher->search($index, $this->log, $needle, $level, $cursor, $limit, 10.0, $range);
            $found = array_merge($found, array_column($res['entries'], 'n'));
            $skipped += $res['skipped_bytes'];
            $cursor = $res['next_cursor'];
            $this->assertLessThan(20000, ++$calls);
        } while ($cursor !== null);

        return $found;
    }

    public static function cases(): array
    {
        $from = date('Y-m-d H:i:s', 1_700_000_000 + 100 * 60);
        $to = date('Y-m-d H:i:s', 1_700_000_000 + 300 * 60);

        return [
            'rare word, whole file' => [1024, 'rareneedle', null, null, null, 3],
            'rare word, exact' => [700, 'RareNeedle-2', null, null, null, 1],
            'common word' => [4096, 'payment', null, null, null, 50],
            'level only' => [1024, 'refund', 'error', null, null, 7],
            'level, rare' => [333, 'rareneedle', 'warning', null, null, 2],
            'date range' => [1024, 'order', null, $from, $to, 9],
            'date range + level + rare' => [2048, 'rareneedle', 'info', $from, $to, 1],
            'from only' => [1024, 'shipmentservice', null, $from, null, 5],
            'to only' => [1024, 'invoice', 'debug', null, $to, 4],
            'two words with space' => [512, 'order payment', null, null, null, 3],
            'no trigram (short)' => [1024, '#7', null, null, null, 25],
            'missing word' => [1024, 'zzqx-not-there', null, null, null, 10],
        ];
    }

    /** @dataProvider cases */
    #[DataProvider('cases')]
    public function test_results_match_brute_force(int $chunk, string $needle, ?string $level, ?string $from, ?string $to, int $limit): void
    {
        $this->fixture();
        $index = $this->index();
        $this->assertGreaterThan(100, $index->blockCount());

        [$bytes] = $this->range($index, $from, $to);
        $found = $this->searchAll($index, $chunk, $needle, $level, $from === null && $to === null ? null : $bytes, $limit);

        $this->assertSame($this->brute($needle, $level, $from, $to), $found);
    }

    /**
     * Per-level match counts (for the chips during a search) must equal brute force, in any chunking and range.
     *
     * @dataProvider cases
     */
    #[DataProvider('cases')]
    public function test_counts_match_brute_force(int $chunk, string $needle, ?string $level, ?string $from, ?string $to, int $limit): void
    {
        $this->fixture();
        $index = $this->index();
        [$bytes] = $this->range($index, $from, $to);
        $searcher = new Searcher(new EntryReader(), $chunk);

        $levels = [];
        $cursor = null;
        $calls = 0;
        do {
            $res = $searcher->count($index, $this->log, $needle, $cursor, 10.0, $from === null && $to === null ? null : $bytes);
            foreach ($res['levels'] as $name => $n) {
                $levels[$name] = ($levels[$name] ?? 0) + $n;
            }
            $cursor = $res['next_cursor'];
            $this->assertLessThan(20000, ++$calls);
        } while ($cursor !== null);

        $expected = [];
        foreach ($this->brute($needle, null, $from, $to) as $n) {
            $expected[$this->entries[$n]['level']] = ($expected[$this->entries[$n]['level']] ?? 0) + 1;
        }
        ksort($expected);
        $levels = array_filter($levels);
        ksort($levels);
        $this->assertSame($expected, $levels);
    }

    /** Search pages: a jump starts at the nearest bookmark from count() and skips the rest. */
    public function test_jumping_to_a_page_matches_brute_force(): void
    {
        $this->fixture();
        $index = $this->index();

        foreach ([10.0, 0.0] as $budget) {
            $searcher = new Searcher(new EntryReader(), 1024, null, 7);
            foreach ([null, 'error', 'info'] as $level) {
                $all = $this->brute('order', $level, null, null);
                $key = $level ?? 'all';

                // Bookmarks: [matches before it, cursor]. Counts are per call, so add what came before.
                $marks = [[0, null]];
                $base = 0;
                $cursor = null;
                do {
                    $res = $searcher->count($index, $this->log, 'order', $cursor, $budget);
                    foreach ($res['marks'][$key] ?? [] as [$n, $at]) {
                        $marks[] = [$base + $n, $at];
                    }
                    $base += $level === null ? array_sum($res['levels']) : ($res['levels'][$level] ?? 0);
                    $cursor = $res['next_cursor'];
                } while ($cursor !== null);
                $this->assertSame(count($all), $base);
                if ($budget > 0) {
                    $this->assertCount(1 + intdiv(count($all), 7), $marks);
                }

                foreach ($marks as [$before, $at]) {
                    foreach ([0, 3] as $skip) {
                        $found = [];
                        $left = $skip;
                        do {
                            $res = $searcher->search($index, $this->log, 'order', $level, $at, 5 - count($found), $budget, null, $left);
                            $found = array_merge($found, array_column($res['entries'], 'n'));
                            $left = $res['skip_left'];
                            $at = $res['next_cursor'];
                        } while ($at !== null && count($found) < 5);
                        $this->assertSame(array_slice($all, $before + $skip, 5), $found);
                        $at = $marks[array_search($before, array_column($marks, 0), true)][1];
                    }
                }
            }
        }
    }

    public function test_count_is_resumable_with_tiny_budgets(): void
    {
        $this->fixture();
        $index = $this->index();
        $searcher = new Searcher(new EntryReader(), 1024);

        $total = 0;
        $cursor = null;
        $calls = 0;
        do {
            $res = $searcher->count($index, $this->log, 'order', $cursor, 0.0);
            $total += array_sum($res['levels']);
            $cursor = $res['next_cursor'];
            $calls++;
        } while ($cursor !== null);

        $this->assertGreaterThan(10, $calls, 'A zero budget still makes progress one window at a time.');
        $this->assertSame(count($this->brute('order', null, null, null)), $total);
    }

    public function test_skip_index_avoids_reading_most_blocks_for_rare_words(): void
    {
        $this->fixture();
        $index = $this->index();

        $this->searchAll($index, 4096, 'zzqx-not-there', null, null, 10, $skipped);
        $this->assertGreaterThan(0.9 * $index->indexedSize(), $skipped);

        $this->searchAll($index, 4096, 'RareNeedle-1', null, null, 10, $skipped);
        $this->assertGreaterThan(0.5 * $index->indexedSize(), $skipped);
    }

    /**
     * Masking secrets inside the skip index must never hide a real (visible) match.
     * Same masked search with and without the skip index must give identical results.
     */
    public function test_masked_skip_index_never_loses_a_visible_match(): void
    {
        mt_srand(23);
        $secrets = [
            fn () => 'token gh'.'p_'.substr(str_repeat(md5((string) mt_rand()), 2), 0, 36),
            fn () => '{"password":"pw-'.mt_rand().'-not-real","note":"visible '.mt_rand(1, 9).'"}',
            fn () => 'Bearer '.str_repeat('Kx9', 12).' then visible tail',
            fn () => "-----BEGIN RSA PRIV"."ATE KEY-----\nMIIE".str_repeat('q1W2', mt_rand(10, 400))."\n-----END RSA PRIV"."ATE KEY----- visible after key",
            fn () => "-----BEGIN PRIV"."ATE KEY-----\nMIIE".str_repeat('z9Y8', mt_rand(10, 300)), // never closed
            fn () => 'mysql://app:Pa'.mt_rand().'@db.test/shop visible',
        ];
        $content = '';
        for ($i = 0; $i < 1200; $i++) {
            $msg = 'event '.mt_rand(1, 50).' visible';
            if (mt_rand(0, 6) === 0) {
                $msg .= ' '.$secrets[mt_rand(0, count($secrets) - 1)]();
            }
            $extra = mt_rand(0, 5) === 0 ? str_repeat("#0 /app/Visible".mt_rand(1, 9).".php(1): run()\n", mt_rand(1, 40)) : '';
            $content .= self::line($i, mt_rand(0, 3) ? 'INFO' : 'ERROR', $msg, $extra);
        }
        file_put_contents($this->log, $content);

        $scanner = new SecretScanner();
        $withSkip = new LogIndex($this->log, $this->tmp.'/index/a', 4096, 2048, $scanner);
        $withSkip->build(null, true);
        $plain = new LogIndex($this->log, $this->tmp.'/index/b', 4096, 2048, $scanner);
        $plain->build();
        $this->assertGreaterThan(50, $withSkip->blockCount());
        $this->assertSame(0, $plain->blockCount());

        $reader = new EntryReader(16384, 1 << 20, null, $scanner);
        $searcher = new Searcher($reader, 4096, $scanner);
        $all = function (LogIndex $index, string $q, ?string $level) use ($searcher): array {
            $out = [];
            $cursor = null;
            do {
                $res = $searcher->search($index, $this->log, $q, $level, $cursor, 7, 10.0);
                $out = array_merge($out, array_column($res['entries'], 'n'));
                $cursor = $res['next_cursor'];
            } while ($cursor !== null);

            return $out;
        };

        $counts = function (LogIndex $index, string $q) use ($searcher): array {
            $out = [];
            $cursor = null;
            do {
                $res = $searcher->count($index, $this->log, $q, $cursor, 10.0);
                foreach ($res['levels'] as $l => $n) {
                    $out[$l] = ($out[$l] ?? 0) + $n;
                }
                $cursor = $res['next_cursor'];
            } while ($cursor !== null);
            ksort($out);

            return $out;
        };
        $this->assertGreaterThan(0, count($withSkip->spansBetween(0, PHP_INT_MAX)), 'Secret positions were stored.');

        foreach (['visible', 'visible after key', 'then visible tail', 'note', 'Visible7.php', 'event 42', 'db.test/shop', 'MIIE', 'q1W2q1W2', 'Kx9Kx9', 'pw-', 'not-real', 'END RSA'] as $q) {
            foreach ([null, 'error'] as $level) {
                $this->assertSame($all($plain, $q, $level), $all($withSkip, $q, $level), "query '{$q}' level ".($level ?? 'all'));
            }
            // Stored positions (with blocks) and scanning (without) must count the same, and match the search.
            $this->assertSame($counts($plain, $q), $counts($withSkip, $q), "count '{$q}'");
            $this->assertSame(count($all($withSkip, $q, null)), array_sum($counts($withSkip, $q)), "count vs search '{$q}'");
        }
    }

    /** Counting must not be an oracle for hidden secrets either; it agrees with masked search. */
    public function test_counts_ignore_matches_inside_secrets(): void
    {
        $token = 'gh'.'p_'.str_repeat('Zq7', 12);
        $content = '';
        for ($i = 0; $i < 300; $i++) {
            $content .= self::line($i, $i % 2 ? 'INFO' : 'ERROR', $i % 10 === 0 ? "token {$token}" : "Zq7 visible {$i}");
        }
        file_put_contents($this->log, $content);
        $scanner = new SecretScanner();
        $index = new LogIndex($this->log, $this->tmp.'/index/s', 4096, 2048, $scanner);
        $index->build(null, true);
        $searcher = new Searcher(new EntryReader(16384, 1 << 20, null, $scanner), 4096, $scanner);

        $count = fn (string $q) => array_sum($searcher->count($index, $this->log, $q, null, 10.0)['levels']);

        $this->assertSame(0, $count(substr($token, 0, 12)), 'A guess at the hidden key counts as nothing.');
        $this->assertSame(270, $count('zq7 visible'));
        $this->assertSame(270, $count('zq7'), 'Entries with only the hidden key are not counted.');
        $this->assertSame(30, $count('token'));
    }

    public function test_bitmap_never_misses_a_substring(): void
    {
        mt_srand(5);
        $alphabet = 'abcXYZ019_ -.:/é';
        for ($round = 0; $round < 200; $round++) {
            $text = '';
            for ($i = 0, $len = mt_rand(50, 400); $i < $len; $i++) {
                $text .= mb_substr($alphabet, mt_rand(0, mb_strlen($alphabet) - 1), 1);
            }
            $bits = LogIndex::bitmap($text);
            $start = mt_rand(0, strlen($text) - 10);
            $query = substr($text, $start, mt_rand(3, 30));

            foreach (LogIndex::trigrams($query) as $idx) {
                $this->assertNotSame(0, ord($bits[$idx >> 3]) & (1 << ($idx & 7)), "round {$round}: '{$query}' in '{$text}'");
            }
        }
    }

    public function test_blocks_grow_with_the_file_and_reset_on_rotation(): void
    {
        $this->fixture(600);
        $index = $this->index();
        $first = $index->blockCount();
        $this->assertSame(intdiv(filesize($this->log) - LogIndex::BLOCK_OVERLAP, 2048), $first);

        file_put_contents($this->log, str_repeat(self::line(1, 'INFO', 'appended RareNeedle-9'), 300), FILE_APPEND);
        $index = $this->index();
        $this->assertGreaterThan($first, $index->blockCount());
        $this->assertCount(300, $this->searchAll($index, 4096, 'rareneedle-9', null, null, 50));

        file_put_contents($this->log, self::line(0, 'INFO', 'rotated'));
        $index = $this->index();
        $this->assertSame(0, $index->blockCount());
        $this->assertSame([], $this->searchAll($index, 4096, 'rareneedle-9', null, null, 50));
    }

    public function test_damaged_blocks_file_is_rebuilt(): void
    {
        $this->fixture(600);
        $index = $this->index();
        $count = $index->blockCount();
        file_put_contents($this->tmp.'/index/x/blocks.bin', 'junk');

        $index = $this->index();
        $this->assertSame($count, $index->blockCount());
        $this->assertSame($this->brute('rareneedle', null, null, null), $this->searchAll($index, 4096, 'rareneedle', null, null, 5));
    }

    public function test_time_lookup_and_level_rank_match_brute_force(): void
    {
        $this->fixture(900);
        $index = $this->index();

        foreach ([0, 1, 59, 60, 61, 7_000, 17_940, 17_999, 99_999] as $sec) {
            $t = date('Y-m-d H:i:s', 1_700_000_000 + $sec);
            $expectedFrom = count(array_filter($this->entries, fn ($e) => $e['time'] < $t));
            $expectedAfter = count(array_filter($this->entries, fn ($e) => $e['time'] <= $t));
            $this->assertSame($expectedFrom, $index->firstEntryFrom($t), $t);
            $this->assertSame($expectedAfter, $index->firstEntryFrom($t, true), $t);
        }

        foreach ([0, 1, 450, 899, 900] as $n) {
            $expected = count(array_filter(array_slice($this->entries, 0, $n), fn ($e) => $e['level'] === 'error'));
            $this->assertSame($expected, $index->levelRank('error', $n));
        }
    }

    public function test_paginator_with_date_range_and_level(): void
    {
        $this->fixture(900);
        $index = $this->index();
        $from = date('Y-m-d H:i:s', 1_700_000_000 + 50 * 60);
        $to = date('Y-m-d H:i:s', 1_700_000_000 + 120 * 60);
        [, $entries] = $this->range($index, $from, $to);
        $paginator = new Paginator(new EntryReader());

        foreach ([null, 'error'] as $level) {
            $expected = array_keys(array_filter($this->entries, fn ($e) => $e['time'] >= $from && $e['time'] <= $to && ($level === null || $e['level'] === $level)));
            $got = [];
            for ($page = 1; ; $page++) {
                $res = $paginator->page($index, $this->log, $page, 17, $level, false, $entries);
                $got = array_merge($got, array_column($res['entries'], 'n'));
                if ($page >= $res['last_page']) {
                    break;
                }
            }
            $this->assertSame(count($expected), $res['total']);
            $this->assertSame(array_values($expected), $got);
        }
    }
}
