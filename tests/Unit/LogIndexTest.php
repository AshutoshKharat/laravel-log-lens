<?php

namespace Ashtra\LogLens\Tests\Unit;

use Ashtra\LogLens\Index\EntryReader;
use Ashtra\LogLens\Index\LogIndex;
use Ashtra\LogLens\Index\Paginator;
use Ashtra\LogLens\Tests\TempDir;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class LogIndexTest extends TestCase
{
    use TempDir;

    private string $log;

    protected function setUp(): void
    {
        $this->makeTempDir();
        $this->log = $this->tmp.'/logs/laravel.log';
    }

    protected function tearDown(): void
    {
        $this->removeTempDir();
    }

    private function index(int $chunk = 4194304): LogIndex
    {
        return new LogIndex($this->log, $this->tmp.'/index/abc', $chunk);
    }

    public static function chunkSizes(): array
    {
        return [[1024], [1500], [4096], [4194304]];
    }

    /** @dataProvider chunkSizes */
    #[DataProvider('chunkSizes')]
    public function test_indexes_entries_and_levels_with_any_chunk_size(int $chunk): void
    {
        $levels = ['ERROR', 'INFO', 'DEBUG', 'WARNING'];
        $content = '';
        $expected = [];
        for ($i = 0; $i < 400; $i++) {
            $expected[] = strlen($content);
            $extra = $i % 3 === 0 ? str_repeat("#0 /app/Foo.php(12): bar()\n", $i % 7)."#1 {main}\n" : '';
            $content .= self::line($i, $levels[$i % 4], '', $extra);
        }
        file_put_contents($this->log, $content);

        $index = $this->index($chunk);
        $index->build();

        $this->assertSame(400, $index->count());
        $this->assertSame(100, $index->count('error'));
        $this->assertSame(strlen($content), $index->indexedSize());
        [$offsets] = $index->records(0, 399);
        $this->assertSame($expected, $offsets);
        $this->assertSame(4, $index->entryNumberForLevel('error', 1));
    }

    public function test_only_new_bytes_are_scanned_after_append(): void
    {
        file_put_contents($this->log, self::line(0).self::line(1));
        $index = $this->index();
        $index->build();
        $this->assertSame(2, $index->count());

        file_put_contents($this->log, self::line(2, 'INFO'), FILE_APPEND);
        $index = $this->index();
        $index->build();

        $this->assertSame(3, $index->count());
        $this->assertSame(1, $index->count('info'));
    }

    public function test_partial_last_line_waits_for_its_newline(): void
    {
        file_put_contents($this->log, self::line(0).'[2026-01-01 00:00:00] local.INFO: half');
        $index = $this->index();
        $index->build();
        $this->assertSame(1, $index->count());

        file_put_contents($this->log, " done\n", FILE_APPEND);
        $index = $this->index();
        $index->build();
        $this->assertSame(2, $index->count());
    }

    public function test_rotated_file_is_reindexed(): void
    {
        file_put_contents($this->log, self::line(0).self::line(1).self::line(2));
        $index = $this->index();
        $index->build();
        $this->assertSame(3, $index->count());

        // Same size or bigger, different content at the head.
        file_put_contents($this->log, self::line(5, 'INFO', 'rotated!!').self::line(6).self::line(7).self::line(8));
        $index = $this->index();
        $index->build();

        $this->assertSame(4, $index->count());
        $this->assertSame(1, $index->count('info'));
    }

    public function test_truncated_file_is_reindexed(): void
    {
        file_put_contents($this->log, self::line(0).self::line(1).self::line(2));
        $this->index()->build();

        file_put_contents($this->log, self::line(9));
        $index = $this->index();
        $index->build();

        $this->assertSame(1, $index->count());
    }

    public function test_text_before_first_header_becomes_an_entry(): void
    {
        file_put_contents($this->log, "garbage line\n".self::line(0));
        $index = $this->index();
        $index->build();

        $this->assertSame(2, $index->count());
        $this->assertSame(1, $index->count('unknown'));
    }

    public function test_header_like_text_inside_a_line_is_not_an_entry(): void
    {
        file_put_contents($this->log, self::line(0, 'ERROR', 'see [2026-01-01 00:00:00] local.INFO: not real'));
        $index = $this->index(1024);
        $index->build();

        $this->assertSame(1, $index->count());
    }

    public function test_time_budget_returns_partial_progress(): void
    {
        $content = '';
        for ($i = 0; $i < 2000; $i++) {
            $content .= self::line($i);
        }
        file_put_contents($this->log, $content);

        $status = $this->index(1024)->refresh(0.0);
        $this->assertFalse($status['complete']);
        $this->assertGreaterThan(0, $status['progress']);
        $this->assertLessThan(1, $status['progress']);
    }

    public function test_crash_leftovers_are_trimmed(): void
    {
        file_put_contents($this->log, self::line(0).self::line(1));
        $this->index()->build();
        file_put_contents($this->tmp.'/index/abc/entries.bin', str_repeat("\0", 9), FILE_APPEND);

        file_put_contents($this->log, self::line(2), FILE_APPEND);
        $index = $this->index();
        $index->build();

        $this->assertSame(3, $index->count());
        $this->assertSame(27, filesize($this->tmp.'/index/abc/entries.bin'));
    }

    public function test_paginator_returns_newest_first_and_filters_level(): void
    {
        $content = '';
        for ($i = 0; $i < 7; $i++) {
            $content .= self::line($i, $i % 2 ? 'INFO' : 'ERROR', "msg {$i}", "trace {$i}\n");
        }
        file_put_contents($this->log, $content);
        $index = $this->index();
        $index->build();
        $paginator = new Paginator(new EntryReader());

        $page = $paginator->page($index, $this->log, 1, 3, null);
        $this->assertSame(7, $page['total']);
        $this->assertSame(3, $page['last_page']);
        $this->assertSame(['msg 6', 'msg 5', 'msg 4'], array_column($page['entries'], 'summary'));
        $this->assertSame('local', $page['entries'][0]['channel']);

        $page = $paginator->page($index, $this->log, 2, 2, 'info', false);
        $this->assertSame(3, $page['total']);
        $this->assertSame(['msg 5'], array_column($page['entries'], 'summary'));
        $this->assertSame(['info'], array_unique(array_column($page['entries'], 'level')));
    }

    public function test_line_longer_than_chunk_is_one_entry(): void
    {
        file_put_contents($this->log, self::line(0, 'ERROR', str_repeat('y', 5000)).self::line(1, 'INFO'));
        $index = $this->index(1024);
        $index->build();

        $this->assertSame(2, $index->count());
        $this->assertSame(1, $index->count('info'));
    }

    /** The PCRE-failure fallback must find exactly what preg_match_all finds. */
    public function test_line_by_line_fallback_matches_the_regex_result(): void
    {
        $chunk = "junk first\n";
        for ($i = 0; $i < 50; $i++) {
            $chunk .= self::line($i, $i % 2 ? 'INFO' : 'emergency', '', "  trace [2026-01-01 00:00:00] local.INFO: not at line start\n");
        }
        $chunk .= "[2026-01-01 00:00:00] ".str_repeat('a.', 500)."\n[2026-01-01] bad\n";

        $pattern = (new \ReflectionClassConstant(LogIndex::class, 'HEADER_PATTERN'))->getValue();
        preg_match_all($pattern, $chunk, $expected, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        $method = new \ReflectionMethod(LogIndex::class, 'matchLineByLine');
        if (PHP_VERSION_ID < 80100) {
            $method->setAccessible(true); // needed on PHP 8.0, deprecated in 8.5
        }
        $actual = $method->invoke($this->index(), $chunk);

        $this->assertCount(50, $expected);
        $this->assertSame($expected, $actual);
    }

    public function test_long_entries_are_truncated_when_opened(): void
    {
        file_put_contents($this->log, self::line(0, 'ERROR', str_repeat('x', 5000)));
        $index = $this->index();
        $index->build();

        $entry = (new EntryReader(1024, 2048))->full($index, $this->log, 0);
        $this->assertTrue($entry['truncated']);
        $this->assertGreaterThan(2048, $entry['bytes']);
    }
}
