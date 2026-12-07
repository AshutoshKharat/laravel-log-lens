<?php

namespace Ashtra\LogLens\Tests\Unit;

use Ashtra\LogLens\Index\EntryReader;
use Ashtra\LogLens\Index\LogIndex;
use Ashtra\LogLens\Index\Searcher;
use Ashtra\LogLens\Tests\TempDir;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class SearcherTest extends TestCase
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

    /** Builds a log and returns the expected newest-first entry numbers for $needle. */
    private function fixture(string $needle, ?string $level = null, int $n = 120): array
    {
        mt_srand(42);
        $levels = ['ERROR', 'INFO', 'DEBUG'];
        $content = '';
        $expected = [];
        for ($i = 0; $i < $n; $i++) {
            $lvl = $levels[mt_rand(0, 2)];
            $words = [];
            for ($w = 0; $w < mt_rand(1, 12); $w++) {
                $words[] = mt_rand(0, 9) === 0 ? 'NeedleWord' : substr(md5((string) mt_rand()), 0, mt_rand(2, 9));
            }
            $extra = mt_rand(0, 3) === 0 ? 'stack '.implode(' ', array_reverse($words))."\n" : '';
            $entry = self::line($i, $lvl, implode(' ', $words), $extra);
            if (str_contains(strtolower($entry), strtolower($needle)) && ($level === null || strtolower($lvl) === $level)) {
                $expected[] = $i;
            }
            $content .= $entry;
        }
        file_put_contents($this->log, $content);

        return array_reverse($expected);
    }

    private function searchAll(int $chunk, string $needle, ?string $level, int $limit): array
    {
        $index = new LogIndex($this->log, $this->tmp.'/index/x', max(LogIndex::MIN_CHUNK, $chunk));
        $index->build();
        $searcher = new Searcher(new EntryReader(), $chunk);

        $found = [];
        $cursor = null;
        $calls = 0;
        do {
            $res = $searcher->search($index, $this->log, $needle, $level, $cursor, $limit, 10.0);
            $found = array_merge($found, array_column($res['entries'], 'n'));
            $cursor = $res['next_cursor'];
            $this->assertLessThan(10000, ++$calls);
        } while ($cursor !== null);

        return $found;
    }

    public static function cases(): array
    {
        return [
            'tiny chunks, small pages' => [16, 'needleword', null, 1],
            'odd chunk' => [37, 'NEEDLEWORD', null, 3],
            'chunk 64 with level' => [64, 'needleword', 'error', 2],
            'big chunk' => [1 << 20, 'needleword', null, 50],
            'match across lines' => [29, "word\nstack", null, 4],
            'header text' => [50, 'local.info', null, 5],
        ];
    }

    /** @dataProvider cases */
    #[DataProvider('cases')]
    public function test_matches_brute_force_in_any_chunking(int $chunk, string $needle, ?string $level, int $limit): void
    {
        $expected = $this->fixture($needle, $level);
        $this->assertNotEmpty($expected);

        $this->assertSame($expected, $this->searchAll($chunk, $needle, $level, $limit));
    }

    public function test_no_match_returns_empty_and_finishes(): void
    {
        $this->fixture('x');
        $this->assertSame([], $this->searchAll(64, 'zzzz-not-there', null, 10));
    }

    public function test_time_budget_returns_cursor_without_finishing(): void
    {
        $this->fixture('x', null, 400);
        $index = new LogIndex($this->log, $this->tmp.'/index/x', 1024);
        $index->build();

        $res = (new Searcher(new EntryReader(), 64))->search($index, $this->log, 'zzzz', null, null, 10, 0.0);

        $this->assertSame([], $res['entries']);
        $this->assertNotNull($res['next_cursor']);
        $this->assertLessThan(1, $res['progress']);
    }

    public function test_empty_log_is_handled(): void
    {
        file_put_contents($this->log, '');
        $index = new LogIndex($this->log, $this->tmp.'/index/x');
        $index->build();

        $res = (new Searcher(new EntryReader()))->search($index, $this->log, 'a', null, null, 10, 1.0);
        $this->assertSame([], $res['entries']);
        $this->assertNull($res['next_cursor']);
    }
}
