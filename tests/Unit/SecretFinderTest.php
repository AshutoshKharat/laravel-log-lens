<?php

namespace Ashtra\LogLens\Tests\Unit;

use Ashtra\LogLens\Index\EntryReader;
use Ashtra\LogLens\Index\LogIndex;
use Ashtra\LogLens\Index\SecretFinder;
use Ashtra\LogLens\Index\Searcher;
use Ashtra\LogLens\Secrets\SecretScanner;
use Ashtra\LogLens\Tests\TempDir;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class SecretFinderTest extends TestCase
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

    /** Built by concatenation so gitleaks does not flag this file. */
    private static function githubToken(int $i): string
    {
        return 'gh'.'p_'.str_pad((string) $i, 36, 'Zq7', STR_PAD_LEFT);
    }

    /** Log with secrets in random entries and places. Returns expected entry numbers, newest first. */
    private function fixture(int $n = 150): array
    {
        mt_srand(7);
        $content = '';
        $expected = [];
        for ($i = 0; $i < $n; $i++) {
            $roll = mt_rand(0, 9);
            $message = "request {$i} ok";
            $extra = '';
            if ($roll === 0) {
                $message = 'calling api with token '.self::githubToken($i);
            } elseif ($roll === 1) {
                $extra = str_repeat("#0 /app/Foo.php(1): bar()\n", mt_rand(0, 40)).'{"password":"pw-'.$i.'-not-real"}'."\n";
            } elseif ($roll === 2) {
                $message = 'two secrets '.self::githubToken($i).' and Bearer '.str_repeat('Kx9', 10);
            }
            if ($roll <= 2) {
                $expected[] = $i;
            }
            $content .= self::line($i, 'ERROR', $message, $extra);
        }
        file_put_contents($this->log, $content);

        return array_reverse($expected);
    }

    private function index(): LogIndex
    {
        $index = new LogIndex($this->log, $this->tmp.'/index/x');
        $index->build();

        return $index;
    }

    public static function chunks(): array
    {
        return [[64, 1], [97, 3], [1000, 7], [1 << 20, 50]];
    }

    /** @dataProvider chunks */
    #[DataProvider('chunks')]
    public function test_finds_every_entry_with_a_secret_exactly_once(int $chunk, int $limit): void
    {
        $expected = $this->fixture();
        $index = $this->index();
        $finder = new SecretFinder(new EntryReader(1024, 1 << 20, null, new SecretScanner()), new SecretScanner(), $chunk);

        $found = [];
        $cursor = null;
        $calls = 0;
        do {
            $res = $finder->scan($index, $this->log, $cursor, $limit, 10.0);
            foreach ($res['entries'] as $e) {
                $found[] = $e['n'];
                $this->assertNotEmpty($e['secrets']);
            }
            $cursor = $res['next_cursor'];
            $this->assertLessThan(5000, ++$calls);
        } while ($cursor !== null);

        $this->assertSame($expected, $found);
    }

    public function test_rows_and_full_entries_are_masked(): void
    {
        $token = self::githubToken(1);
        file_put_contents($this->log, self::line(0, 'ERROR', "token {$token} failed", '{"password":"pw-not-real"}'."\n"));
        $index = $this->index();
        $reader = new EntryReader(16384, 1 << 20, null, new SecretScanner());

        $row = $reader->read($index, $this->log, [0])[0];
        $full = $reader->full($index, $this->log, 0);

        $this->assertSame('token ghp_[REDACTED:github-token] failed', $row['summary']);
        $this->assertEqualsCanonicalizing(['github-token', 'credential'], $row['secrets']);
        $this->assertStringNotContainsString(substr($token, 4), $full['message']);
        $this->assertStringNotContainsString('pw-not-real', $full['message']);
        $this->assertStringContainsString('"password":"[REDACTED:credential]"', $full['message']);
    }

    public function test_summary_is_masked_before_it_is_shortened(): void
    {
        $token = self::githubToken(2);
        file_put_contents($this->log, self::line(0, 'ERROR', str_repeat('x', 490).' '.$token));
        $index = $this->index();

        $row = (new EntryReader(16384, 1 << 20, null, new SecretScanner()))->read($index, $this->log, [0])[0];

        $this->assertStringNotContainsString('ghp_Zq7', $row['summary']);
    }

    public function test_search_cannot_be_used_to_guess_a_masked_secret(): void
    {
        $token = self::githubToken(3);
        file_put_contents($this->log, self::line(0, 'ERROR', "token {$token}").self::line(1, 'INFO', 'hello ghp_ world'));
        $index = $this->index();
        $reader = new EntryReader(16384, 1 << 20, null, new SecretScanner());
        $masked = new Searcher($reader, 4194304, new SecretScanner());
        $open = new Searcher($reader, 4194304);

        $guess = substr($token, 0, 10);
        $this->assertSame([], $masked->search($index, $this->log, $guess, null, null, 10, 5.0)['entries']);
        $this->assertCount(1, $open->search($index, $this->log, $guess, null, null, 10, 5.0)['entries'], 'Without masking the match is found.');

        // Text outside the secret is still searchable, also in the entry that has the secret.
        $this->assertSame([1], array_column($masked->search($index, $this->log, 'ghp_ world', null, null, 10, 5.0)['entries'], 'n'));
        $this->assertSame([0], array_column($masked->search($index, $this->log, 'token', null, null, 10, 5.0)['entries'], 'n'));
    }

    public function test_search_finds_an_earlier_visible_match_in_an_entry_whose_last_match_is_secret(): void
    {
        file_put_contents($this->log, self::line(0, 'ERROR', 'Zq7 visible then token '.self::githubToken(4)));
        $index = $this->index();

        $res = (new Searcher(new EntryReader(), 4194304, new SecretScanner()))->search($index, $this->log, 'zq7', null, null, 10, 5.0);

        $this->assertSame([0], array_column($res['entries'], 'n'));
    }
}
