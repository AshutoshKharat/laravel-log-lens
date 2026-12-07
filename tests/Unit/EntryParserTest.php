<?php

namespace Ashtra\LogLens\Tests\Unit;

use Ashtra\LogLens\Index\EntryParser;
use Ashtra\LogLens\Secrets\SecretScanner;
use PHPUnit\Framework\TestCase;

class EntryParserTest extends TestCase
{
    private function laravelException(string $msg = 'Order 4821 failed', int $line = 825): string
    {
        return '[2026-11-17 10:15:30] production.ERROR: '.$msg.' {"userId":5,"tenant":"acme","exception":"[object] '
            .'(Illuminate\\\\Database\\\\QueryException(code: 2002): '.$msg.' at /var/www/app/vendor/laravel/framework/src/Illuminate/Database/Connection.php:'.$line.')'."\n"
            ."[stacktrace]\n"
            ."#0 /var/www/app/vendor/laravel/framework/src/Illuminate/Database/Connection.php(779): Illuminate\\\\Database\\\\Connection->runQueryCallback()\n"
            ."#1 /var/www/app/app/Http/Controllers/OrderController.php(42): Illuminate\\\\Database\\\\Connection->select()\n"
            ."#2 [internal function]: App\\\\Http\\\\Controllers\\\\OrderController->show()\n"
            ."#3 {main}\n"
            ."\n"
            .'[previous exception] [object] (PDOException(code: 2002): Connection refused at /var/www/app/vendor/laravel/framework/src/Illuminate/Database/Connectors/Connector.php:65)'."\n"
            ."[stacktrace]\n"
            ."#0 /var/www/app/app/Services/Db.php(9): connect()\n"
            ."#1 {main}\n"
            .'"} ';
    }

    public function test_details_split_frames_previous_exceptions_and_context(): void
    {
        $parser = new EntryParser('/var/www/app');
        [, $body] = $parser->summarize($this->laravelException());

        $d = $parser->details($body);

        $this->assertSame(['userId' => 5, 'tenant' => 'acme'], $d['context']);
        $this->assertCount(4, $d['frames']);
        $this->assertSame(['n' => 1, 'file' => 'app/Http/Controllers/OrderController.php', 'line' => 42, 'call' => 'Illuminate\\Database\\Connection->select()', 'vendor' => false], $d['frames'][1]);
        $this->assertTrue($d['frames'][0]['vendor']);
        $this->assertSame('App\\Http\\Controllers\\OrderController->show()', $d['frames'][2]['call']);
        $this->assertSame('{main}', $d['frames'][3]['call']);

        $this->assertCount(1, $d['previous']);
        $this->assertSame('PDOException', $d['previous'][0]['exception']);
        $this->assertSame('Connection refused', $d['previous'][0]['message']);
        $this->assertSame(65, $d['previous'][0]['line']);
        $this->assertSame('app/Services/Db.php', $d['previous'][0]['frames'][0]['file']);
    }

    public function test_context_of_plain_messages(): void
    {
        $parser = new EntryParser();

        $this->assertSame(['ip' => '10.0.0.1', 'id' => 5], $parser->details('User logged in {"ip":"10.0.0.1","id":5} []')['context']);
        $this->assertSame(['ip' => '10.0.0.1'], $parser->details('User logged in {"ip":"10.0.0.1"}')['context']);
        $this->assertNull($parser->details('Plain message')['context']);
        $this->assertNull($parser->details('Broken {"ip": } json')['context']);
        $this->assertNull($parser->details('List [1,2]')['context']);
    }

    public function test_exception_groups_ignore_message_details(): void
    {
        $parser = new EntryParser('/var/www/app');
        $a = $parser->fingerprint($parser->summarize($this->laravelException('Order 1 failed'))[0]);
        $b = $parser->fingerprint($parser->summarize($this->laravelException('Order 999 failed for someone else'))[0]);
        $c = $parser->fingerprint($parser->summarize($this->laravelException('Order 1 failed', 826))[0]);

        $this->assertSame($a['key'], $b['key']);
        $this->assertNotSame($a['key'], $c['key']);
        $this->assertSame('Illuminate\\Database\\QueryException at vendor/laravel/framework/src/Illuminate/Database/Connection.php:825', $a['title']);
    }

    public function test_message_groups_ignore_numbers_ids_and_quoted_values(): void
    {
        $parser = new EntryParser();
        $fp = fn (string $msg) => $parser->fingerprint($parser->summarize("[2026-11-17 10:15:30] local.WARNING: {$msg}")[0]);

        $a = $fp('Slow query (2.4s) for user 5 id 3f2a9c1e-77aa-4b1c-9d2e-1234567890ab key "abc"');
        $b = $fp('Slow query (11.07s) for user 91822 id 0e1d2c3b-77aa-4b1c-9d2e-ffffffffffff key "something else"');
        $c = $fp('Cache miss for user 5');

        $this->assertSame($a['key'], $b['key']);
        $this->assertNotSame($a['key'], $c['key']);
        $this->assertSame('Slow query (#s) for user # id * key "…"', $a['title']);
    }

    /** Found with real Laravel output: the context JSON made titles like 'KYC check failed {"…":"…"}'. */
    public function test_message_groups_ignore_the_trailing_context(): void
    {
        $parser = new EntryParser();
        $fp = fn (string $msg) => $parser->fingerprint($parser->summarize("[2026-11-17 10:15:30] local.WARNING: {$msg}")[0]);

        $a = $fp('KYC check failed {"pan":"x","phone":"1"} []');
        $b = $fp('KYC check failed {"pan":"y"}');
        $c = $fp('KYC check failed');

        $this->assertSame('KYC check failed', $a['title']);
        $this->assertSame($a['key'], $b['key']);
        $this->assertSame($a['key'], $c['key']);
        // Braces in the middle of a message are not context.
        $this->assertSame('Template {name} missing for #', $fp('Template {name} missing for 42')['title']);
        $this->assertSame('Order {x} placed', $fp('Order {x} placed {"id":5}')['title']);
        $this->assertSame('Parse error near {broken', $fp('Parse error near {broken')['title']);
    }

    public function test_secrets_never_reach_groups(): void
    {
        $parser = new EntryParser(null, new SecretScanner());
        $token = 'gh'.'p_'.str_repeat('Zq7', 12);

        $fp = $parser->fingerprint($parser->summarize("[2026-11-17 10:15:30] local.ERROR: Login failed with token {$token}")[0]);

        $this->assertStringNotContainsString('Zq7Zq7', $fp['title']);
        $this->assertStringContainsString('[REDACTED:github-token]', $fp['title']);
    }

    public function test_crafted_frames_stay_fast(): void
    {
        $body = str_repeat('#1 '.str_repeat('(', 3000)."\n", 500).str_repeat('#2 a(1): '.str_repeat('x', 3000)."\n", 500);
        $start = microtime(true);
        (new EntryParser())->details($body);
        $this->assertLessThan(1.0, microtime(true) - $start);
    }

    public function test_invalid_utf8_is_still_scrubbed_and_valid_text_is_unchanged(): void
    {
        $parser = new EntryParser();

        $bad = $parser->issueFields("[2026-11-17 10:15:30] local.WARNING: Bad bytes \xC3\x28 \xFF end");
        $this->assertTrue(mb_check_encoding($bad['summary'], 'UTF-8'));
        $this->assertSame(mb_scrub("Bad bytes \xC3\x28 \xFF end", 'UTF-8'), $bad['summary']);

        $good = $parser->summarize('[2026-11-17 10:15:30] local.INFO: Grüße ✓ done')[0];
        $this->assertSame('Grüße ✓ done', $good['summary']);
    }

    /** Exception class and file are masked once and reused; a cached value must still be masked. */
    public function test_repeated_exception_fields_stay_masked(): void
    {
        $parser = new EntryParser('/var/www/app', new SecretScanner());
        $token = 'gh'.'p_'.str_repeat('Zq7', 12);
        $raw = '[2026-11-17 10:15:30] production.ERROR: x {"exception":"[object] (App\\\\Ex(code: 0): x at /var/www/app/'.$token.'/File.php:5)"}';

        for ($i = 0; $i < 3; $i++) {
            $fields = $parser->issueFields($raw);
            $this->assertStringNotContainsString('Zq7Zq7', (string) $fields['file']);
            $this->assertStringContainsString('[REDACTED:github-token]', (string) $fields['file']);
        }
        // Many different values: the cache is bounded and results stay right.
        for ($i = 0; $i < 3000; $i++) {
            $this->assertSame("F{$i}.php", $parser->issueFields(str_replace($token.'/File.php', "F{$i}.php", $raw))['file']);
        }
    }
}
