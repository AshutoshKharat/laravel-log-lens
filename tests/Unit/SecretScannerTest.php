<?php

namespace Ashtra\LogLens\Tests\Unit;

use Ashtra\LogLens\Secrets\SecretScanner;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Fake secrets are built by concatenation so secret scanners (gitleaks) do not flag this file.
 */
class SecretScannerTest extends TestCase
{
    private static function fake(string $prefix, int $length, string $alphabet = 'Ab3Xy9Qz'): string
    {
        $out = $prefix;
        for ($i = 0; strlen($out) < strlen($prefix) + $length; $i++) {
            $out .= $alphabet[$i * 7 % strlen($alphabet)];
        }

        return $out;
    }

    public static function secrets(): array
    {
        $jwt = 'ey'.'JhbGciOiJIUzI1NiJ9.'.'ey'.'JzdWIiOiIxMjM0NTY3ODkwIn0.'.'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

        return [
            'aws access key id' => ['aws-access-key', 'key='.self::fake('AK'.'IA', 16, 'ABCDEFGHIJKLMNOP2345'), 'AKIA'],
            'github token' => ['github-token', 'token '.self::fake('gh'.'p_', 36), 'ghp_'],
            'gitlab token' => ['gitlab-token', self::fake('gl'.'pat-', 20), 'glpat-'],
            'stripe live key' => ['stripe-key', self::fake('sk'.'_live_', 24), 'sk_live_'],
            'slack token' => ['slack-token', self::fake('xo'.'xb-', 30, '1234-abcd'), 'xoxb-'],
            'google api key' => ['google-api-key', self::fake('AI'.'za', 35), 'AIza'],
            'openai / anthropic style key' => ['ai-api-key', self::fake('sk'.'-ant-api03-', 40), 'sk-ant-api03-'],
            'razorpay key' => ['razorpay-key', self::fake('rzp'.'_live_', 14), 'rzp_live_'],
            'jwt' => ['jwt', 'Authorization: x '.$jwt, 'eyJ'],
            'bearer token' => ['bearer-token', 'Authorization: Bearer '.self::fake('', 32), ''],
            'laravel app key' => ['laravel-app-key', 'APP_KEY=base'.'64:'.self::fake('', 43, 'abcXYZ123+/').'=', ''],
            'password in json' => ['credential', '{"email":"a@b.test","password":"Hunter2-not-real"}', ''],
            'password in php array' => ['credential', "'db_password' => 'S3cret-not-real'", ''],
            'url credentials' => ['url-credentials', 'mysql://app:Pa55-not-real@10.0.0.5:3306/shop', ''],
            'private key' => ['private-key', "-----BEGIN RSA PRIV"."ATE KEY-----\nMIIEow".str_repeat('IBAAKCAQEA', 20)."\n-----END RSA PRIV"."ATE KEY-----", ''],
        ];
    }

    /** @dataProvider secrets */
    #[DataProvider('secrets')]
    public function test_detects_and_masks(string $rule, string $text, string $keptPrefix): void
    {
        $scanner = new SecretScanner();

        [$masked, $rules] = $scanner->mask("before {$text} after");

        $this->assertContains($rule, $rules);
        $this->assertStringContainsString('[REDACTED:'.$rule.']', $masked);
        $this->assertStringStartsWith('before ', $masked);
        $this->assertStringEndsWith(' after', $masked);
        if ($keptPrefix !== '') {
            $this->assertStringContainsString($keptPrefix.'[REDACTED', $masked, 'Public prefix is kept so you know which key leaked.');
        }
        foreach ($scanner->find($text) as [$start, $end]) {
            $secret = substr($text, $start, $end - $start);
            $this->assertStringNotContainsString(substr($secret, strlen($keptPrefix)), $masked);
        }
    }

    public function test_ignores_normal_log_text(): void
    {
        $text = 'Order 4821 placed {"user_id":5,"total":"199.00"} cache key catalog:v3:page:12 '
            .'password reset link sent to a@b.test {"password":null} "remember_token":false '
            .'GET https://example.test/orders?page=2 took 41ms sha=da39a3ee5e6b4b0d3255bfef95601890afd80709';

        $this->assertSame([], (new SecretScanner())->find($text));
        $this->assertSame([$text, []], (new SecretScanner())->mask($text));
    }

    public function test_spans_are_sorted_and_do_not_overlap(): void
    {
        $text = 'Bearer '.'ey'.'JhbGciOiJIUzI1NiJ9.'.'ey'.'JzdWIiOiIxMjM0NTY3ODkwIn0.'.'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV'
            .' and '.self::fake('gh'.'p_', 36);

        $spans = (new SecretScanner())->find($text);

        $this->assertCount(2, $spans);
        $this->assertLessThan($spans[1][0], $spans[0][1]);
    }

    public function test_unfinished_private_key_is_masked_to_the_end(): void
    {
        $text = "key: -----BEGIN OPENSSH PRIV"."ATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA";

        [$masked] = (new SecretScanner())->mask($text);

        $this->assertStringNotContainsString('b3BlbnNzaC1rZXktdjEAAAAA', $masked);
    }

    public function test_crafted_input_stays_fast(): void
    {
        $text = str_repeat('password=', 20000).str_repeat('Bearer ', 20000).str_repeat('a://b:', 20000).str_repeat('eyJ.', 20000);

        $start = microtime(true);
        (new SecretScanner())->find($text);

        $this->assertLessThan(1.0, microtime(true) - $start);
    }

    /**
     * The "requires" pre-checks only skip work: find() must give exactly the spans it gives
     * with every pattern run on every text.
     */
    public function test_prechecks_never_change_the_result(): void
    {
        $fast = new SecretScanner(SecretScanner::PII_RULES);
        $full = new SecretScanner(SecretScanner::PII_RULES);
        $prop = new \ReflectionProperty(SecretScanner::class, 'rules');
        if (PHP_VERSION_ID < 80100) {
            $prop->setAccessible(true); // needed on PHP 8.0, deprecated in 8.5
        }
        $rules = $prop->getValue($full);
        foreach ($rules as &$rule) {
            unset($rule['requires']);
        }
        unset($rule);
        $full = (new \ReflectionClass(SecretScanner::class))->newInstanceWithoutConstructor();
        $prop->setValue($full, $rules);

        $texts = array_column(self::secrets(), 1);
        array_push($texts,
            '{"client_secret" : "abcd1234"}', "API_KEY=abcdef1234", 'auth_token=>xyz12345', "PRIVATE_KEY: 'k3y-not-real'",
            '"pwd":"x9y8z7w6"', 'refresh_token = tok-not-real', 'passwd:hunter22', 'Password="Hunter2-not-real"',
            'https://user:p4ss@example.test/x', 'HTTPS://USER:P4SS@EXAMPLE.TEST', 'redis://:only-pass@cache:6379',
            'mail ravi.kumar@example.com and ravi%40example.com and RAVI%40EXAMPLE.COM', 'call +44 7911123456 or 98765 43210',
            'pan abcpe1234f ABCPE1234F card 4111 1111 1111 1111 aadhaar 2345 6789 0124', 'no digits here at all',
            'token: ', 'key=', '://', 'password', "\xC3\x28 bad bytes password=Hunter2-not-real",
        );
        $texts[] = implode("\n", $texts);

        foreach ($texts as $text) {
            $this->assertSame($full->find($text), $fast->find($text), $text);
        }
    }
}
