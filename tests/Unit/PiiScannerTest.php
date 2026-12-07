<?php

namespace Ashtra\LogLens\Tests\Unit;

use Ashtra\LogLens\Secrets\SecretScanner;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Personal data masking. All values are fake test numbers. */
class PiiScannerTest extends TestCase
{
    private function scanner(): SecretScanner
    {
        return new SecretScanner(SecretScanner::PII_RULES);
    }

    public static function pii(): array
    {
        return [
            'email with a typo after the domain' => ['user ravi.kumar@example.com1 sent', 'email', 'user [REDACTED:email]@example.com1'],
            'email followed by underscore' => ['export ravi.kumar@example.com_2026.csv', 'email', 'export [REDACTED:email]@example.com_2026'],
            'encoded email with a typo' => ['GET /u?e=ravi.kumar%40example.com1', 'email', '[REDACTED:email]%40example.com1'],
            'email keeps the domain' => ['user email ravi.kumar+test@example.co.in sent', 'email', '[REDACTED:email]@example.co.in'],
            'indian mobile' => ['call 9876543210 now', 'phone', 'call [REDACTED:phone] now'],
            'indian mobile with code' => ['call +91 98765-43210 now', 'phone', 'call [REDACTED:phone] now'],
            'international phone' => ['call +44 7911123456 now', 'phone', 'call [REDACTED:phone] now'],
            'pan' => ['pan ABCPE1234F on file', 'pan', 'pan [REDACTED:pan] on file'],
            // 2345 6789 0124 passes the Verhoeff check used by Aadhaar.
            'aadhaar' => ['aadhaar 2345 6789 0124 verified', 'aadhaar', 'aadhaar [REDACTED:aadhaar] verified'],
            // Visa test number, Luhn valid.
            'card' => ['card 4111 1111 1111 1111 charged', 'card', 'card [REDACTED:card] charged'],
            'card no spaces' => ['card=4242424242424242;', 'card', 'card=[REDACTED:card];'],
        ];
    }

    /** @dataProvider pii */
    #[DataProvider('pii')]
    public function test_masks_personal_data(string $text, string $rule, string $expected): void
    {
        [$masked, $rules] = $this->scanner()->mask($text);

        $this->assertContains($rule, $rules);
        $this->assertStringContainsString($expected, $masked);
    }

    public function test_checksums_avoid_masking_ordinary_numbers(): void
    {
        $text = 'order 2345 6789 0123 total 4111 1111 1111 1112 ts 1700000000123 id 123456789012 '
            .'price 1599.00 build 20261117 ip 10.0.0.1 version 3.4.5 user 512';

        $this->assertSame([], $this->scanner()->find($text));
    }

    public function test_pii_is_off_unless_enabled(): void
    {
        $this->assertSame([], (new SecretScanner())->find('mail ravi@example.com call 9876543210'));
    }

    public function test_only_chosen_rules_run(): void
    {
        [$masked] = (new SecretScanner(['email']))->mask('ravi@example.com 9876543210');

        $this->assertSame('[REDACTED:email]@example.com 9876543210', $masked);
    }

    public function test_signature_changes_with_rules(): void
    {
        $this->assertNotSame((new SecretScanner())->signature(), (new SecretScanner(['email']))->signature());
        $this->assertSame((new SecretScanner(['email', 'pan']))->signature(), (new SecretScanner(['pan', 'email']))->signature());
    }

    public function test_crafted_digits_stay_fast(): void
    {
        $text = str_repeat('1234 5678 ', 30000).str_repeat('a@', 30000).str_repeat('+9', 30000);
        $start = microtime(true);
        $this->scanner()->find($text);
        $this->assertLessThan(1.5, microtime(true) - $start);
    }
}
