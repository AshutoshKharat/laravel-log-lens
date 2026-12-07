<?php

namespace Ashtra\LogLens\Tests\Unit;

use Ashtra\LogLens\Index\EntryReader;
use Ashtra\LogLens\Index\LogIndex;
use Ashtra\LogLens\Tests\TempDir;
use PHPUnit\Framework\TestCase;

class EntryReaderTest extends TestCase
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

    /** Exactly what Laravel 10-12 writes for an exception (JSON escaped backslashes). */
    private static function exceptionEntry(string $message = 'SQLSTATE[HY000] [2002] Connection refused (at /fake/in-message.php:1)'): string
    {
        return '[2026-11-17 10:15:30] production.ERROR: '.$message.' {"userId":5,"exception":"[object] '
            .'(Illuminate\\\\Database\\\\QueryException(code: 2002): '.$message.' at /var/www/app/vendor/laravel/framework/src/Illuminate/Database/Connection.php:825)'."\n"
            ."[stacktrace]\n"
            ."#0 /var/www/app/vendor/laravel/framework/src/Illuminate/Database/Connection.php(779): Illuminate\\\\Database\\\\Connection->runQueryCallback()\n"
            ."#1 /var/www/app/app/Http/Controllers/OrderController.php(42): Illuminate\\\\Database\\\\Connection->select()\n"
            ."#2 {main}\n"
            ."\n"
            .'[previous exception] [object] (PDOException(code: 2002): Connection refused at /var/www/app/vendor/laravel/framework/src/Illuminate/Database/Connectors/Connector.php:65)'."\n"
            ."[stacktrace]\n"
            ."#0 {main}\n"
            .'"} '."\n";
    }

    private function reader(int $preview = 16384, int $max = 5242880): EntryReader
    {
        return new EntryReader($preview, $max, '/var/www/app');
    }

    private function build(string $content): LogIndex
    {
        file_put_contents($this->log, $content);
        $index = new LogIndex($this->log, $this->tmp.'/index/x');
        $index->build();

        return $index;
    }

    public function test_laravel_exception_shows_class_file_line_and_clean_summary(): void
    {
        $index = $this->build(self::line(0, 'INFO').self::exceptionEntry());

        $e = $this->reader()->read($index, $this->log, [1])[0];

        $this->assertSame('error', $e['level']);
        $this->assertSame('2026-11-17 10:15:30', $e['datetime']);
        $this->assertSame('production', $e['channel']);
        $this->assertSame('SQLSTATE[HY000] [2002] Connection refused (at /fake/in-message.php:1)', $e['summary']);
        $this->assertSame('Illuminate\\Database\\QueryException', $e['exception']);
        $this->assertSame('vendor/laravel/framework/src/Illuminate/Database/Connection.php', $e['file']);
        $this->assertSame(825, $e['line']);
        $this->assertSame(strlen(self::line(0, 'INFO')), $e['offset']);
        $this->assertArrayNotHasKey('message', $e, 'List rows stay small; the body is loaded on click.');
    }

    public function test_full_entry_returns_the_whole_text(): void
    {
        $index = $this->build(self::line(0, 'INFO').self::exceptionEntry());

        $e = $this->reader(64)->full($index, $this->log, 1);

        $this->assertFalse($e['truncated']);
        $this->assertSame(825, $e['line'], 'Location is parsed from the full text when the preview is too short.');
        $this->assertStringStartsWith('SQLSTATE[HY000]', $e['message']);
        $this->assertStringContainsString('[previous exception]', $e['message']);
        $this->assertStringEndsWith('"}', $e['message']);
        $this->assertSame(strlen(self::exceptionEntry()), $e['bytes']);
    }

    public function test_full_entry_is_capped(): void
    {
        $index = $this->build(self::line(0, 'ERROR', str_repeat('x', 5000)));

        $e = $this->reader(1024, 2048)->full($index, $this->log, 0);

        $this->assertTrue($e['truncated']);
        $this->assertLessThanOrEqual(2048, strlen($e['message']));
    }

    public function test_plain_php_error_location(): void
    {
        $index = $this->build(self::line(0, 'ERROR', 'PHP Fatal error:  Allowed memory size exhausted in /var/www/app/app/Jobs/Import.php on line 88'));

        $e = $this->reader()->read($index, $this->log, [0])[0];

        $this->assertNull($e['exception']);
        $this->assertSame('app/Jobs/Import.php', $e['file']);
        $this->assertSame(88, $e['line']);
    }

    public function test_windows_paths(): void
    {
        $entry = '[2026-11-17 10:15:30] local.ERROR: Boom {"exception":"[object] (Exception(code: 0): Boom at C:\\\\inetpub\\\\app\\\\routes\\\\web.php:7)'."\n[stacktrace]\n#0 {main}\n\"} \n";
        $index = $this->build($entry);

        $e = $this->reader()->read($index, $this->log, [0])[0];

        $this->assertSame('Exception', $e['exception']);
        $this->assertSame('C:\\inetpub\\app\\routes\\web.php', $e['file']);
        $this->assertSame(7, $e['line']);
    }

    public function test_exception_without_stacktrace(): void
    {
        $entry = '[2026-11-17 10:15:30] local.ERROR: Boom {"exception":"[object] (RuntimeException(code: 0): Boom at /var/www/app/app/X.php:3)"} '."\n";
        $index = $this->build($entry);

        $e = $this->reader()->read($index, $this->log, [0])[0];

        $this->assertSame('RuntimeException', $e['exception']);
        $this->assertSame('app/X.php', $e['file']);
        $this->assertSame(3, $e['line']);
        $this->assertSame('Boom', $e['summary']);
    }

    public function test_entry_without_location(): void
    {
        $index = $this->build(self::line(0, 'INFO', 'User 5 logged in {"ip":"10.0.0.1"}'));

        $e = $this->reader()->read($index, $this->log, [0])[0];

        $this->assertNull($e['exception']);
        $this->assertNull($e['file']);
        $this->assertNull($e['line']);
        $this->assertSame('User 5 logged in {"ip":"10.0.0.1"}', $e['summary']);
    }

    public function test_long_summary_is_shortened_safely(): void
    {
        $index = $this->build(self::line(0, 'INFO', str_repeat('é', 2000)));

        $e = $this->reader()->read($index, $this->log, [0])[0];

        $this->assertLessThanOrEqual(501, mb_strlen($e['summary']));
        $this->assertTrue(mb_check_encoding($e['summary'], 'UTF-8'));
    }

    /** "[stacktrace]" is a continuation line that starts with "[" and must stay part of the entry. */
    public function test_unindexed_tail_that_is_not_a_header_belongs_to_the_last_entry(): void
    {
        $index = $this->build(self::line(0).'[2026-11-17 10:15:30] local.ERROR: Boom'."\n");
        file_put_contents($this->log, "[stacktrace]\n#0 {main}", FILE_APPEND); // not indexed yet

        $e = $this->reader()->full($index, $this->log, 1);

        $this->assertSame("Boom\n[stacktrace]\n#0 {main}", $e['message']);
    }

    public function test_unindexed_new_entry_is_not_glued_to_the_last_entry(): void
    {
        $index = $this->build(self::line(0).self::line(1));
        file_put_contents($this->log, '[2026-11-17 10:15:30] local.INFO: still writing', FILE_APPEND);

        $e = $this->reader()->full($index, $this->log, 1);

        $this->assertSame('message 1', $e['message']);
    }
}
