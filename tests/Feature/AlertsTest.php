<?php

namespace Ashtra\LogLens\Tests\Feature;

use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Mail;
use Ashtra\LogLens\Alerts\AlertMail;
use Ashtra\LogLens\Issues\IssueStateStore;
use Ashtra\LogLens\LogFileRepository;
use Ashtra\LogLens\LogLensServiceProvider;
use Ashtra\LogLens\Tests\TempDir;
use Orchestra\Testbench\TestCase;

class AlertsTest extends TestCase
{
    use TempDir;

    private const SLACK = 'https://hooks.slack.test/services/T000/B000/fake';
    private const HOOK = 'https://alerts.example.test/log-lens';

    protected function setUp(): void
    {
        $this->makeTempDir();
        parent::setUp();
        Http::fake(['*' => Http::response('ok', 200)]);
    }

    protected function tearDown(): void
    {
        parent::tearDown();
        $this->removeTempDir();
    }

    protected function getPackageProviders($app): array
    {
        return [LogLensServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.url', 'https://shop.example.test');
        $app['config']->set('log-lens.paths', [$this->tmp.'/logs']);
        $app['config']->set('log-lens.index_path', $this->tmp.'/index');
        $app['config']->set('log-lens.state_path', $this->tmp.'/state');
        $app['config']->set('log-lens.audit.path', $this->tmp.'/audit.log');
        $app['config']->set('log-lens.alerts.enabled', true);
        $app['config']->set('log-lens.alerts.slack_webhook', self::SLACK);
        $app['config']->set('log-lens.alerts.webhook', self::HOOK);
        $app['config']->set('log-lens.alerts.mail_to', 'oncall@example.test, lead@example.test');
        $app['config']->set('log-lens.alerts.spike', ['window_minutes' => 15, 'factor' => 3, 'min_count' => 10]);
    }

    private static function line(int $minute, string $level, string $message): string
    {
        return '['.date('Y-m-d H:i:s', strtotime('2026-11-17 08:00:00') + $minute * 60)."] production.{$level}: {$message}\n";
    }

    private function append(string $text): void
    {
        file_put_contents($this->tmp.'/logs/laravel.log', $text, FILE_APPEND);
    }

    private function indexAndAlert(): void
    {
        $this->artisan('log-lens:index')->assertSuccessful();
        $this->artisan('log-lens:alerts')->assertSuccessful();
    }

    private function slackTexts(): array
    {
        return Http::recorded()->filter(fn ($r) => $r[0]->url() === self::SLACK)->map(fn ($r) => $r[0]->data()['text'])->values()->all();
    }

    public function test_first_run_only_records_a_baseline(): void
    {
        Mail::fake();
        $this->append(self::line(0, 'ERROR', 'Payment declined for order 1'));
        $this->indexAndAlert();

        Http::assertNothingSent();
        Mail::assertNothingOutgoing();
    }

    public function test_new_issue_alert_on_all_channels_with_link_and_masked_text(): void
    {
        Mail::fake();
        $this->append(self::line(0, 'ERROR', 'Payment declined for order 1'));
        $this->indexAndAlert(); // baseline

        $this->append(self::line(5, 'ERROR', 'Refund failed for ravi.kumar@example.com with token gh'.'p_'.str_repeat('Zq7', 12)));
        $this->append(self::line(6, 'WARNING', 'Cache cold')); // below min level: no alert
        $this->indexAndAlert();

        $texts = $this->slackTexts();
        $this->assertCount(1, $texts);
        $this->assertStringContainsString('New issue', $texts[0]);
        $this->assertStringContainsString('Refund failed for [REDACTED:email]@example.com', $texts[0]);
        $this->assertStringNotContainsString('Zq7Zq7', $texts[0]);
        $this->assertStringNotContainsString('Cache cold', $texts[0]);
        $this->assertStringContainsString('https://shop.example.test/log-lens#', $texts[0]);

        Http::assertSent(fn (HttpRequest $r) => $r->url() === self::HOOK
            && $r['event'] === 'new_issue' && $r['file'] === 'laravel.log' && count($r['issues']) === 1);
        Mail::assertSent(AlertMail::class, 1); // assertSentCount() is Laravel 10+

        // Same issue again: no second alert.
        $this->append(self::line(7, 'ERROR', 'Refund failed for asha@example.com with token gh'.'p_'.str_repeat('Ab9', 12)));
        $this->indexAndAlert();
        $this->assertCount(1, $this->slackTexts());
    }

    public function test_regressed_issue_alerts_once(): void
    {
        $this->append(self::line(0, 'ERROR', 'Payment declined for order 1'));
        $this->indexAndAlert();

        $key = array_key_first(json_decode((string) file_get_contents(glob($this->tmp.'/index/*/issues.json')[0]), true)['groups']);
        app(IssueStateStore::class)->set($key, 'resolved', date('Y-m-d H:i:s', strtotime('2026-11-17 08:00:00')), 'test');

        $this->append(self::line(30, 'ERROR', 'Payment declined for order 2'));
        $this->indexAndAlert();
        $this->indexAndAlert();

        $texts = $this->slackTexts();
        $this->assertCount(1, $texts);
        $this->assertStringContainsString('Regressed', $texts[0]);
    }

    public function test_error_spike_alerts_with_cooldown(): void
    {
        // Quiet hour: 1 error per 15 minutes.
        $log = '';
        foreach ([0, 15, 30, 45] as $m) {
            $log .= self::line($m, 'ERROR', 'Background job slow');
        }
        $this->append($log);
        $this->indexAndAlert();

        // Burst: 30 errors in the next 10 minutes.
        $burst = '';
        for ($i = 0; $i < 30; $i++) {
            $burst .= self::line(60 + intdiv($i, 3), 'ERROR', 'Background job slow');
        }
        $this->append($burst);
        $this->indexAndAlert();

        $texts = $this->slackTexts();
        $this->assertCount(1, $texts);
        $this->assertStringContainsString('Error spike', $texts[0]);
        $this->assertStringContainsString('30 errors in the last 15 minutes', $texts[0]);

        // Still spiking a few minutes later: cooldown, no second message.
        $this->append(self::line(72, 'ERROR', 'Background job slow'));
        $this->indexAndAlert();
        $this->assertCount(1, $this->slackTexts());
    }

    public function test_only_https_webhooks_are_called(): void
    {
        config(['log-lens.alerts.slack_webhook' => 'http://169.254.169.254/latest', 'log-lens.alerts.webhook' => 'file:///etc/passwd', 'log-lens.alerts.mail_to' => null]);
        $this->append(self::line(0, 'ERROR', 'a'));
        $this->indexAndAlert();
        $this->append(self::line(1, 'ERROR', 'something new'));
        $this->indexAndAlert();

        Http::assertNothingSent();
    }

    public function test_a_failing_channel_does_not_break_the_others(): void
    {
        Http::fake([self::SLACK => Http::response('down', 500), '*' => Http::response('ok', 200)]);
        $this->append(self::line(0, 'ERROR', 'a'));
        $this->indexAndAlert();
        $this->append(self::line(1, 'ERROR', 'something new'));
        $this->indexAndAlert();

        Http::assertSent(fn (HttpRequest $r) => $r->url() === self::HOOK);
    }

    public function test_alerts_are_off_by_default_and_scheduled_when_on(): void
    {
        // Alerts need the scheduler, so turning alerts on schedules them even when background indexing is off
        // (the alerts command indexes new lines itself).
        $events = collect(app(Schedule::class)->events())->map(fn ($e) => (string) $e->command);
        $this->assertTrue($events->contains(fn ($c) => str_contains($c, 'log-lens:alerts')));
        $this->assertFalse($events->contains(fn ($c) => str_contains($c, 'log-lens:index')));

        // The package default (no env set) is off.
        $defaults = require __DIR__.'/../../config/log-lens.php';
        $this->assertFalse((bool) $defaults['alerts']['enabled']);
    }
}
