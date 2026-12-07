<?php

namespace Ashtra\LogLens\Tests\Feature;

use Ashtra\LogLens\LogFileRepository;
use Ashtra\LogLens\LogLensServiceProvider;
use Ashtra\LogLens\Tests\TempDir;
use Orchestra\Testbench\TestCase;

/** Issue trends, resolve / ignore / regressed, personal data in groups. */
class IssueWorkflowTest extends TestCase
{
    use TempDir;

    private string $id;

    protected function setUp(): void
    {
        $this->makeTempDir();
        parent::setUp();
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
        $app['env'] = 'local';
        $app['config']->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
        $app['config']->set('log-lens.paths', [$this->tmp.'/logs']);
        $app['config']->set('log-lens.index_path', $this->tmp.'/index');
        $app['config']->set('log-lens.state_path', $this->tmp.'/state');
        $app['config']->set('log-lens.audit.path', $this->tmp.'/audit/log-lens-audit.log');
        $app['config']->set('log-lens.throttle', '10000,1');
    }

    private function api(string $path): string
    {
        return '/log-lens/api/files'.$path;
    }

    private static function dayAt(int $day, int $hour = 10): string
    {
        return date('Y-m-d H:i:s', strtotime('2026-11-01 00:00:00') + $day * 86400 + $hour * 3600);
    }

    private function write(string $content, bool $append = false): void
    {
        file_put_contents($this->tmp.'/logs/laravel.log', $content, $append ? FILE_APPEND : 0);
        $this->id = LogFileRepository::idFor(realpath($this->tmp.'/logs/laravel.log'));
    }

    private function postWithCsrf(string $uri, array $data)
    {
        return $this->withSession(['_token' => 't'])->withHeader('X-CSRF-TOKEN', 't')->postJson($uri, $data);
    }

    /** Payment errors: day 10 x1, day 14 x2, day 15 x4, day 16 x6. Cache warnings only on day 3. */
    private function fixture(): void
    {
        $log = '['.self::dayAt(3).'] production.WARNING: Cache cold for page 1'."\n";
        foreach ([10 => 1, 14 => 2, 15 => 4, 16 => 6] as $day => $n) {
            for ($i = 0; $i < $n; $i++) {
                $log .= '['.self::dayAt($day, 10 + $i).'] production.ERROR: Payment declined for order '.($day * 100 + $i)."\n";
            }
        }
        $this->write($log);
    }

    private function group(string $level, array $query = []): ?array
    {
        $res = $this->getJson($this->api("/{$this->id}/issues?".http_build_query($query)))->assertOk();

        return collect($res->json('groups'))->firstWhere('level', $level);
    }

    public function test_trend_has_seven_days_and_day_over_day_change(): void
    {
        $this->fixture();

        $res = $this->getJson($this->api("/{$this->id}/issues"))->assertOk();
        $g = collect($res->json('groups'))->firstWhere('level', 'error');

        // Newest entry is on day 16, so the 7 days are days 10..16.
        $this->assertSame([1, 0, 0, 0, 2, 4, 6], $g['trend'] ?? null);
        $this->assertSame(50, $g['change']); // 6 today vs 4 yesterday
        $this->assertSame(date('Y-m-d', strtotime(self::dayAt(10))), $res->json('trend_days.0'));
        $this->assertSame(date('Y-m-d', strtotime(self::dayAt(16))), $res->json('trend_days.6'));

        // A group with nothing on the last two days has no change figure.
        $this->assertNull(collect($res->json('groups'))->firstWhere('level', 'warning')['change']);
    }

    public function test_resolve_ignore_reopen_and_regressed(): void
    {
        $this->fixture();
        $error = $this->group('error');
        $warn = $this->group('warning');

        $this->postWithCsrf($this->api("/{$this->id}/issues/{$error['key']}/status"), ['status' => 'resolved'])->assertOk()->assertJsonPath('status', 'resolved');
        $this->postWithCsrf($this->api("/{$this->id}/issues/{$warn['key']}/status"), ['status' => 'ignored'])->assertOk();

        // Default list = active only.
        $res = $this->getJson($this->api("/{$this->id}/issues"))->assertOk();
        $this->assertSame(0, $res->json('total_groups'));
        $this->assertSame(['active' => 0, 'resolved' => 1, 'ignored' => 1], $res->json('status_counts'));
        $this->assertSame('resolved', $this->group('error', ['status' => 'resolved'])['status']);
        $this->assertSame('ignored', $this->group('warning', ['status' => 'all'])['status']);

        // The resolved payment error happens again -> regressed, back in the active list.
        $this->write('['.self::dayAt(17).'] production.ERROR: Payment declined for order 9999'."\n", true);
        $g = $this->group('error');
        $this->assertSame('regressed', $g['status']);
        $this->assertSame(14, $g['count']);

        // Reopen clears the state.
        $this->postWithCsrf($this->api("/{$this->id}/issues/{$warn['key']}/status"), ['status' => 'open'])->assertOk();
        $this->assertSame('open', $this->group('warning')['status']);
    }

    public function test_status_survives_rotation_because_it_is_keyed_by_fingerprint(): void
    {
        $this->fixture();
        $error = $this->group('error');
        $this->postWithCsrf($this->api("/{$this->id}/issues/{$error['key']}/status"), ['status' => 'ignored'])->assertOk();

        // New file content (rotation), same kind of error.
        $this->write('['.self::dayAt(20).'] production.ERROR: Payment declined for order 1'."\n");
        $this->assertNull($this->group('error'));
        $this->assertSame('ignored', $this->group('error', ['status' => 'ignored'])['status']);
    }

    public function test_status_change_needs_csrf_valid_status_and_existing_issue(): void
    {
        $this->fixture();
        $key = $this->group('error')['key'];

        $this->postJson($this->api("/{$this->id}/issues/{$key}/status"), ['status' => 'resolved'])->assertStatus(419);
        $this->postWithCsrf($this->api("/{$this->id}/issues/{$key}/status"), ['status' => 'deleted'])->assertStatus(422);
        $this->postWithCsrf($this->api("/{$this->id}/issues/".str_repeat('0', 16).'/status'), ['status' => 'resolved'])->assertNotFound();
    }

    public function test_status_change_can_be_blocked_by_gate(): void
    {
        $this->fixture();
        $key = $this->group('error')['key'];
        \Illuminate\Support\Facades\Gate::define('manageLogLensIssues', fn ($user = null) => false);

        $this->postWithCsrf($this->api("/{$this->id}/issues/{$key}/status"), ['status' => 'resolved'])->assertForbidden();
        $this->getJson($this->api(''))->assertJsonPath('can_manage_issues', false);
    }

    public function test_personal_data_never_reaches_groups(): void
    {
        $this->write('['.self::dayAt(1).'] production.ERROR: Refund failed for ravi.kumar@example.com phone 9876543210 card 4111 1111 1111 1111'."\n");

        $res = $this->getJson($this->api("/{$this->id}/issues"))->assertOk();
        $this->assertStringNotContainsString('ravi.kumar', $res->getContent());
        $this->assertStringNotContainsString('9876543210', $res->getContent());
        $this->assertStringNotContainsString('4111 1111', $res->getContent());
        $this->assertStringContainsString('@example.com', $res->getContent());
    }

    public function test_turning_pii_masking_on_rebuilds_old_groups(): void
    {
        config(['log-lens.pii.enabled' => false]);
        $this->app->forgetInstance(\Ashtra\LogLens\Secrets\SecretScanner::class);
        $this->app->forgetInstance(\Ashtra\LogLens\Index\IndexManager::class);
        $this->write('['.self::dayAt(1).'] production.ERROR: Refund failed for ravi.kumar@example.com'."\n");
        $this->assertStringContainsString('ravi.kumar', $this->getJson($this->api("/{$this->id}/issues"))->getContent());

        // Config change = new processes in production; a fresh app does the same here (PII on by default).
        $this->refreshApplication();
        $this->assertTrue(config('log-lens.pii.enabled'));
        $this->assertStringNotContainsString('ravi.kumar', $this->getJson($this->api("/{$this->id}/issues"))->getContent());
    }
}
