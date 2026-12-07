<?php

namespace Ashtra\LogLens\Tests\Feature;

use Ashtra\LogLens\Index\IndexManager;
use Ashtra\LogLens\LogFileRepository;
use Ashtra\LogLens\LogLensServiceProvider;
use Ashtra\LogLens\Tests\TempDir;
use Orchestra\Testbench\TestCase;

/** Attack regression tests for top issues, timeline and entry details (/break 2026-11-17, round 3). */
class InsightsSecurityTest extends TestCase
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
        $app['config']->set('log-lens.throttle', '10000,1');
    }

    private function api(string $path): string
    {
        return '/log-lens/api/files'.$path;
    }

    private function write(string $content): void
    {
        file_put_contents($this->tmp.'/logs/laravel.log', $content);
        $this->id = LogFileRepository::idFor(realpath($this->tmp.'/logs/laravel.log'));
    }

    /** Fake secrets, built in pieces so secret scanners do not flag this file. */
    private static function token(): string
    {
        return 'gh'.'p_'.'Rk4'.str_repeat('Wq7', 11);
    }

    public function test_secrets_never_reach_top_issues(): void
    {
        $token = self::token();
        $base = base_path();
        $log = '';
        for ($i = 0; $i < 3; $i++) {
            $log .= "[2026-11-17 10:0{$i}:00] production.WARNING: Login failed for token {$token} attempt {$i}\n";
            $log .= "[2026-11-17 10:0{$i}:30] production.ERROR: Upstream said no {\"exception\":\"[object] (RuntimeException(code: 0): "
                ."Call to https://app:Pa55-not-real@api.test failed at https://app:Pa55-not-real@cdn.test/x.php:3)\n[stacktrace]\n#0 {$base}/app/A.php(1): f()\n#1 {main}\n\"} \n";
        }
        $this->write($log);

        $list = $this->getJson($this->api("/{$this->id}/issues"))->assertOk();
        $this->assertSame(2, $list->json('total_groups'));
        $this->assertStringNotContainsString(substr($token, 4), $list->getContent());
        $this->assertStringNotContainsString('Pa55-not-real', $list->getContent());

        foreach ($list->json('groups') as $group) {
            $detail = $this->getJson($this->api("/{$this->id}/issues/{$group['key']}"))->assertOk();
            $this->assertStringNotContainsString(substr($token, 4), $detail->getContent());
            $this->assertStringNotContainsString('Pa55-not-real', $detail->getContent());
        }

        // Raw index file on disk is built from masked text too.
        $raw = (string) file_get_contents($this->tmp."/index/{$this->id}/issues.json");
        $this->assertStringNotContainsString(substr($token, 4), $raw);
        $this->assertStringNotContainsString('Pa55-not-real', $raw);
    }

    public function test_secrets_in_context_and_frames_are_masked_in_details(): void
    {
        $token = self::token();
        $this->write('[2026-11-17 10:00:00] production.ERROR: Boom {"password":"Pa55-not-real","api_token":"'.$token.'",'
            .'"exception":"[object] (RuntimeException(code: 0): Boom at /srv/app/x.php:3)'."\n[stacktrace]\n"
            ."#0 /srv/app/Client.php(9): call('Bearer ".str_repeat('Kx9', 10)."')\n#1 {main}\n\"} \n");

        $res = $this->getJson($this->api("/{$this->id}/entries/0?offset=0"))->assertOk();

        $this->assertStringNotContainsString('Pa55-not-real', $res->getContent());
        $this->assertStringNotContainsString(substr($token, 4), $res->getContent());
        $this->assertStringNotContainsString(str_repeat('Kx9', 10), $res->getContent());
        $this->assertSame('[REDACTED:credential]', $res->json('details.context.password'));
    }

    /**
     * A viewer reading top issues while another request is between writing issues.json
     * and the index meta must still get the groups, not an empty list that claims
     * counting just started.
     */
    public function test_issues_stay_visible_while_a_write_is_in_progress(): void
    {
        $log = '';
        for ($i = 0; $i < 5; $i++) {
            $log .= "[2026-11-17 10:0{$i}:00] production.ERROR: Same problem\n";
        }
        $this->write($log);
        $this->getJson($this->api("/{$this->id}/issues"))->assertOk()->assertJsonPath('groups.0.count', 5);

        // Simulate the window between the two writes: issues.json is one scan ahead of the meta.
        $path = $this->tmp."/index/{$this->id}/issues.json";
        $data = json_decode((string) file_get_contents($path), true);
        $data['size'] += 37;
        $data['groups'][array_key_first($data['groups'])]['count'] = 6;
        file_put_contents($path, json_encode($data));
        $lock = fopen($this->tmp."/index/{$this->id}/lock", 'c');
        flock($lock, LOCK_EX); // the writer still holds the lock

        try {
            $res = $this->getJson($this->api("/{$this->id}/issues"))->assertOk();
            $this->assertSame(1, $res->json('total_groups'));
            $this->assertNull($res->json('since_time'));
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    public function test_timeline_with_extreme_ranges_is_bounded_and_fast(): void
    {
        $log = '';
        for ($i = 0; $i < 200; $i++) {
            $log .= '['.date('Y-m-d H:i:s', 1_700_000_000 + $i * 3600)."] production.INFO: tick {$i}\n";
        }
        $this->write($log);

        foreach ([
            'from=0001-01-01&to=9999-12-31',
            'from=9999-12-31&to=0001-01-01',
            'from=1970-01-01T00:00&buckets=200',
            'since=15m&buckets=200',
            'to=0001-01-01',
        ] as $q) {
            $start = microtime(true);
            $res = $this->getJson($this->api("/{$this->id}/timeline?{$q}"));
            $this->assertContains($res->status(), [200, 422], $q);
            if ($res->status() === 200) {
                $this->assertLessThanOrEqual(202, count($res->json('buckets')), $q);
            }
            $this->assertLessThan(2.0, microtime(true) - $start, $q);
        }
    }

    public function test_new_endpoints_respect_the_gate_and_throttle_group(): void
    {
        $this->write("[2026-11-17 10:00:00] production.ERROR: x\n");
        $key = str_repeat('a', 16);
        $this->app['env'] = 'production';

        foreach (["/{$this->id}/issues", "/{$this->id}/issues/{$key}", "/{$this->id}/timeline"] as $path) {
            $this->getJson($this->api($path))->assertForbidden();
        }

        foreach (['log-lens.issues', 'log-lens.issue', 'log-lens.timeline'] as $name) {
            $route = app('router')->getRoutes()->getByName($name);
            $this->assertNotNull($route, $name);
            $this->assertTrue(collect($route->gatherMiddleware())->contains(fn ($m) => str_starts_with((string) $m, 'throttle:')), $name);
        }
    }

    public function test_issue_key_and_inputs_are_validated(): void
    {
        $this->write("[2026-11-17 10:00:00] production.ERROR: x\n");

        $this->getJson($this->api("/{$this->id}/issues/../../etc"))->assertNotFound();
        $this->getJson($this->api("/{$this->id}/issues/ABCDEFABCDEFABCD"))->assertNotFound();
        $this->getJson($this->api("/{$this->id}/issues?level[]=error"))->assertStatus(422);
        $this->getJson($this->api("/{$this->id}/timeline?buckets=9"))->assertStatus(422);
        $this->getJson($this->api("/{$this->id}/timeline?buckets=abc"))->assertStatus(422);
    }

    public function test_index_command_budget_cannot_be_abused_into_a_hang(): void
    {
        $this->write(str_repeat("[2026-11-17 10:00:00] production.ERROR: x\n", 50));
        $this->artisan('log-lens:index', ['--budget' => '-5'])->assertSuccessful();
        $this->artisan('log-lens:index', ['--budget' => 'abc'])->assertSuccessful();
        $this->assertSame(50, app(IndexManager::class)->for(app(LogFileRepository::class)->find($this->id))->count());
    }
}
