<?php

namespace Ashtra\LogLens\Tests\Feature;

use Illuminate\Console\Scheduling\Schedule;
use Ashtra\LogLens\LogFileRepository;
use Ashtra\LogLens\LogLensServiceProvider;
use Ashtra\LogLens\Tests\TempDir;
use Orchestra\Testbench\TestCase;

/** Top issues, timeline, stack trace details, editor links, scheduler. */
class InsightsTest extends TestCase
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

    private static function exception(int $i, string $class, string $file, int $line, string $msg): string
    {
        $ts = date('Y-m-d H:i:s', 1_700_000_000 + $i * 60);

        $base = base_path();

        return "[{$ts}] production.ERROR: {$msg} {\"userId\":{$i},\"exception\":\"[object] ({$class}(code: 0): {$msg} at {$base}/{$file}:{$line})\n[stacktrace]\n"
            ."#0 {$base}/vendor/laravel/framework/src/Illuminate/Pipeline/Pipeline.php(183): handle()\n"
            ."#1 {$base}/{$file}({$line}): run()\n#2 {main}\n\"} \n";
    }

    /** 30 entries, one per minute: 12 query errors, 6 null errors, 6 slow-query warnings, 6 info. */
    private function writeFixture(): void
    {
        $content = '';
        for ($i = 0; $i < 30; $i++) {
            $ts = date('Y-m-d H:i:s', 1_700_000_000 + $i * 60);
            $content .= match ($i % 5) {
                0, 1 => self::exception($i, 'Illuminate\\\\Database\\\\QueryException', 'app/Services/Orders.php', 42, "Order {$i} failed"),
                2 => self::exception($i, 'Error', 'app/Http/Controllers/CartController.php', 17, 'Call to a member function load() on null'),
                3 => "[{$ts}] production.WARNING: Slow query (".($i % 7).".2s) on products page {$i}\n",
                default => "[{$ts}] production.INFO: Request {$i} done\n",
            };
        }
        file_put_contents($this->tmp.'/logs/laravel.log', $content);
        $this->id = LogFileRepository::idFor(realpath($this->tmp.'/logs/laravel.log'));
    }

    public function test_top_issues_group_and_count(): void
    {
        $this->writeFixture();

        $res = $this->getJson($this->api("/{$this->id}/issues"))->assertOk();

        $this->assertSame(3, $res->json('total_groups'));
        $this->assertNull($res->json('since_time'));
        $top = $res->json('groups.0');
        $this->assertSame('Illuminate\\Database\\QueryException', $top['exception']);
        $this->assertSame('app/Services/Orders.php', $top['file']);
        $this->assertSame(42, $top['line']);
        $this->assertSame(12, $top['count']);
        $this->assertSame('error', $top['level']);
        $this->assertSame('Orders.php:42', $top['query']);
        $this->assertSame(date('Y-m-d H:i:s', 1_700_000_000), $top['first_time']);
        $this->assertSame(date('Y-m-d H:i:s', 1_700_000_000 + 26 * 60), $top['last_time']);
        $this->assertSame('Order 26 failed', $top['sample']);

        $warn = collect($res->json('groups'))->firstWhere('level', 'warning');
        $this->assertSame(6, $warn['count']);
        $this->assertSame('Slow query (#s) on products page #', $warn['title']);
        $this->assertSame('on products page', $warn['query']);
    }

    public function test_issues_keep_counting_as_the_log_grows_without_double_counting(): void
    {
        $this->writeFixture();
        $this->getJson($this->api("/{$this->id}/issues"))->assertOk();

        // Info-only append: issues must carry forward, not reset.
        file_put_contents($this->tmp.'/logs/laravel.log', "[2023-11-15 00:00:00] production.INFO: later\n", FILE_APPEND);
        $this->getJson($this->api("/{$this->id}/entries"))->assertOk();
        $this->getJson($this->api("/{$this->id}/issues"))->assertOk()->assertJsonPath('groups.0.count', 12);

        file_put_contents($this->tmp.'/logs/laravel.log', self::exception(99, 'Error', 'app/Http/Controllers/CartController.php', 17, 'again'), FILE_APPEND);
        $res = $this->getJson($this->api("/{$this->id}/issues"))->assertOk();
        $this->assertSame(7, collect($res->json('groups'))->firstWhere('line', 17)['count']);
        $this->getJson($this->api("/{$this->id}/issues"))->assertOk()->assertJsonPath('groups.0.count', 12);
    }

    public function test_issue_filters_and_sort(): void
    {
        $this->writeFixture();

        $this->getJson($this->api("/{$this->id}/issues?level=warning"))->assertOk()->assertJsonPath('total_groups', 1);
        $recent = $this->getJson($this->api("/{$this->id}/issues?sort=recent"))->assertOk();
        $this->assertSame(date('Y-m-d H:i:s', 1_700_000_000 + 28 * 60), $recent->json('groups.0.last_time'));
        $this->getJson($this->api("/{$this->id}/issues?to=".urlencode(date('Y-m-d H:i:s', 1_700_000_000 + 60))))->assertOk()->assertJsonPath('total_groups', 1);
        $this->getJson($this->api("/{$this->id}/issues?sort=evil"))->assertStatus(422);
    }

    public function test_issue_occurrences(): void
    {
        $this->writeFixture();
        $key = $this->getJson($this->api("/{$this->id}/issues"))->json('groups.0.key');

        $res = $this->getJson($this->api("/{$this->id}/issues/{$key}"))->assertOk();

        $this->assertSame([26, 25, 21, 20, 16, 15, 11, 10, 6, 5], array_column($res->json('entries'), 'n'));
        $this->assertSame(12, $res->json('count'));
        $this->getJson($this->api("/{$this->id}/issues/".str_repeat('0', 16)))->assertNotFound();
        $this->getJson($this->api("/{$this->id}/issues/not-a-key"))->assertNotFound();
    }

    public function test_timeline_counts_match_the_entries(): void
    {
        $this->writeFixture();

        $res = $this->getJson($this->api("/{$this->id}/timeline?buckets=10"))->assertOk();

        $this->assertSame(300, $res->json('width')); // 30 minutes in at most 10 buckets -> 5 min
        $buckets = $res->json('buckets');
        $this->assertSame(30, array_sum(array_column($buckets, 'total')));
        $this->assertSame(18, array_sum(array_map(fn ($b) => $b['levels']['error'] ?? 0, $buckets)));
        foreach ($buckets as $b) {
            $this->assertSame($b['total'], array_sum($b['levels']));
        }

        $ranged = $this->getJson($this->api("/{$this->id}/timeline?from=".urlencode(date('Y-m-d H:i:s', 1_700_000_000 + 600)).'&to='.urlencode(date('Y-m-d H:i:s', 1_700_000_000 + 1199))))->assertOk();
        $this->assertSame(10, array_sum(array_column($ranged->json('buckets'), 'total')));
        $this->getJson($this->api("/{$this->id}/timeline?buckets=5000"))->assertStatus(422);

        // File edges, so the chart can stop scrolling there (also for an empty range).
        $this->assertSame(date('Y-m-d H:i:s', 1_700_000_000), $ranged->json('earliest'));
        $this->assertSame(date('Y-m-d H:i:s', 1_700_000_000 + 29 * 60), $ranged->json('latest'));
        $this->getJson($this->api("/{$this->id}/timeline?from=2030-01-01"))->assertOk()
            ->assertJsonCount(0, 'buckets')->assertJsonPath('latest', date('Y-m-d H:i:s', 1_700_000_000 + 29 * 60));
    }

    public function test_timeline_default_span_when_configured(): void
    {
        config(['log-lens.timeline_range' => '7d']);
        $day = 86400;
        $t = fn (int $sec) => date('Y-m-d H:i:s', 1_700_000_000 + $sec);
        $content = '';
        foreach ([0, $day, 2 * $day, 5 * $day, 6 * $day, 9 * $day, 10 * $day] as $i => $sec) {
            $content .= '['.$t($sec)."] production.ERROR: event {$i}\n";
        }
        file_put_contents($this->tmp.'/logs/laravel.log', $content);
        $id = LogFileRepository::idFor(realpath($this->tmp.'/logs/laravel.log'));

        // Newest entry is day 10, so the chart starts at day 3: days 5, 6, 9, 10 = 4 entries.
        $res = $this->getJson($this->api("/{$id}/timeline"))->assertOk();
        $this->assertSame(4, $res->json('total'));
        $this->assertSame(4, array_sum(array_column($res->json('buckets'), 'total')));
        $this->assertSame($t(3 * $day), $res->json('from'));
        $this->assertSame($t(10 * $day), $res->json('to'));
        $this->assertTrue($res->json('default_range'));
        $this->assertSame('7d', $res->json('default_span'));
        $this->assertSame($t(0), $res->json('earliest'));

        // An explicit range wins over the default.
        $all = $this->getJson($this->api("/{$id}/timeline?from=".urlencode($t(0))))->assertOk();
        $this->assertSame(7, $all->json('total'));
        $this->assertFalse($all->json('default_range'));

        // The list is not limited by the chart default.
        $this->getJson($this->api("/{$id}/entries"))->assertOk()->assertJsonPath('total', 7);

        // Config null (the default): whole file.
        config(['log-lens.timeline_range' => null]);
        $whole = $this->getJson($this->api("/{$id}/timeline"))->assertOk();
        $this->assertSame(7, $whole->json('total'));
        $this->assertFalse($whole->json('default_range'));
        $this->assertSame($t(0), $whole->json('from'));
    }

    public function test_timeline_shows_the_whole_file_by_default(): void
    {
        $this->assertNull(config('log-lens.timeline_range'));
        $this->writeFixture();

        $res = $this->getJson($this->api("/{$this->id}/timeline"))->assertOk();
        $this->assertSame(30, $res->json('total'));
        $this->assertFalse($res->json('default_range'));
    }

    public function test_opened_entry_has_frames_and_context(): void
    {
        $this->writeFixture();
        $row = $this->getJson($this->api("/{$this->id}/entries?per_page=1&order=oldest"))->json('entries.0');

        $full = $this->getJson($this->api("/{$this->id}/entries/0?offset={$row['offset']}"))->assertOk();

        $this->assertSame(['userId' => 0], $full->json('details.context'));
        $this->assertCount(3, $full->json('details.frames'));
        $this->assertTrue($full->json('details.frames.0.vendor'));
        $this->assertFalse($full->json('details.frames.1.vendor'));
        $this->assertSame('app/Services/Orders.php', $full->json('details.frames.1.file'));
    }

    public function test_editor_links_only_from_known_templates(): void
    {
        $this->writeFixture();

        $page = $this->get('/log-lens')->assertOk();
        $page->assertSee('data-editor-url=""', false)->assertSee('data-editor-base=""', false);

        config(['log-lens.editor' => 'phpstorm', 'log-lens.editor_base_path' => '/Users/dev/shop']);
        $this->get('/log-lens')->assertSee('data-editor-url="phpstorm://open?file={path}&amp;line={line}"', false)
            ->assertSee('data-editor-base="/Users/dev/shop"', false);

        config(['log-lens.editor' => 'javascript:alert(1)//']);
        $this->get('/log-lens')->assertSee('data-editor-url=""', false);
    }

    private function indexEvents(): \Illuminate\Support\Collection
    {
        return collect(app(Schedule::class)->events())->filter(fn ($e) => str_contains((string) $e->command, 'log-lens:index'))->values();
    }

    /** Adding a job to someone's scheduler is opt-in. */
    public function test_scheduler_is_off_by_default(): void
    {
        $defaults = require __DIR__.'/../../config/log-lens.php';
        $this->assertFalse((bool) $defaults['schedule']['enabled']);

        $this->assertCount(0, $this->indexEvents());
    }

    public function test_scheduler_registers_the_index_command_when_enabled(): void
    {
        config(['log-lens.schedule.enabled' => true]);
        $this->refreshServiceProvider();

        $events = $this->indexEvents();
        $this->assertCount(1, $events);
        $this->assertSame('*/5 * * * *', $events->first()->expression);
        $this->assertStringContainsString('--budget=50', (string) $events->first()->command);
    }

    public function test_scheduler_cron_and_budget_are_configurable(): void
    {
        config(['log-lens.schedule' => ['enabled' => true, 'cron' => '*/15 * * * *', 'budget' => 20]]);
        $this->refreshServiceProvider();

        $events = $this->indexEvents();
        $this->assertSame('*/15 * * * *', $events->first()->expression);
        $this->assertStringContainsString('--budget=20', (string) $events->first()->command);
    }

    /** Env values arrive as strings: "false" must not switch it on. */
    public function test_scheduler_env_strings(): void
    {
        config(['log-lens.schedule.enabled' => 'false']);
        $this->refreshServiceProvider();
        $this->assertCount(0, $this->indexEvents());
    }

    /**
     * /break 2026-11-18: a typo in LOG_LENS_SCHEDULE_CRON made schedule:run throw for the whole
     * app, so the app's own jobs (backups, queues) stopped too. A bad value must only skip ours.
     */
    public function test_invalid_cron_never_breaks_the_apps_scheduler(): void
    {
        config(['log-lens.schedule' => ['enabled' => true, 'cron' => 'every 5 minutes', 'budget' => 50], 'log-lens.alerts.enabled' => true]);
        $this->refreshServiceProvider();

        $schedule = app(Schedule::class);
        $schedule->call(fn () => null)->everyMinute()->name('app-job');

        $this->assertCount(0, $this->indexEvents());
        foreach ($schedule->events() as $event) {
            $event->isDue($this->app); // throws on an invalid expression
        }
        $this->assertCount(1, $schedule->events(), 'only the app job is left');
    }

    /** A fresh Schedule, resolved again so the provider's callback runs with the current config. */
    private function refreshServiceProvider(): void
    {
        $this->app->forgetInstance(Schedule::class);
        $register = new \ReflectionMethod(\Ashtra\LogLens\LogLensServiceProvider::class, 'registerSchedule');
        if (PHP_VERSION_ID < 80100) {
            $register->setAccessible(true); // needed on PHP 8.0, deprecated in 8.5
        }
        $register->invoke(new \Ashtra\LogLens\LogLensServiceProvider($this->app));
    }

    public function test_index_command_honours_budget(): void
    {
        $this->writeFixture();
        $this->artisan('log-lens:index', ['--budget' => 30])->expectsOutputToContain('laravel.log: 30 entries')->assertSuccessful();
    }
}
