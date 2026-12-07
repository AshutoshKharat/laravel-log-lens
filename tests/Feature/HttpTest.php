<?php

namespace Ashtra\LogLens\Tests\Feature;

use Illuminate\Support\Facades\Gate;
use Ashtra\LogLens\LogFileRepository;
use Ashtra\LogLens\LogLensServiceProvider;
use Ashtra\LogLens\Tests\TempDir;
use Orchestra\Testbench\TestCase;

class HttpTest extends TestCase
{
    use TempDir;

    private string $id;

    protected function setUp(): void
    {
        $this->makeTempDir();
        parent::setUp();

        $content = '';
        for ($i = 0; $i < 30; $i++) {
            $content .= self::line($i, $i % 3 ? 'INFO' : 'ERROR', $i === 7 ? 'payment <script>alert(1)</script> failed' : "message {$i}");
        }
        file_put_contents($this->tmp.'/logs/laravel.log', $content);
        $this->id = LogFileRepository::idFor(realpath($this->tmp.'/logs/laravel.log'));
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
    }

    /** DELETE with a valid CSRF token, like the UI sends it. */
    private function deleteWithCsrf(string $uri)
    {
        return $this->withSession(['_token' => 'test-token'])
            ->withHeader('X-CSRF-TOKEN', 'test-token')
            ->deleteJson($uri);
    }

    private function api(string $path): string
    {
        return '/log-lens/api/files'.$path;
    }

    public function test_page_loads_with_security_headers(): void
    {
        $res = $this->get('/log-lens');

        $res->assertOk()->assertSee('Log Lens');
        $res->assertSee('<svg class="logo"', false)
            ->assertSee('rel="icon" type="image/svg+xml" href="'.url('log-lens/assets/favicon.svg'), false)
            ->assertSee('rel="icon" type="image/png" sizes="32x32"', false)
            ->assertSee('rel="apple-touch-icon"', false)
            ->assertSee('name="theme-color"', false);
        $this->assertStringContainsString("script-src 'self'", $res->headers->get('Content-Security-Policy'));
        $this->assertSame('DENY', $res->headers->get('X-Frame-Options'));
        $this->assertStringContainsString('no-store', $res->headers->get('Cache-Control'));
    }

    public function test_assets_are_served(): void
    {
        $this->get('/log-lens/assets/app.js')->assertOk()->assertHeader('Content-Type', 'text/javascript; charset=utf-8');
        $this->get('/log-lens/assets/app.css')->assertOk();
        $this->get('/log-lens/assets/theme.js')->assertOk();
        $this->get('/log-lens/assets/favicon.svg')->assertOk()->assertHeader('Content-Type', 'image/svg+xml');
        $this->get('/log-lens/assets/favicon-32.png')->assertOk()->assertHeader('Content-Type', 'image/png');
        $png = $this->get('/log-lens/assets/apple-touch-icon.png')->assertOk()->assertHeader('Content-Type', 'image/png');
        $this->assertStringStartsWith("\x89PNG", $png->getContent());
        $this->get('/log-lens/assets/../config.php')->assertNotFound();
        $this->get('/log-lens/assets/other.js')->assertNotFound();
    }

    public function test_non_local_environment_is_denied_by_default(): void
    {
        $this->app['env'] = 'production';

        $this->get('/log-lens')->assertForbidden();
        $this->getJson($this->api(''))->assertForbidden();
    }

    public function test_custom_gate_is_respected(): void
    {
        $this->app['env'] = 'production';
        Gate::define('viewLogLens', fn ($user = null) => true);

        $this->getJson($this->api(''))->assertOk();
    }

    public function test_files_list_never_exposes_absolute_paths(): void
    {
        $res = $this->getJson($this->api(''));

        $res->assertOk()->assertJsonPath('files.0.id', $this->id)->assertJsonPath('files.0.name', 'laravel.log');
        $this->assertStringNotContainsString($this->tmp, $res->getContent());
        $this->assertFalse($res->json('can_delete'));
    }

    public function test_entries_are_paginated_newest_first(): void
    {
        $res = $this->getJson($this->api("/{$this->id}/entries?per_page=10&page=2"));

        $res->assertOk()
            ->assertJsonPath('indexing', false)
            ->assertJsonPath('total', 30)
            ->assertJsonPath('last_page', 3)
            ->assertJsonPath('entries.0.n', 19)
            ->assertJsonPath('levels.error', 10);
    }

    public function test_rows_carry_summary_not_body_and_open_returns_whole_entry(): void
    {
        $entry = '[2026-11-17 10:15:30] local.ERROR: Boom {"exception":"[object] (RuntimeException(code: 0): Boom at '
            .base_path('app/Http/Kernel.php').':12)'."\n[stacktrace]\n#0 {main}\n\"} \n";
        file_put_contents($this->tmp.'/logs/laravel.log', $entry, FILE_APPEND);

        $row = $this->getJson($this->api("/{$this->id}/entries?per_page=1"))->assertOk()->json('entries.0');
        $this->assertSame(30, $row['n']);
        $this->assertSame('Boom', $row['summary']);
        $this->assertSame('RuntimeException', $row['exception']);
        $this->assertSame('app/Http/Kernel.php', $row['file']);
        $this->assertSame(12, $row['line']);
        $this->assertArrayNotHasKey('message', $row);

        $this->getJson($this->api("/{$this->id}/entries/30?offset={$row['offset']}"))
            ->assertOk()
            ->assertJsonPath('truncated', false)
            ->assertJsonPath('line', 12)
            ->assertJsonPath('message', rtrim(substr($entry, strlen('[2026-11-17 10:15:30] local.ERROR: ')), "\n "));
    }

    public function test_open_entry_detects_a_changed_log(): void
    {
        $this->getJson($this->api("/{$this->id}/entries/5?offset=1"))->assertStatus(409);
        $this->getJson($this->api("/{$this->id}/entries/999?offset=0"))->assertNotFound();
        $this->getJson($this->api("/{$this->id}/entries/5"))->assertStatus(422);
        $this->getJson($this->api("/{$this->id}/entries/-1?offset=0"))->assertNotFound();
        $this->getJson($this->api("/{$this->id}/entries/0?offset=0"))->assertOk()->assertJsonPath('message', 'message 0');
    }

    public function test_page_size_options_come_from_config(): void
    {
        config(['log-lens.per_page' => 20, 'log-lens.max_per_page' => 300, 'log-lens.per_page_options' => [10, 'x', 0, 500, 300, 10, 75]]);

        $html = $this->get('/log-lens')->assertOk()->getContent();
        preg_match_all('/<option value="(\d+)"/', $html, $m);

        // Invalid, duplicate and over-max values dropped; the default is always offered.
        $this->assertSame(['10', '20', '75', '300'], $m[1]);
        $this->assertStringContainsString('data-per-page="20"', $html);
        $this->assertStringContainsString('<option value="20" selected>', $html);

        $this->getJson($this->api("/{$this->id}/entries"))->assertOk()->assertJsonPath('per_page', 20);
        $this->getJson($this->api("/{$this->id}/entries?per_page=300"))->assertOk();
        $this->getJson($this->api("/{$this->id}/entries?per_page=301"))->assertStatus(422);
    }

    public function test_page_size_options_from_env_style_string(): void
    {
        config(['log-lens.per_page' => 50, 'log-lens.per_page_options' => '100, 25 ,50']);

        preg_match_all('/<option value="(\d+)"/', $this->get('/log-lens')->getContent(), $m);
        $this->assertSame(['25', '50', '100'], $m[1]);
    }

    public function test_date_range_filters_list_counts_and_search(): void
    {
        $t = fn (int $i) => date('Y-m-d H:i:s', 1_700_000_000 + $i);
        $q = 'from='.urlencode($t(10)).'&to='.urlencode($t(19));

        $this->getJson($this->api("/{$this->id}/entries?{$q}&per_page=100&order=oldest"))
            ->assertOk()
            ->assertJsonPath('total', 10)
            ->assertJsonPath('entries.0.n', 10)
            ->assertJsonPath('entries.9.n', 19)
            ->assertJsonPath('levels.error', 3) // 12, 15, 18
            ->assertJsonPath('range.entries', 10);

        $this->getJson($this->api("/{$this->id}/entries?{$q}&level=error"))
            ->assertOk()->assertJsonPath('total', 3);

        $res = $this->getJson($this->api("/{$this->id}/search?q=message&{$q}&limit=100"))->assertOk();
        $this->assertSame(range(19, 10), array_column($res->json('entries'), 'n'));
        $this->assertNull($res->json('next_cursor'));
    }

    public function test_since_is_relative_to_the_newest_entry(): void
    {
        // Newest entry is at +29s. "15m" covers everything; nothing is lost to clock differences.
        $this->getJson($this->api("/{$this->id}/entries?since=15m"))->assertOk()->assertJsonPath('total', 30);

        file_put_contents($this->tmp.'/logs/laravel.log', '['.date('Y-m-d H:i:s', 1_700_000_000 + 7200).'] local.INFO: two hours later'."\n", FILE_APPEND);
        $this->getJson($this->api("/{$this->id}/entries?since=1h"))->assertOk()->assertJsonPath('total', 1);
        $this->getJson($this->api("/{$this->id}/entries?since=24h"))->assertOk()->assertJsonPath('total', 31);
    }

    public function test_browser_datetime_format_and_inclusive_end_minute(): void
    {
        // datetime-local sends minutes only; "to" covers the whole minute.
        // All 30 entries are at 22:13:20 .. 22:13:49, inside the same minute.
        $minute = date('Y-m-d\TH:i', 1_700_000_000);
        $this->getJson($this->api("/{$this->id}/entries?from={$minute}&to={$minute}"))
            ->assertOk()->assertJsonPath('total', 30);
        // A date alone as "to" means the whole day.
        $this->getJson($this->api("/{$this->id}/entries?to=".date('Y-m-d', 1_700_000_000)))
            ->assertOk()->assertJsonPath('total', 30);
    }

    public function test_date_inputs_are_validated(): void
    {
        $this->getJson($this->api("/{$this->id}/entries?from=not-a-date"))->assertStatus(422);
        $this->getJson($this->api("/{$this->id}/entries?since=2h"))->assertStatus(422);
        $this->getJson($this->api("/{$this->id}/search?q=a&to[]=x"))->assertStatus(422);
        $this->getJson($this->api("/{$this->id}/entries?from=2030-01-01"))->assertOk()->assertJsonPath('total', 0);
    }

    public function test_search_count_per_level_for_the_chips(): void
    {
        // Fixture: 30 entries, every 3rd one (0, 3, ..., 27) is ERROR; entry 7 says "payment", the rest "message N".
        $res = $this->getJson($this->api("/{$this->id}/search/count?q=message"))->assertOk();

        $this->assertEquals(['error' => 10, 'info' => 19], $res->json('levels'));
        $this->assertNull($res->json('next_cursor'));
        $this->assertEquals(1, $res->json('progress'));

        $t = fn (int $i) => urlencode(date('Y-m-d H:i:s', 1_700_000_000 + $i));
        $ranged = $this->getJson($this->api("/{$this->id}/search/count?q=message&from={$t(10)}&to={$t(19)}"))->assertOk();
        $this->assertEquals(['error' => 3, 'info' => 7], $ranged->json('levels')); // entries 10..19: 12, 15, 18 are errors

        $this->getJson($this->api("/{$this->id}/search/count"))->assertStatus(422);
        $this->getJson($this->api("/{$this->id}/search/count?q=".str_repeat('a', 201)))->assertStatus(422);
        $this->getJson($this->api("/{$this->id}/search/count?q=a&cursor=-1"))->assertStatus(422);
    }

    public function test_search_can_jump_to_a_page(): void
    {
        $all = array_column($this->getJson($this->api("/{$this->id}/search?q=message&limit=50"))->assertOk()->json('entries'), 'n');
        $this->assertCount(29, $all);

        $first = $this->getJson($this->api("/{$this->id}/search?q=message&limit=5"))->assertOk();
        $start = $first->json('start');
        $this->assertSame(filesize($this->tmp.'/logs/laravel.log'), $start);

        $page3 = $this->getJson($this->api("/{$this->id}/search?q=message&limit=5&skip=10"))->assertOk();
        $this->assertSame(array_slice($all, 10, 5), array_column($page3->json('entries'), 'n'));
        $this->assertSame(0, $page3->json('skip_left'));

        // New lines written while paging must not move the pages: they start at the same place.
        file_put_contents($this->tmp.'/logs/laravel.log', self::line(99, 'ERROR', 'message new'), FILE_APPEND);
        $again = $this->getJson($this->api("/{$this->id}/search?q=message&limit=5&skip=10&cursor={$start}"))->assertOk();
        $this->assertSame(array_slice($all, 10, 5), array_column($again->json('entries'), 'n'));

        // Past the end: says how many were missing.
        $this->getJson($this->api("/{$this->id}/search?q=message&skip=100&cursor={$start}"))->assertOk()
            ->assertJsonPath('entries', [])->assertJsonPath('skip_left', 71)->assertJsonPath('next_cursor', null);

        $this->getJson($this->api("/{$this->id}/search?q=message&skip=-1"))->assertStatus(422);
        $this->getJson($this->api("/{$this->id}/search?q=message&skip[]=1"))->assertStatus(422);
    }

    /** The skip index is built after the response (terminating callback), not while the viewer waits. */
    public function test_search_builds_the_skip_index_after_responding(): void
    {
        $this->app['config']->set('log-lens.skip_index.block_size', 65536);
        $big = '';
        for ($i = 0; $i < 3000; $i++) {
            $big .= self::line($i, 'INFO', 'filler line number '.$i);
        }
        file_put_contents($this->tmp.'/logs/laravel.log', $big);
        $this->refreshApplication();
        $this->app['config']->set('log-lens.skip_index.block_size', 65536);

        $metaPath = $this->tmp.'/index/'.$this->id.'/meta.json';
        // Registered before the request, so it runs before the controller's callback:
        // it sees the state right after the response was sent.
        $blocksWhenResponded = null;
        $this->app->terminating(function () use (&$blocksWhenResponded, $metaPath) {
            $blocksWhenResponded = json_decode((string) file_get_contents($metaPath), true)['blocks'];
        });
        $res = $this->getJson($this->api("/{$this->id}/search?q=filler"))->assertOk();
        // Lets the browser finish before the callback runs, on any server.
        $this->assertSame((string) strlen((string) $res->getContent()), $res->headers->get('Content-Length'));
        $this->assertSame(0, $blocksWhenResponded, 'no skip index work before the response');

        $meta = json_decode((string) file_get_contents($metaPath), true);
        $this->assertGreaterThan(0, $meta['blocks'], 'blocks were built by the terminating callback');
    }

    public function test_level_filter(): void
    {
        $this->getJson($this->api("/{$this->id}/entries?level=error&per_page=100"))
            ->assertOk()->assertJsonPath('total', 10)->assertJsonCount(10, 'entries');
    }

    public function test_search_returns_raw_text_as_json(): void
    {
        $res = $this->getJson($this->api("/{$this->id}/search?q=".urlencode('<SCRIPT>')));

        $res->assertOk()->assertJsonCount(1, 'entries')->assertJsonPath('entries.0.n', 7)->assertJsonPath('next_cursor', null);
        $this->assertStringContainsString('application/json', $res->headers->get('Content-Type'));
    }

    public function test_indexing_in_progress_returns_202(): void
    {
        config(['log-lens.index_time_budget' => 0.0, 'log-lens.chunk_size' => 1024]);

        $this->getJson($this->api("/{$this->id}/entries"))->assertStatus(202)->assertJsonPath('indexing', true);
    }

    public function test_input_is_validated(): void
    {
        $this->getJson($this->api("/{$this->id}/entries?level=evil"))->assertStatus(422);
        $this->getJson($this->api("/{$this->id}/entries?per_page=100000"))->assertStatus(422);
        $this->getJson($this->api("/{$this->id}/entries?page=0"))->assertStatus(422);
        $this->getJson($this->api("/{$this->id}/search"))->assertStatus(422);
        $this->getJson($this->api("/{$this->id}/search?q=".str_repeat('a', 201)))->assertStatus(422);
        $this->getJson($this->api("/{$this->id}/search?q=a&cursor=-1"))->assertStatus(422);
    }

    public function test_unknown_or_malformed_file_ids_are_404(): void
    {
        $this->getJson($this->api('/'.str_repeat('a', 16).'/entries'))->assertNotFound();
        $this->getJson($this->api('/..%2F..%2Fetc%2Fpasswd/entries'))->assertNotFound();
    }

    public function test_download_and_delete_are_off_by_default(): void
    {
        $this->get($this->api("/{$this->id}/download"))->assertForbidden();
        $this->deleteWithCsrf($this->api("/{$this->id}"))->assertForbidden();
        $this->assertFileExists($this->tmp.'/logs/laravel.log');
    }

    public function test_download_and_delete_when_enabled(): void
    {
        config(['log-lens.allow_download' => true, 'log-lens.allow_delete' => true]);

        $this->get($this->api("/{$this->id}/download"))->assertOk()->assertDownload('laravel.log');
        $this->getJson($this->api("/{$this->id}/entries"))->assertOk();
        $this->assertDirectoryExists($this->tmp.'/index/'.$this->id);

        $this->deleteWithCsrf($this->api("/{$this->id}"))->assertOk();
        $this->assertFileDoesNotExist($this->tmp.'/logs/laravel.log');
        $this->assertDirectoryDoesNotExist($this->tmp.'/index/'.$this->id);
    }

    public function test_delete_can_be_blocked_by_gate_even_when_enabled(): void
    {
        config(['log-lens.allow_delete' => true]);
        Gate::define('deleteLogLens', fn ($user = null) => false);

        $this->deleteWithCsrf($this->api("/{$this->id}"))->assertForbidden();
    }

    public function test_delete_without_csrf_token_is_rejected(): void
    {
        config(['log-lens.allow_delete' => true]);

        $this->deleteJson($this->api("/{$this->id}"))->assertStatus(419);
        $this->assertFileExists($this->tmp.'/logs/laravel.log');
    }

    public function test_index_command(): void
    {
        $this->artisan('log-lens:index')->expectsOutputToContain('laravel.log: 30 entries')->assertSuccessful();
        $this->artisan('log-lens:index', ['file' => 'missing.log'])->assertFailed();
    }
}
