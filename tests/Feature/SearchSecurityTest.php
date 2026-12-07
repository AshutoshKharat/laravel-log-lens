<?php

namespace Ashtra\LogLens\Tests\Feature;

use Ashtra\LogLens\Index\IndexManager;
use Ashtra\LogLens\LogFileRepository;
use Ashtra\LogLens\LogLensServiceProvider;
use Ashtra\LogLens\Tests\TempDir;
use Orchestra\Testbench\TestCase;

/** Attack regression tests for search speed-ups, secret masking and the entry endpoint (/break 2026-11-17, round 2). */
class SearchSecurityTest extends TestCase
{
    use TempDir;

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
        $app['config']->set('log-lens.skip_index.block_size', 65536);
        $app['config']->set('log-lens.throttle', '10000,1');
    }

    private function writeLog(string $content): string
    {
        file_put_contents($this->tmp.'/logs/laravel.log', $content);

        return LogFileRepository::idFor(realpath($this->tmp.'/logs/laravel.log'));
    }

    private function api(string $path): string
    {
        return '/log-lens/api/files'.$path;
    }

    /** Filler text that never contains the secret's unusual trigrams. */
    private static function filler(int $entries, int $start = 0): string
    {
        $out = '';
        for ($i = $start; $i < $start + $entries; $i++) {
            $out .= self::line($i, 'INFO', 'Request done in '.($i % 90).' ms for page home');
        }

        return $out;
    }

    /**
     * The skip index must not tell a viewer which trigrams a masked secret contains.
     * Otherwise "skipped_bytes" (or timing) answers "is this guess part of the hidden key?".
     */
    public function test_skip_index_is_not_an_oracle_for_masked_secrets(): void
    {
        // Fake, unusual trigrams. Built in pieces so secret scanners do not flag this file.
        $secretBody = 'Qv8xJm2K'.'p9Lw4Zt7'.'Rb3Nc6Hd'.'1Fg5Sy0E';
        $token = 'gh'.'p_'.$secretBody.'aaaa';
        $id = $this->writeLog(self::filler(3000).self::line(3000, 'ERROR', "token {$token}").self::filler(3000, 3001));

        $this->getJson($this->api("/{$id}/entries"))->assertOk();
        app(IndexManager::class)->for(app(LogFileRepository::class)->find($id))->buildBlocks(30.0);

        $guess = $this->getJson($this->api("/{$id}/search?q=".substr($secretBody, 4, 8)))->assertOk();
        $absent = $this->getJson($this->api("/{$id}/search?q=Xq9Wz8Vy"))->assertOk();

        $this->assertSame([], $guess->json('entries'));
        $this->assertSame(
            $absent->json('skipped_bytes'),
            $guess->json('skipped_bytes'),
            'A guess at the hidden key must look exactly like text that is not in the log.',
        );
    }

    /** Exception class and file location are shown in rows too, so they must be masked as well. */
    public function test_secret_in_exception_location_is_masked(): void
    {
        $entry = '[2026-11-17 10:15:30] local.ERROR: Boom {"exception":"[object] (Exception(code: 0): Boom at '
            .'https://app:Pa55-not-real@db.test/x.php:3)'."\n[stacktrace]\n#0 {main}\n\"} \n";
        $id = $this->writeLog($entry);

        $res = $this->getJson($this->api("/{$id}/entries"))->assertOk();

        $this->assertStringNotContainsString('Pa55-not-real', $res->getContent());
        $this->assertStringNotContainsString('Pa55-not-real', $this->getJson($this->api("/{$id}/entries/0?offset=0"))->getContent());
    }

    /** While a search builds the skip index (it holds the lock), other viewers must still get pages. */
    public function test_list_stays_available_while_another_request_holds_the_index_lock(): void
    {
        $id = $this->writeLog(self::filler(500));
        $this->getJson($this->api("/{$id}/entries"))->assertOk();

        $lock = fopen($this->tmp."/index/{$id}/lock", 'c');
        flock($lock, LOCK_EX);
        try {
            $this->getJson($this->api("/{$id}/entries"))->assertOk()->assertJsonPath('total', 500);
            $this->getJson($this->api("/{$id}/search?q=home&limit=5"))->assertOk()->assertJsonCount(5, 'entries');
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    public function test_first_build_still_reports_indexing_while_locked(): void
    {
        $id = $this->writeLog(self::filler(50));
        mkdir($this->tmp."/index/{$id}", 0755, true);
        $lock = fopen($this->tmp."/index/{$id}/lock", 'c');
        flock($lock, LOCK_EX);
        try {
            $this->getJson($this->api("/{$id}/entries"))->assertStatus(202);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** After an update changes the masking rules, the old index must not be served while another request rebuilds it. */
    public function test_index_with_old_masking_rules_is_not_served_while_locked(): void
    {
        $id = $this->writeLog(self::filler(50));
        $this->getJson($this->api("/{$id}/entries"))->assertOk();
        $meta = $this->tmp."/index/{$id}/meta.json";
        file_put_contents($meta, json_encode(['mask_sig' => 'old'] + json_decode(file_get_contents($meta), true)));

        $lock = fopen($this->tmp."/index/{$id}/lock", 'c');
        flock($lock, LOCK_EX);
        try {
            $this->getJson($this->api("/{$id}/entries"))->assertStatus(202);
            $this->getJson($this->api("/{$id}/timeline"))->assertStatus(202);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
        $this->getJson($this->api("/{$id}/entries"))->assertOk()->assertJsonPath('total', 50);
    }

    /** Another request deletes the index files (rebuild after rotation) just after this one read meta.json. */
    public function test_index_files_deleted_by_a_rebuild_mean_indexing_not_an_error(): void
    {
        $id = $this->writeLog(self::filler(50));
        $this->getJson($this->api("/{$id}/entries"))->assertOk();
        $dir = $this->tmp."/index/{$id}";
        array_map('unlink', array_merge(glob($dir.'/level-*.bin'), [$dir.'/entries.bin']));

        $lock = fopen($dir.'/lock', 'c');
        flock($lock, LOCK_EX);
        try {
            foreach (['entries', 'timeline', 'search?q=home'] as $path) {
                $this->getJson($this->api("/{$id}/{$path}"))->assertStatus(202)->assertJsonPath('indexing', true);
            }
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
        $this->getJson($this->api("/{$id}/timeline"))->assertOk();
        $this->getJson($this->api("/{$id}/entries"))->assertOk()->assertJsonPath('total', 50);
    }

    public function test_odd_date_inputs_never_crash(): void
    {
        $id = $this->writeLog(self::filler(20));

        foreach (['2026-01-01T10:00:00+05:30', '2026-01-01 10:00 UTC', 'tomorrow', '@0', '9999-12-31', '0001-01-01', '1970-01-01T00:00'] as $value) {
            $res = $this->getJson($this->api("/{$id}/entries?from=".urlencode($value)));
            $this->assertContains($res->status(), [200, 422], $value);
            $res = $this->getJson($this->api("/{$id}/search?q=home&to=".urlencode($value)));
            $this->assertContains($res->status(), [200, 422], $value);
        }
        foreach (['', ' ', 'x', str_repeat('9', 300), '2026-13-45'] as $value) {
            $this->assertContains($this->getJson($this->api("/{$id}/entries?from=".urlencode($value)))->status(), [200, 422], $value);
        }
    }

    public function test_range_and_paging_inputs_are_bounded(): void
    {
        $id = $this->writeLog(self::filler(20));

        $this->getJson($this->api("/{$id}/entries?page=100000000&per_page=200"))->assertOk()->assertJsonCount(0, 'entries');
        $this->getJson($this->api("/{$id}/entries?page=100000001"))->assertStatus(422);
        $this->getJson($this->api("/{$id}/entries?since[]=1h"))->assertStatus(422);
        $this->getJson($this->api("/{$id}/entries/99999999999999?offset=0"))->assertNotFound();
        $this->getJson($this->api("/{$id}/entries/1?offset=99999999999999999999999"))->assertStatus(422);
        $this->getJson($this->api("/{$id}/secrets?limit=100000"))->assertNotFound(); // scan is off by default
        config(['log-lens.secrets.scan' => true]);
        $this->getJson($this->api("/{$id}/secrets?limit=100000"))->assertStatus(422);
    }

    public function test_new_endpoints_respect_the_gate(): void
    {
        $id = $this->writeLog(self::filler(5));
        $this->app['env'] = 'production';

        foreach (["/{$id}/entries/0?offset=0", "/{$id}/secrets", "/{$id}/entries?since=1h", "/{$id}/search?q=a&from=2026-01-01"] as $path) {
            $this->getJson($this->api($path))->assertForbidden();
        }
        $this->get('/log-lens/assets/theme.js')->assertForbidden();
    }
}
