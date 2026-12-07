<?php

namespace Ashtra\LogLens\Tests\Feature;

use Ashtra\LogLens\LogFileRepository;
use Ashtra\LogLens\LogLensServiceProvider;
use Ashtra\LogLens\Tests\TempDir;
use Orchestra\Testbench\TestCase;

/** Attack regression tests (see /break report 2026-11-17). */
class SecurityTest extends TestCase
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
    }

    private function writeLog(string $content, string $name = 'laravel.log'): string
    {
        file_put_contents($this->tmp.'/logs/'.$name, $content);

        return LogFileRepository::idFor(realpath($this->tmp.'/logs/'.$name));
    }

    private function api(string $path): string
    {
        return '/log-lens/api/files'.$path;
    }

    /** Attacker puts raw bytes in a logged request field to hide their entries from the viewer. */
    public function test_invalid_utf8_in_a_log_entry_does_not_break_the_page(): void
    {
        $id = $this->writeLog(self::line(0, 'INFO', 'before').self::line(1, 'ERROR', "attacker \xC3\x28 \xFF payload").self::line(2, 'INFO', 'after'));

        $res = $this->getJson($this->api("/{$id}/entries"));

        $res->assertOk()->assertJsonCount(3, 'entries');
        $this->assertStringContainsString('attacker', $res->json('entries.1.summary'));
    }

    public function test_invalid_utf8_does_not_break_search(): void
    {
        $id = $this->writeLog(self::line(0, 'ERROR', "attacker \xFF payload"));

        $this->getJson($this->api("/{$id}/search?q=attacker"))->assertOk()->assertJsonCount(1, 'entries');
    }

    /** Valid UTF-8 cut at max_entry_bytes must not become invalid JSON. */
    public function test_truncation_inside_a_multibyte_character_is_safe(): void
    {
        config(['log-lens.max_entry_bytes' => 1024]);
        $prefix = '['.date('Y-m-d H:i:s', 1_700_000_000).'] local.ERROR: ';
        $id = $this->writeLog($prefix.str_repeat('a', 1024 - strlen($prefix) - 1).str_repeat('é', 50)."\n");

        $this->getJson($this->api("/{$id}/entries"))->assertOk();
        $res = $this->getJson($this->api("/{$id}/entries/0?offset=0"));

        $res->assertOk()->assertJsonPath('truncated', true);
    }

    /** A huge crafted line must not make the indexer silently drop real entries (PCRE limits). */
    public function test_crafted_line_cannot_hide_other_entries_from_the_index(): void
    {
        $evil = '['.date('Y-m-d H:i:s', 1_700_000_000).'] '.str_repeat('a', 3_000_000)."\n";
        $id = $this->writeLog(self::line(0).$evil.self::line(2, 'INFO').self::line(3, 'INFO'));

        $this->getJson($this->api("/{$id}/entries"))->assertOk()->assertJsonPath('levels.info', 2);
    }

    public function test_crafted_line_with_dots_cannot_hide_other_entries(): void
    {
        $evil = '['.date('Y-m-d H:i:s', 1_700_000_000).'] '.str_repeat('a.', 1_500_000)."\n";
        $id = $this->writeLog(self::line(0).$evil.self::line(2, 'INFO'));

        $this->getJson($this->api("/{$id}/entries"))->assertOk()->assertJsonPath('levels.info', 1);
    }

    public function test_array_parameters_are_rejected(): void
    {
        $id = $this->writeLog(self::line(0));

        $this->getJson($this->api("/{$id}/entries?level[]=error"))->assertStatus(422);
        $this->getJson($this->api("/{$id}/entries?page[]=1"))->assertStatus(422);
        $this->getJson($this->api("/{$id}/search?q[]=a"))->assertStatus(422);
        $this->getJson($this->api("/{$id}/search?q=a&cursor=99999999999999999999999"))->assertStatus(422);
    }

    public function test_delete_cannot_be_reached_with_get_or_method_spoofing_without_csrf(): void
    {
        config(['log-lens.allow_delete' => true]);
        $id = $this->writeLog(self::line(0));

        $this->get($this->api("/{$id}"))->assertStatus(405);
        $this->post($this->api("/{$id}"), ['_method' => 'DELETE'])->assertStatus(419);
        $this->assertFileExists($this->tmp.'/logs/laravel.log');
    }

    public function test_secrets_are_masked_in_api_responses_and_listed_by_scan(): void
    {
        config(['log-lens.secrets.scan' => true]); // opt-in
        $token = 'gh'.'p_'.str_repeat('Zq7', 12);
        $id = $this->writeLog(self::line(0, 'INFO').self::line(1, 'ERROR', "token {$token}").self::line(2, 'INFO'));

        $rows = $this->getJson($this->api("/{$id}/entries"))->assertOk();
        $this->assertStringNotContainsString($token, $rows->getContent());
        $this->assertSame(['github-token'], $rows->json('entries.1.secrets'));

        $full = $this->getJson($this->api("/{$id}/entries/1?offset=".$rows->json('entries.1.offset')))->assertOk();
        $this->assertStringNotContainsString($token, $full->getContent());

        $this->getJson($this->api("/{$id}/search?q=".substr($token, 0, 12)))->assertOk()->assertJsonCount(0, 'entries');

        $this->getJson($this->api("/{$id}/secrets"))->assertOk()
            ->assertJsonCount(1, 'entries')
            ->assertJsonPath('entries.0.n', 1)
            ->assertJsonPath('entries.0.secrets', ['github-token'])
            ->assertJsonPath('next_cursor', null);

        $this->get('/log-lens')->assertOk()->assertSee('id="scan-secrets"', false)->assertSee('Secrets only');
    }

    /** Default: no "Secrets only" switch and no endpoint, but secrets are still always masked. */
    public function test_scan_is_off_by_default_but_secrets_stay_redacted(): void
    {
        config(['log-lens.secrets.mask' => false]); // "mask" no longer exists: ignored
        $token = 'gh'.'p_'.str_repeat('Zq7', 12);
        $id = $this->writeLog(self::line(0, 'ERROR', "token {$token}"));

        $rows = $this->getJson($this->api("/{$id}/entries"))->assertOk()
            ->assertJsonPath('entries.0.summary', 'token ghp_[REDACTED:github-token]');
        $this->assertStringNotContainsString($token, $rows->getContent());
        $this->getJson($this->api("/{$id}/entries/0?offset=0"))->assertOk()
            ->assertJsonPath('message', 'token ghp_[REDACTED:github-token]');
        $this->getJson($this->api("/{$id}/search?q=".substr($token, 0, 12)))->assertOk()->assertJsonCount(0, 'entries');
        $this->getJson($this->api("/{$id}/secrets"))->assertNotFound();
        $this->getJson($this->api(''))->assertJsonPath('can_scan_secrets', false);
        $this->get('/log-lens')->assertOk()->assertDontSee('scan-secrets');
    }

    public function test_api_is_rate_limited(): void
    {
        config(['log-lens.throttle' => '120,1']);
        $this->writeLog(self::line(0));

        for ($i = 0; $i < 120; $i++) {
            $this->getJson($this->api(''))->assertOk();
        }
        $this->getJson($this->api(''))->assertStatus(429);
    }

    public function test_only_configured_extensions_are_reachable(): void
    {
        file_put_contents($this->tmp.'/logs/.env', 'APP_KEY=<REDACTED>');
        $envId = LogFileRepository::idFor(realpath($this->tmp.'/logs/.env'));

        $this->getJson($this->api("/{$envId}/entries"))->assertNotFound();
        $this->assertStringNotContainsString('.env', $this->getJson($this->api(''))->getContent());
    }

    public function test_html_file_names_and_entries_are_never_rendered_as_html(): void
    {
        $this->writeLog(self::line(0, 'ERROR', '<img src=x onerror=alert(1)>'), '<b>x<\b>.log');

        $page = $this->get('/log-lens');
        $page->assertOk()->assertDontSee('<img', false)->assertDontSee('<b>x', false);
        $this->assertSame('nosniff', $page->headers->get('X-Content-Type-Options'));
    }

    public function test_download_is_forced_attachment_as_plain_text(): void
    {
        config(['log-lens.allow_download' => true]);
        $id = $this->writeLog(self::line(0, 'ERROR', '<script>alert(1)</script>'));

        $res = $this->get($this->api("/{$id}/download"));

        $res->assertOk();
        $this->assertStringStartsWith('attachment', $res->headers->get('Content-Disposition'));
        $this->assertStringStartsWith('text/plain', $res->headers->get('Content-Type'));
        $this->assertSame('nosniff', $res->headers->get('X-Content-Type-Options'));
    }

    public function test_error_responses_do_not_leak_server_paths(): void
    {
        $id = $this->writeLog(self::line(0));
        $this->getJson($this->api("/{$id}/entries"))->assertOk();
        // Corrupt the index so reading fails.
        file_put_contents($this->tmp."/index/{$id}/entries.bin", '');
        file_put_contents($this->tmp."/index/{$id}/meta.json", json_encode(
            ['size' => 0] + json_decode(file_get_contents($this->tmp."/index/{$id}/meta.json"), true)
        ));

        $res = $this->getJson($this->api("/{$id}/entries"));
        $this->assertStringNotContainsString($this->tmp, $res->getContent());
    }
}
