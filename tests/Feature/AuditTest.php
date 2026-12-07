<?php

namespace Ashtra\LogLens\Tests\Feature;

use Illuminate\Foundation\Auth\User;
use Ashtra\LogLens\LogFileRepository;
use Ashtra\LogLens\LogLensServiceProvider;
use Ashtra\LogLens\Tests\TempDir;
use Orchestra\Testbench\TestCase;

class AuditTest extends TestCase
{
    use TempDir;

    private string $id;

    protected function setUp(): void
    {
        $this->makeTempDir();
        parent::setUp();
        file_put_contents($this->tmp.'/logs/laravel.log', "[2026-11-17 10:00:00] production.ERROR: Payment declined\n");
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
        $app['config']->set('log-lens.state_path', $this->tmp.'/state');
        // Audit file inside the log folder, like the default: it can be read in the viewer.
        $app['config']->set('log-lens.audit.path', $this->tmp.'/logs/log-lens-audit.log');
        $app['config']->set('log-lens.throttle', '10000,1');
    }

    private function api(string $path): string
    {
        return '/log-lens/api/files'.$path;
    }

    /** @return array<int, array{action: string, data: array}> */
    private function audit(): array
    {
        $out = [];
        foreach (file($this->tmp.'/logs/log-lens-audit.log', FILE_IGNORE_NEW_LINES) ?: [] as $line) {
            $this->assertMatchesRegularExpression('/^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\] log-lens\.INFO: [a-z_]+ \{/', $line);
            preg_match('/log-lens\.INFO: ([a-z_]+) (\{.*\})$/', $line, $m);
            $out[] = ['action' => $m[1], 'data' => json_decode($m[2], true)];
        }

        return $out;
    }

    public function test_viewer_actions_are_audited_with_user_and_ip(): void
    {
        $user = new User();
        $user->forceFill(['id' => 42, 'name' => 'Asha']);
        $this->actingAs($user);
        config(['log-lens.allow_download' => true]);

        $this->get('/log-lens')->assertOk();
        $this->getJson($this->api("/{$this->id}/entries"))->assertOk();
        $this->getJson($this->api("/{$this->id}/entries?page=2"))->assertOk(); // paging is not logged again
        $this->getJson($this->api("/{$this->id}/search?q=payment"))->assertOk();
        $this->getJson($this->api("/{$this->id}/search?q=payment&cursor=5"))->assertOk(); // "load more" is not logged again
        $this->getJson($this->api("/{$this->id}/entries/0?offset=0"))->assertOk();
        $this->get($this->api("/{$this->id}/download"))->assertOk();

        $log = $this->audit();
        $this->assertSame(['open_viewer', 'view_file', 'search', 'open_entry', 'download'], array_column($log, 'action'));
        $this->assertSame(42, $log[1]['data']['user']);
        $this->assertSame('Asha', $log[1]['data']['name']);
        $this->assertSame('127.0.0.1', $log[1]['data']['ip']);
        $this->assertSame('laravel.log', $log[1]['data']['file']);
        $this->assertSame('payment', $log[2]['data']['q']);
        $this->assertSame(0, $log[3]['data']['entry']);
    }

    public function test_a_search_with_newlines_cannot_forge_audit_lines(): void
    {
        $this->getJson($this->api("/{$this->id}/search?q=".urlencode("x\n[2026-01-01 00:00:00] log-lens.INFO: delete {}")))->assertOk();

        $log = $this->audit();
        $this->assertCount(1, $log);
        $this->assertSame('search', $log[0]['action']);
    }

    public function test_the_audit_log_can_be_read_in_the_viewer_but_not_deleted(): void
    {
        config(['log-lens.allow_delete' => true]);
        $this->getJson($this->api("/{$this->id}/entries"))->assertOk();
        $auditId = LogFileRepository::idFor(realpath($this->tmp.'/logs/log-lens-audit.log'));

        $this->getJson($this->api("/{$auditId}/entries"))->assertOk()->assertJsonPath('entries.0.channel', 'log-lens');
        $this->withSession(['_token' => 't'])->withHeader('X-CSRF-TOKEN', 't')
            ->deleteJson($this->api("/{$auditId}"))->assertForbidden();
        $this->assertFileExists($this->tmp.'/logs/log-lens-audit.log');

        // Deleting another file is allowed, and audited.
        $this->withSession(['_token' => 't'])->withHeader('X-CSRF-TOKEN', 't')
            ->deleteJson($this->api("/{$this->id}"))->assertOk();
        $this->assertSame('delete', array_column($this->audit(), 'action')[count($this->audit()) - 1]);
    }

    public function test_audit_can_be_turned_off(): void
    {
        config(['log-lens.audit.enabled' => false]);
        $this->app->forgetInstance(\Ashtra\LogLens\Audit\AuditLog::class);
        $this->refreshApplication();
        config(['log-lens.audit.enabled' => false]);

        $this->getJson($this->api("/{$this->id}/entries"))->assertOk();
        $this->assertFileDoesNotExist($this->tmp.'/logs/log-lens-audit.log');
    }
}
