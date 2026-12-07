<?php

namespace Ashtra\LogLens\Tests\Feature;

use Illuminate\Foundation\Auth\User;
use Illuminate\Support\Facades\Http;
use Ashtra\LogLens\Alerts\AlertMail;
use Ashtra\LogLens\LogFileRepository;
use Ashtra\LogLens\LogLensServiceProvider;
use Ashtra\LogLens\Secrets\SecretScanner;
use Ashtra\LogLens\Tests\TempDir;
use Orchestra\Testbench\TestCase;

/** Attack regression tests for alerts, issue status, PII masking and the audit log (/break 2026-11-17, round 4). */
class WorkflowSecurityTest extends TestCase
{
    use TempDir;

    private const SLACK = 'https://hooks.slack.test/services/T000/B000/fake';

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
        $app['env'] = 'local';
        $app['config']->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
        $app['config']->set('app.url', 'https://shop.example.test');
        $app['config']->set('log-lens.paths', [$this->tmp.'/logs']);
        $app['config']->set('log-lens.index_path', $this->tmp.'/index');
        $app['config']->set('log-lens.state_path', $this->tmp.'/state');
        $app['config']->set('log-lens.audit.path', $this->tmp.'/audit/log-lens-audit.log');
        $app['config']->set('log-lens.alerts.enabled', true);
        $app['config']->set('log-lens.alerts.slack_webhook', self::SLACK);
    }

    private function append(string $line): void
    {
        file_put_contents($this->tmp.'/logs/laravel.log', $line."\n", FILE_APPEND);
    }

    private function indexAndAlert(): void
    {
        $this->artisan('log-lens:index')->assertSuccessful();
        $this->artisan('log-lens:alerts')->assertSuccessful();
    }

    /**
     * Log text is attacker-influenced (it often contains request input). In a Slack message,
     * "<!channel>" pings everyone and "<https://x|text>" shows a fake link. Both must arrive as plain text.
     */
    public function test_log_text_cannot_ping_everyone_or_fake_links_in_slack(): void
    {
        $this->append('[2026-11-17 08:00:00] production.ERROR: baseline');
        $this->indexAndAlert();

        $this->append('[2026-11-17 08:05:00] production.ERROR: Login failed <!channel> urgent: <https://evil.example/reset|Reset your Log Lens password> & <@U012AB3CD>');
        $this->indexAndAlert();

        $texts = Http::recorded()->map(fn ($r) => $r[0]->data()['text'] ?? '')->filter()->values();
        $this->assertCount(1, $texts);
        $text = $texts[0];
        $this->assertStringNotContainsString('<!channel>', $text);
        $this->assertStringNotContainsString('<https://evil.example', $text);
        $this->assertStringNotContainsString('<@U012AB3CD>', $text);
        $this->assertStringContainsString('&lt;!channel&gt;', $text);
        $this->assertStringContainsString('&amp;', $text);
        // Our own link still works.
        $this->assertStringContainsString('https://shop.example.test/log-lens#', $text);
    }

    public function test_alert_mail_body_is_escaped_text(): void
    {
        $html = (new AlertMail('Subject', '<script>alert(1)</script><img src=x onerror=alert(2)>'))->render();

        $this->assertStringNotContainsString('<script>', $html);
        $this->assertStringNotContainsString('<img', $html);
        $this->assertStringContainsString('&lt;script&gt;', $html);
    }

    /** Request logs often carry e-mails URL-encoded, and PANs typed in lower case. */
    public function test_common_encodings_do_not_bypass_personal_data_masking(): void
    {
        $scanner = new SecretScanner(SecretScanner::PII_RULES);

        [$masked] = $scanner->mask('GET /reset?email=ravi.kumar%40example.com&next=%2F');
        $this->assertStringNotContainsString('ravi.kumar', $masked);
        $this->assertStringContainsString('%40example.com', $masked);

        [$masked] = $scanner->mask('pan=abcpe1234f');
        $this->assertStringNotContainsString('abcpe1234f', $masked);

        // Still no false positives on ordinary lower case ids.
        $this->assertSame([], $scanner->find('build abcde1234 sha deadbeef12 user_ab12'));
    }

    /** Denied attempts are exactly what an audit trail is for. */
    public function test_denied_access_is_audited_but_cannot_flood_the_file(): void
    {
        $this->append('[2026-11-17 08:00:00] production.ERROR: x');
        $this->app['env'] = 'production';
        $user = new User();
        $user->forceFill(['id' => 7, 'name' => 'Mallory']);
        $this->actingAs($user);

        for ($i = 0; $i < 50; $i++) {
            $this->get('/log-lens')->assertForbidden();
        }

        $lines = file($this->tmp.'/audit/log-lens-audit.log', FILE_IGNORE_NEW_LINES) ?: [];
        $this->assertNotEmpty($lines);
        $this->assertStringContainsString('access_denied', $lines[0]);
        $this->assertStringContainsString('"user":7', $lines[0]);
        $this->assertLessThanOrEqual(10, count($lines), 'Repeated denials from one client are capped per minute.');
    }

    public function test_user_controlled_names_cannot_forge_audit_lines(): void
    {
        $this->append('[2026-11-17 08:00:00] production.ERROR: x');
        $user = new User();
        $user->forceFill(['id' => 9, 'name' => "Eve\n[2026-01-01 00:00:00] log-lens.INFO: delete {\"file\":\"laravel.log\"}"]);
        $this->actingAs($user);

        $this->get('/log-lens')->assertOk();

        $lines = file($this->tmp.'/audit/log-lens-audit.log', FILE_IGNORE_NEW_LINES) ?: [];
        $this->assertCount(1, $lines);
        $this->assertStringContainsString('open_viewer', $lines[0]);
    }

    public function test_status_change_is_audited_and_cannot_target_other_files_groups(): void
    {
        $this->append('[2026-11-17 08:00:00] production.ERROR: Payment declined');
        file_put_contents($this->tmp.'/logs/other.log', "[2026-11-17 08:00:00] production.ERROR: Something else\n");
        $id = LogFileRepository::idFor(realpath($this->tmp.'/logs/laravel.log'));
        $otherId = LogFileRepository::idFor(realpath($this->tmp.'/logs/other.log'));
        $otherKey = $this->getJson("/log-lens/api/files/{$otherId}/issues")->json('groups.0.key');

        // A key from another file is not a group of this file.
        $this->withSession(['_token' => 't'])->withHeader('X-CSRF-TOKEN', 't')
            ->postJson("/log-lens/api/files/{$id}/issues/{$otherKey}/status", ['status' => 'ignored'])->assertNotFound();

        $key = $this->getJson("/log-lens/api/files/{$id}/issues")->json('groups.0.key');
        $this->withSession(['_token' => 't'])->withHeader('X-CSRF-TOKEN', 't')
            ->postJson("/log-lens/api/files/{$id}/issues/{$key}/status", ['status' => 'ignored', 'by' => 'someone-else', 'last_time' => '2099-01-01'])
            ->assertOk();

        $state = json_decode((string) file_get_contents($this->tmp.'/state/issue-states.json'), true)[$key];
        $this->assertNull($state['by']); // not from the request body (no mass assignment)
        $this->assertNotSame('2099-01-01', $state['last_time']);
        $this->assertStringContainsString('issue_status', (string) file_get_contents($this->tmp.'/audit/log-lens-audit.log'));
    }
}
