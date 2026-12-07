<?php

namespace Ashtra\LogLens;

use Cron\CronExpression;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use Ashtra\LogLens\Console\AlertsCommand;
use Ashtra\LogLens\Console\IndexCommand;
use Ashtra\LogLens\Http\Middleware\Authorize;
use Ashtra\LogLens\Audit\AuditLog;
use Ashtra\LogLens\Index\EntryParser;
use Ashtra\LogLens\Issues\IssueStateStore;
use Ashtra\LogLens\Index\EntryReader;
use Ashtra\LogLens\Index\IndexManager;
use Ashtra\LogLens\Secrets\SecretScanner;

class LogLensServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/log-lens.php', 'log-lens');

        $this->app->singleton(LogFileRepository::class, fn ($app) => new LogFileRepository(
            (array) $app['config']->get('log-lens.paths', []),
            (array) $app['config']->get('log-lens.extensions', ['log']),
        ));

        $this->app->singleton(IndexManager::class, fn ($app) => new IndexManager(
            (string) $app['config']->get('log-lens.index_path'),
            (int) $app['config']->get('log-lens.chunk_size', 4194304),
            max(65536, (int) $app['config']->get('log-lens.skip_index.block_size', 1048576)),
            $app->make(SecretScanner::class),
            new EntryParser($app->basePath(), $app->make(SecretScanner::class)),
            $app['config']->get('log-lens.issues.enabled', true)
                ? (array) $app['config']->get('log-lens.issues.levels', ['warning', 'error', 'critical', 'alert', 'emergency'])
                : [],
        ));

        $this->app->singleton(SecretScanner::class, fn ($app) => new SecretScanner(
            $app['config']->get('log-lens.pii.enabled', true) ? (array) $app['config']->get('log-lens.pii.rules', SecretScanner::PII_RULES) : [],
        ));

        $this->app->singleton(IssueStateStore::class, fn ($app) => new IssueStateStore(
            rtrim((string) ($app['config']->get('log-lens.state_path') ?: $app->storagePath('app/log-lens')), '/'),
        ));

        $this->app->singleton(AuditLog::class, fn ($app) => new AuditLog(
            (bool) $app['config']->get('log-lens.audit.enabled', true),
            (string) ($app['config']->get('log-lens.audit.path') ?: $app->storagePath('logs/log-lens-audit.log')),
        ));

        $this->app->bind(EntryReader::class, fn ($app) => new EntryReader(
            max(1024, (int) $app['config']->get('log-lens.preview_bytes', 16384)),
            max(1024, (int) $app['config']->get('log-lens.max_entry_bytes', 5242880)),
            $app->basePath(),
            $app->make(SecretScanner::class), // masking is always on
        ));
    }

    public function boot(): void
    {
        $this->loadViewsFrom(__DIR__.'/../resources/views', 'log-lens');

        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__.'/../config/log-lens.php' => $this->app->configPath('log-lens.php'),
            ], 'log-lens-config');

            $this->commands([IndexCommand::class, AlertsCommand::class]);
        }

        // Safe default: only the local environment. Apps override this gate.
        if (! Gate::has('viewLogLens')) {
            Gate::define('viewLogLens', fn ($user = null) => $this->app->environment('local'));
        }
        // Download and delete need the config switch AND these gates.
        if (! Gate::has('downloadLogLens')) {
            Gate::define('downloadLogLens', fn ($user = null) => true);
        }
        // Resolve / ignore issues. Allowed for every viewer unless the app defines this gate.
        if (! Gate::has('manageLogLensIssues')) {
            Gate::define('manageLogLensIssues', fn ($user = null) => true);
        }
        if (! Gate::has('deleteLogLens')) {
            Gate::define('deleteLogLens', fn ($user = null) => true);
        }

        if ($this->app['config']->get('log-lens.enabled') && ! $this->app->routesAreCached()) {
            $this->registerRoutes();
        }

        $this->registerSchedule();
    }

    /**
     * Opt-in jobs: background indexing (schedule.enabled) and alerts (alerts.enabled).
     * Nothing is added to the app's scheduler unless one of them is switched on.
     */
    private function registerSchedule(): void
    {
        $config = $this->app['config'];
        $indexing = filter_var($config->get('log-lens.schedule.enabled', false), FILTER_VALIDATE_BOOLEAN);
        $alerts = filter_var($config->get('log-lens.alerts.enabled', false), FILTER_VALIDATE_BOOLEAN);
        $cron = trim((string) $config->get('log-lens.schedule.cron', '*/5 * * * *'));
        if (! $config->get('log-lens.enabled') || (! $indexing && ! $alerts) || $cron === '') {
            return;
        }
        // An invalid expression would make schedule:run throw for every job of the app, not only ours.
        if (! CronExpression::isValidExpression($cron)) {
            logger()->warning('Log Lens: invalid log-lens.schedule.cron, background jobs not scheduled.', ['cron' => mb_substr($cron, 0, 100)]);

            return;
        }
        $budget = max(1, (int) $config->get('log-lens.schedule.budget', 50));

        $this->callAfterResolving(Schedule::class, function (Schedule $schedule) use ($indexing, $alerts, $cron, $budget) {
            if ($indexing) {
                $schedule->command('log-lens:index', ['--budget' => $budget])
                    ->cron($cron)
                    ->withoutOverlapping(30)
                    ->name('log-lens:index');
            }

            // Runs right after indexing when both are on (the scheduler runs due commands in order).
            if ($alerts) {
                $schedule->command('log-lens:alerts')->cron($cron)->withoutOverlapping(30)->name('log-lens:alerts');
            }
        });
    }

    private function registerRoutes(): void
    {
        $config = $this->app['config'];

        Route::group([
            'prefix' => trim((string) $config->get('log-lens.route_prefix', 'log-lens'), '/'),
            'domain' => $config->get('log-lens.domain'),
            'middleware' => array_merge((array) $config->get('log-lens.middleware', ['web']), [Authorize::class]),
            'as' => 'log-lens.',
        ], fn () => $this->loadRoutesFrom(__DIR__.'/../routes/web.php'));
    }
}
