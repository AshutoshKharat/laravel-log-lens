<?php

namespace Ashtra\LogLens\Console;

use Illuminate\Console\Command;
use Ashtra\LogLens\Index\IndexManager;
use Ashtra\LogLens\LogFileRepository;

/**
 * Builds indexes, top issues and the skip index ahead of time, so viewers never wait.
 * Registered with the scheduler by the service provider (config "schedule").
 * Work is incremental: each run only reads bytes added since the last one.
 */
class IndexCommand extends Command
{
    protected $signature = 'log-lens:index
        {file? : File name relative to a log folder}
        {--fresh : Drop existing indexes first}
        {--budget=0 : Stop after this many seconds (0 = no limit). The next run continues.}';

    protected $description = 'Build or update the Log Lens index for log files';

    public function handle(LogFileRepository $files, IndexManager $indexes): int
    {
        $all = $files->all();
        $name = $this->argument('file');
        $budget = max(0.0, (float) $this->option('budget'));
        $deadline = $budget > 0 ? microtime(true) + $budget : INF;
        $withBlocks = (bool) config('log-lens.skip_index.enabled', true);

        if ($name !== null) {
            $all = array_filter($all, fn ($f) => $f->name === $name);
            if ($all === []) {
                $this->error('Log file not found.');

                return self::FAILURE;
            }
        } else {
            $indexes->prune(array_keys($all));
        }

        foreach ($all as $file) {
            if ($this->option('fresh')) {
                $indexes->forget($file);
            }

            $started = microtime(true);
            $index = $indexes->for($file);

            do {
                $done = $index->refresh(min(5.0, $this->left($deadline)))['complete'];
            } while (! $done && $this->left($deadline) > 0);

            while ($done && $withBlocks && $this->left($deadline) > 0 && ! $index->buildBlocks(min(5.0, $this->left($deadline)))) {
                usleep(10000);
            }

            $this->line(sprintf(
                '%s: %s entries (%.1fs)%s',
                $file->name,
                number_format($index->count()),
                microtime(true) - $started,
                $done ? '' : ' - not finished, continues next run',
            ));

            if ($this->left($deadline) <= 0) {
                $this->line('Time budget used up. The next run continues where this one stopped.');
                break;
            }
        }

        return self::SUCCESS;
    }

    private function left(float $deadline): float
    {
        return $deadline === INF ? 5.0 : max(0.0, $deadline - microtime(true));
    }
}
