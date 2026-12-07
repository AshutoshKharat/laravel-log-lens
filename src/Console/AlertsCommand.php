<?php

namespace Ashtra\LogLens\Console;

use Illuminate\Console\Command;
use Ashtra\LogLens\Alerts\AlertService;

class AlertsCommand extends Command
{
    protected $signature = 'log-lens:alerts';

    protected $description = 'Send Log Lens alerts for new issues, regressions and error spikes';

    public function handle(AlertService $alerts): int
    {
        if (! config('log-lens.alerts.enabled')) {
            $this->line('Alerts are off (LOG_LENS_ALERTS=false).');

            return self::SUCCESS;
        }

        $this->line($alerts->run().' alert(s) sent.');

        return self::SUCCESS;
    }
}
