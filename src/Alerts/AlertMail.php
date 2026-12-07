<?php

namespace Ashtra\LogLens\Alerts;

use Illuminate\Mail\Mailable;

/** Plain alert e-mail. The body is escaped text, never HTML from the log. */
class AlertMail extends Mailable
{
    public function __construct(public string $alertSubject, public string $body)
    {
    }

    public function build(): static
    {
        return $this->subject($this->alertSubject)
            ->html('<pre style="font: 13px/1.5 ui-monospace, Menlo, monospace; white-space: pre-wrap">'.e($this->body).'</pre>');
    }
}
