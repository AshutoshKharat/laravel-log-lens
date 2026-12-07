<?php

return [

    // Turn the viewer off completely (no routes are registered).
    'enabled' => env('LOG_LENS_ENABLED', true),

    // URL prefix and optional domain for the viewer.
    'route_prefix' => env('LOG_LENS_PATH', 'log-lens'),
    'domain' => env('LOG_LENS_DOMAIN'),

    // Middleware for every viewer route. Add 'auth' (or your admin guard) here.
    // Access is also checked with the "viewLogLens" gate. By default that gate
    // only allows the "local" environment. Define your own gate to open it up.
    'middleware' => ['web'],

    // Rate limit for the JSON API (Laravel throttle syntax: "attempts,minutes").
    'throttle' => '120,1',

    // Folders that hold log files. Files outside these folders are never served.
    'paths' => [
        storage_path('logs'),
    ],

    // Only files with these extensions are listed.
    'extensions' => ['log'],

    // Issue status (resolved / ignored) and alert state. Kept, unlike indexes.
    'state_path' => storage_path('app/log-lens'),

    // Audit log of viewer actions (open file, search, open entry, download,
    // delete, issue status, alerts). Written in Laravel log format, so it can be
    // read in the viewer itself. It cannot be deleted through the viewer.
    'audit' => [
        'enabled' => env('LOG_LENS_AUDIT', true),
        'path' => storage_path('logs/log-lens-audit.log'),
    ],

    // Where index files are kept (must not be web accessible).
    'index_path' => storage_path('framework/log-lens'),

    // Bytes read per step while indexing and searching.
    'chunk_size' => 4 * 1024 * 1024,

    // Skip index: a small map per block of the log (about 0.6% extra disk) that
    // lets search skip blocks that cannot contain the search text. Rare words
    // and missing words get much faster. Built a bit on every search (within
    // time_budget) or fully by "php artisan log-lens:index".
    'skip_index' => [
        'enabled' => env('LOG_LENS_SKIP_INDEX', true),
        'block_size' => 1024 * 1024,
        'time_budget' => 1.0,
    ],

    // Top issues: warning-and-worse entries grouped by exception class + file +
    // line (or by message with numbers and ids removed), counted while indexing.
    'issues' => [
        'enabled' => env('LOG_LENS_ISSUES', true),
        'levels' => ['warning', 'error', 'critical', 'alert', 'emergency'],
    ],

    // Time span the chart shows when no time range is selected, counted back from
    // the newest entry: 15m, 1h, 6h, 24h, 7d or 30d. null (default) shows the
    // whole file. The entry list is not limited by this.
    'timeline_range' => env('LOG_LENS_TIMELINE_RANGE'),

    // Background indexing through Laravel's scheduler. Off by default: the package
    // never adds a job to your scheduler unless you ask. When on, it needs
    // "php artisan schedule:run" in cron (most apps already have it). A run with no
    // new log lines ends in a fraction of a second. Each run stops after "budget"
    // seconds and the next run continues. When off, files are indexed when opened
    // and the skip index is built a little after each search.
    'schedule' => [
        'enabled' => env('LOG_LENS_SCHEDULE', false),
        'cron' => env('LOG_LENS_SCHEDULE_CRON', '*/5 * * * *'),
        'budget' => (int) env('LOG_LENS_SCHEDULE_BUDGET', 50),
    ],

    // Alerts (run by the scheduler, on the schedule cron, even when background
    // indexing is off; they index new lines themselves). Off by default.
    // Sent for: new issues at min_level or worse, resolved issues that happen
    // again, and error spikes (last window vs. the 4 before it). Text is masked.
    // Only https webhooks are called. mail_to is a comma separated list.
    'alerts' => [
        'enabled' => env('LOG_LENS_ALERTS', false),
        'min_level' => 'error',
        'slack_webhook' => env('LOG_LENS_SLACK_WEBHOOK'),
        'webhook' => env('LOG_LENS_ALERT_WEBHOOK'),
        'mail_to' => env('LOG_LENS_ALERT_MAIL'),
        'spike' => ['window_minutes' => 15, 'factor' => 3, 'min_count' => 20],
        'cooldown_minutes' => 60,
        'max_issues_per_message' => 10,
    ],

    // "Open in editor" links in stack traces: vscode, vscode-insiders, cursor,
    // phpstorm, idea, sublime or zed. editor_base_path is your local project
    // folder, used when the server path differs (Docker, remote servers).
    'editor' => env('LOG_LENS_EDITOR'),
    'editor_base_path' => env('LOG_LENS_EDITOR_BASE_PATH'),

    // Max seconds a single request may spend indexing or searching.
    // The UI keeps calling until the work is done, so no request hangs.
    'index_time_budget' => 2.0,
    'search_time_budget' => 1.5,

    // Pagination. per_page is the default page size, max_per_page the hard cap
    // the API accepts. per_page_options fills the page size picker (values
    // above max_per_page are dropped; per_page is always added).
    'per_page' => (int) env('LOG_LENS_PER_PAGE', 50),
    'max_per_page' => (int) env('LOG_LENS_MAX_PER_PAGE', 200),
    'per_page_options' => env('LOG_LENS_PER_PAGE_OPTIONS', '25,50,100,200'),

    // Bytes read per row in lists (enough to find the exception file and line).
    // Rows only carry a one-line summary; the full text loads when a row is opened.
    'preview_bytes' => 16 * 1024,

    // Max bytes shown when one entry is opened. Bigger entries are cut (use download).
    'max_entry_bytes' => 5 * 1024 * 1024,

    'search_max_length' => 200,

    // Secrets (API keys, tokens, passwords, private keys) are ALWAYS shown as
    // [REDACTED:rule] in rows and opened entries, and search ignores matches
    // inside a secret. This cannot be turned off. Download returns the raw file.
    // scan: the "Secrets only" switch that lists entries containing secrets.
    // Off by default: the switch is not in the page and its endpoint returns 404.
    // Set LOG_LENS_SCAN_SECRETS=true to turn it on.
    'secrets' => [
        'scan' => env('LOG_LENS_SCAN_SECRETS', false),
    ],

    // Personal data is masked the same way as secrets (rows, opened entries,
    // search, top issues, skip index). Emails keep their domain. Aadhaar and
    // card numbers are only masked when their check digit is valid.
    // Changing this rebuilds the indexes once.
    'pii' => [
        'enabled' => env('LOG_LENS_MASK_PII', true),
        'rules' => ['email', 'phone', 'pan', 'aadhaar', 'card'],
    ],

    // Dangerous actions are off by default.
    'allow_download' => env('LOG_LENS_ALLOW_DOWNLOAD', false),
    'allow_delete' => env('LOG_LENS_ALLOW_DELETE', false),
];
