# Laravel Log Lens

[![Latest version](https://img.shields.io/packagist/v/ashtra/laravel-log-lens)](https://packagist.org/packages/ashtra/laravel-log-lens)
[![Tests](https://github.com/AshutoshKharat/laravel-log-lens/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/AshutoshKharat/laravel-log-lens/actions/workflows/tests.yml)

A log viewer for Laravel that stays fast on multi-GB files and hides secrets and personal data.

![Log entries with level counts and a timeline](art/entries.png)

## Features

- **Big files:** log files are indexed on disk and read in small parts, never loaded whole. No request hangs, long work is split up.
- **Search:** plain text, case-insensitive, with a match count per level. Filter by level and time range.
- **Stack traces:** your own code stands out, vendor frames are folded. Frames can link to your editor.
- **Top issues:** similar errors are grouped, with counts and trends. Mark them resolved or ignored. A resolved issue that comes back is shown as regressed.
- **Masking:** API keys, tokens, passwords, emails, phone numbers, PAN, Aadhaar and card numbers are shown as `[REDACTED:...]`.
- **Alerts (optional):** Slack, webhook or mail for new issues, regressions and error spikes.
- **Audit log:** records who opened, searched, downloaded or deleted what.
- Light and dark theme. No npm build and no database tables.

Measured on a 2 GB file with 2.2 million entries (local Mac, SSD): first open about 6 seconds, later page loads 100 to 150 ms.

| Top issues | Search and stack trace |
|---|---|
| ![Top issues](art/issues.png) | ![Search result with stack trace, dark theme](art/stack-trace-dark.png) |

## Requirements

PHP 8.0.2 or newer with `mbstring`, and Laravel 9 to 13.

## Install

```bash
composer require ashtra/laravel-log-lens
```

Open `/log-lens` in your app. It works right away in the `local` environment. Everywhere else access is denied until you define the gate below.

There is nothing to publish. Most settings can be changed in `.env` (for example `LOG_LENS_PATH=logs`).

Optional: publish the config file only if you need to change something without an `.env` setting, such as the log folders, the middleware or the rate limit:

```bash
php artisan vendor:publish --tag=log-lens-config
```

## Access in production

Define the gate in a service provider's `boot()` method, for example in `AppServiceProvider`:

```php
use Illuminate\Support\Facades\Gate;

Gate::define('viewLogLens', fn ($user) => $user->is_admin); // your own check
```

Add your login middleware in `config/log-lens.php`:

```php
'middleware' => ['web', 'auth'],
```

| Gate | Allows | Default |
|---|---|---|
| `viewLogLens` | Opening the viewer | `local` environment only |
| `manageLogLensIssues` | Resolving and ignoring issues | Every viewer |
| `downloadLogLens` | Downloading, if turned on in config | Every viewer |
| `deleteLogLens` | Deleting, if turned on in config | Every viewer |

## Settings

The most used `.env` keys. All options are explained in [config/log-lens.php](config/log-lens.php).

| Key | Default | What it does |
|---|---|---|
| `LOG_LENS_ENABLED` | `true` | Turns the viewer on or off |
| `LOG_LENS_PATH` | `log-lens` | URL of the viewer |
| `LOG_LENS_PER_PAGE` | `50` | Entries per page |
| `LOG_LENS_TIMELINE_RANGE` | whole file | Default chart range: `15m`, `1h`, `6h`, `24h`, `7d` or `30d` |
| `LOG_LENS_MASK_PII` | `true` | Masks personal data. Secrets are always masked |
| `LOG_LENS_SCAN_SECRETS` | `false` | Adds a "Secrets only" switch that lists entries with secrets |
| `LOG_LENS_ALLOW_DOWNLOAD` | `false` | Allows downloads. **The downloaded file is not masked** |
| `LOG_LENS_ALLOW_DELETE` | `false` | Allows deleting log files |
| `LOG_LENS_AUDIT` | `true` | Writes `storage/logs/log-lens-audit.log` |
| `LOG_LENS_EDITOR` | none | Editor links: `vscode`, `cursor`, `phpstorm`, `sublime`, `zed` and more |

## Background indexing

Optional, but useful for big logs: files are ready before anyone opens them. It needs Laravel's scheduler (`php artisan schedule:run` in cron).

```env
LOG_LENS_SCHEDULE=true
LOG_LENS_SCHEDULE_CRON="*/5 * * * *"
```

A run only reads new lines. You can also index by hand with `php artisan log-lens:index`.

## Alerts

Alerts also need Laravel's scheduler. Set the channels you want:

```env
LOG_LENS_ALERTS=true
LOG_LENS_SLACK_WEBHOOK=https://hooks.slack.com/services/...
LOG_LENS_ALERT_WEBHOOK=https://example.com/hook
LOG_LENS_ALERT_MAIL=oncall@example.com,lead@example.com
```

The first run only records what is already there, so you don't get alerts for old errors.

## Good to know

- Only Laravel's default line format is supported, not JSON logs.
- It reads log files on the server it runs on. With several servers, each one shows its own logs.
- Masking works by patterns. It catches common formats, not every possible secret, so keep access limited.

## Testing

```bash
composer test
```

## License

MIT. See [LICENSE](LICENSE).
