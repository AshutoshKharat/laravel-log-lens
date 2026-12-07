<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <meta name="csrf-token" content="{{ csrf_token() }}">
    <title>Log Lens</title>
    <link rel="icon" type="image/svg+xml" href="{{ route('log-lens.asset', 'favicon.svg') }}?v={{ \Ashtra\LogLens\Http\Controllers\AssetController::version('favicon.svg') }}">
    <link rel="icon" type="image/png" sizes="32x32" href="{{ route('log-lens.asset', 'favicon-32.png') }}?v={{ \Ashtra\LogLens\Http\Controllers\AssetController::version('favicon-32.png') }}">
    <link rel="apple-touch-icon" href="{{ route('log-lens.asset', 'apple-touch-icon.png') }}?v={{ \Ashtra\LogLens\Http\Controllers\AssetController::version('apple-touch-icon.png') }}">
    <meta name="theme-color" content="#f5f6f8" media="(prefers-color-scheme: light)">
    <meta name="theme-color" content="#0e1116" media="(prefers-color-scheme: dark)">
    <script src="{{ route('log-lens.asset', 'theme.js') }}?v={{ \Ashtra\LogLens\Http\Controllers\AssetController::version('theme.js') }}"></script>
    <link rel="stylesheet" href="{{ route('log-lens.asset', 'app.css') }}?v={{ \Ashtra\LogLens\Http\Controllers\AssetController::version('app.css') }}">
</head>
<body
    data-files-url="{{ route('log-lens.files') }}"
    data-per-page="{{ $perPage }}"
    data-search-max="{{ $searchMaxLength }}"
    data-editor-url="{{ $editorUrl ?? '' }}"
    data-editor-base="{{ $editorBase ?? '' }}"
>
<div class="layout">
    <aside class="sidebar">
        <div class="brand-row">
            <div class="brand">
                {{-- Logo: log lines under a lens. Inline so it follows the theme colors. --}}
                <svg class="logo" viewBox="0 0 32 32" width="28" height="28" aria-hidden="true" focusable="false">
                    <rect class="logo-tile" x="1" y="1" width="30" height="30" rx="8"/>
                    <rect class="logo-line" x="7" y="9" width="13" height="2.4" rx="1.2"/>
                    <rect class="logo-line" x="7" y="14.8" width="9" height="2.4" rx="1.2"/>
                    <rect class="logo-line" x="7" y="20.6" width="6" height="2.4" rx="1.2"/>
                    <circle class="logo-lens" cx="19.5" cy="17.5" r="5.2"/>
                    <path class="logo-handle" d="M23.4 21.4 26.5 24.5"/>
                </svg>
                <span>Log Lens</span>
            </div>
            <button type="button" class="switch" id="theme-toggle" role="switch" aria-checked="false" title="Dark mode on/off">
                <span class="switch-label">Dark</span><span class="track" aria-hidden="true"><span class="knob"></span></span>
            </button>
        </div>
        <button type="button" class="btn small ghost" id="reload-files">Refresh list</button>
        <ul id="file-list" class="file-list" aria-label="Log files"></ul>
    </aside>

    <main class="main">
        <header class="toolbar">
            <div id="loader" class="loader" role="progressbar" aria-label="Loading" hidden></div>
            <form id="search-form" class="search" autocomplete="off">
                <input id="search-input" type="search" placeholder="Search text (plain, case-insensitive)" maxlength="{{ $searchMaxLength }}">
                <button type="submit" class="btn">Search</button>
                <button type="button" class="btn ghost" id="search-clear" hidden>Clear</button>
            </form>
            @if ($canScanSecrets)
                <button type="button" class="switch boxed" id="scan-secrets" role="switch" aria-checked="false" title="On: show only entries that contain API keys, tokens or passwords">
                    <span class="switch-label">Secrets only</span><span class="track" aria-hidden="true"><span class="knob"></span></span>
                </button>
            @endif
            <div class="controls">
                <button type="button" class="btn ghost" id="refresh-view" title="Load new log lines">
                    <svg class="icon" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="M13.5 8a5.5 5.5 0 1 1-1.6-3.9M13.5 2.5v3h-3"/></svg>
                    Refresh
                </button>
                <select id="order" aria-label="Order">
                    <option value="newest">Newest first</option>
                    <option value="oldest">Oldest first</option>
                </select>
                <select id="per-page" aria-label="Entries per page">
                    @foreach ($perPageOptions as $option)
                        <option value="{{ $option }}" @selected($option === $perPage)>{{ $option }}</option>
                    @endforeach
                </select>
                <a id="download" class="btn ghost" hidden>Download</a>
                <button type="button" id="delete" class="btn danger" hidden>Delete</button>
            </div>
        </header>

        <div class="filters">
            <nav id="levels" class="levels" aria-label="Filter by level"></nav>
            <div class="time-filter">
                <select id="since" aria-label="Time range">
                    <option value="">Any time</option>
                    <option value="15m">Last 15 minutes</option>
                    <option value="1h">Last hour</option>
                    <option value="6h">Last 6 hours</option>
                    <option value="24h">Last 24 hours</option>
                    <option value="7d">Last 7 days</option>
                    <option value="30d">Last 30 days</option>
                    <option value="custom">Custom range…</option>
                </select>
                <span id="custom-range" class="custom-range" hidden>
                    <input type="datetime-local" id="range-from" step="1" aria-label="From">
                    <span class="range-sep">to</span>
                    <input type="datetime-local" id="range-to" step="1" aria-label="To">
                    <button type="button" class="btn small" id="apply-range">Apply</button>
                </span>
                <button type="button" class="btn small ghost" id="range-back" title="Back to the previous time range" hidden>← Zoom out</button>
                <button type="button" class="btn small ghost" id="range-reset" title="Show all time again" hidden>Reset</button>
            </div>
        </div>

        <section id="timeline" class="timeline" aria-label="Entries over time" hidden>
            <div class="timeline-head">
                <span class="timeline-title">Entries over time</span>
                <span id="timeline-caption" class="timeline-caption"></span>
                <span id="timeline-legend" class="legend"></span>
                <span class="timeline-hint">Click a bar to zoom, drag to pick a range</span>
                <span class="timeline-pan" id="timeline-pan" hidden>
                    <button type="button" class="btn small ghost" id="tl-prev" title="Earlier (or swipe sideways on the chart)">‹ Earlier</button>
                    <button type="button" class="btn small ghost" id="tl-next" title="Later (or swipe sideways on the chart)">Later ›</button>
                </span>
            </div>
            <div id="timeline-chart" class="timeline-chart"></div>
            <div id="timeline-tip" class="chart-tip" role="tooltip" hidden></div>
        </section>

        <div class="tabs">
            <div class="tab-list" role="tablist" aria-label="View">
                <button type="button" class="tab" id="tab-entries" role="tab" aria-selected="true">Entries</button>
                <button type="button" class="tab" id="tab-issues" role="tab" aria-selected="false">Top issues <span id="issues-count" class="tab-count"></span></button>
            </div>
            <span class="issues-tools" id="issues-tools" hidden>
            <select id="issues-status" aria-label="Issue status">
                <option value="active">Active</option>
                <option value="resolved">Resolved</option>
                <option value="ignored">Ignored</option>
                <option value="all">All</option>
            </select>
            <select id="issues-sort" aria-label="Sort issues">
                <option value="count">Most frequent</option>
                <option value="recent">Most recent</option>
            </select>
            </span>
        </div>

        <div id="pinned" class="pinned" hidden></div>

        <div id="status" class="status" hidden>
            <span id="status-text"></span>
            <div class="bar"><div id="status-bar"></div></div>
            <button type="button" class="btn small ghost" id="status-stop" hidden>Stop</button>
        </div>

        <div id="error" class="error" role="alert" hidden></div>

        <section id="entries" class="entries" aria-live="polite"></section>

        <footer id="pager" class="pager" hidden>
            <button type="button" class="btn small" data-go="first">&laquo;</button>
            <button type="button" class="btn small" data-go="prev">&lsaquo; Prev</button>
            <span>Page <input id="page-input" type="number" min="1" value="1"> of <span id="last-page">1</span></span>
            <button type="button" class="btn small" data-go="next">Next &rsaquo;</button>
            <button type="button" class="btn small" data-go="last">&raquo;</button>
            <span id="total" class="muted"></span>
        </footer>

        <footer id="search-more" class="pager" hidden>
            <button type="button" class="btn" id="more">Keep searching</button>
            <span class="muted">Search stopped before this page was complete.</span>
        </footer>
    </main>
</div>
<script src="{{ route('log-lens.asset', 'app.js') }}?v={{ \Ashtra\LogLens\Http\Controllers\AssetController::version('app.js') }}"></script>
</body>
</html>
