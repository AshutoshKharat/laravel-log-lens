/* Log Lens UI. Vanilla JS, no build step. All log text goes through textContent (never innerHTML). */
(function () {
    'use strict';

    var body = document.body;
    var FILES_URL = body.dataset.filesUrl;
    var CSRF = document.querySelector('meta[name="csrf-token"]').getAttribute('content');
    var LEVELS = ['emergency', 'alert', 'critical', 'error', 'warning', 'notice', 'info', 'debug', 'unknown'];

    var $ = function (id) { return document.getElementById(id); };

    var state = {
        files: [],
        file: null,
        page: 1,
        lastPage: 1,
        perPage: parseInt(body.dataset.perPage, 10) || 50,
        level: null,
        order: 'newest',
        query: '',
        mode: 'list', // list | search | secrets
        view: 'entries', // entries | issues
        issueKey: null,  // set while one issue's occurrences are shown
        issueSort: 'count',
        issueStatus: 'active',
        canManageIssues: false,
        seenBaseline: {}, // fileId -> newest issue time at the start of this visit
        timeline: null,
        rangeStack: [], // earlier time ranges, for "Zoom out"
        count: null,    // match counts per level during a search: { key, start, levels, marks, done, progress }
        since: '',    // quick range, relative to the newest entry in the file
        from: '',     // custom range (log time, as written in the file)
        to: '',
        readBytes: 0,
        skippedBytes: 0,
        canScanSecrets: false,
        search: { start: null, marks: [], total: null }, // marks: [matches before it, cursor], learned from visited pages
        step: { cursor: null, skip: 0, want: 0 },        // what is left to fetch for the current search page
        canDownload: false,
        canDelete: false,
        levels: null,
        token: 0, // increases on every new view; stale responses are dropped
        controller: null,
    };

    try {
        var saved = JSON.parse(localStorage.getItem('log-lens') || '{}');
        // A saved size is used only if this server still offers it.
        if (saved.perPage && document.querySelector('#per-page option[value="' + parseInt(saved.perPage, 10) + '"]')) {
            state.perPage = parseInt(saved.perPage, 10);
        }
        if (saved.order) state.order = saved.order;
    } catch (e) { /* storage not available */ }

    function savePrefs() {
        try { localStorage.setItem('log-lens', JSON.stringify({ perPage: state.perPage, order: state.order })); } catch (e) { /* ignore */ }
    }

    function el(tag, cls, text) {
        var node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined && text !== null) node.textContent = text;
        return node;
    }

    function formatBytes(n) {
        var units = ['B', 'KB', 'MB', 'GB', 'TB'];
        var i = 0;
        while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
        return (i === 0 ? n : n.toFixed(1)) + ' ' + units[i];
    }

    function rangeParams(params) {
        if (state.since) params.since = state.since;
        else {
            if (state.from) params.from = state.from;
            if (state.to) params.to = state.to;
        }
        return params;
    }

    function apiUrl(path, params) {
        var url = new URL(FILES_URL + path, window.location.href);
        Object.keys(params || {}).forEach(function (k) {
            if (params[k] !== null && params[k] !== undefined && params[k] !== '') url.searchParams.set(k, params[k]);
        });
        return url.toString();
    }

    /* ---------- loading state ---------- */

    var pending = 0;
    var listWaiting = false; // the list is still waiting for data (also between "Indexing…" polls)

    // Shows the top loading bar while a request runs or the list still waits for data.
    function busy(delta) {
        pending = Math.max(0, pending + delta);
        var idle = pending === 0 && !listWaiting;
        $('loader').hidden = idle;
        if (idle) {
            var btn = $('refresh-view');
            btn.classList.remove('busy');
            btn.disabled = false;
            btn.removeAttribute('aria-busy');
        }
    }

    function track(promise) {
        busy(1);
        return promise.finally(function () { busy(-1); });
    }

    // The list area while new data loads: placeholder rows the first time, a dimmed list after that.
    function listLoading(on) {
        listWaiting = on;
        busy(0);
        var box = $('entries');
        box.setAttribute('aria-busy', on ? 'true' : 'false');
        box.classList.toggle('loading', on && !!box.querySelector('.entry, .issue'));
        if (on && !box.querySelector('.entry, .issue, .skeleton')) {
            box.replaceChildren();
            for (var i = 0; i < 8; i++) {
                var row = el('div', 'skeleton');
                row.appendChild(el('span', 'sk sk-badge'));
                row.appendChild(el('span', 'sk sk-time'));
                var text = el('span', 'sk-text');
                text.appendChild(el('span', 'sk sk-line'));
                text.appendChild(el('span', 'sk sk-line short'));
                row.appendChild(text);
                box.appendChild(row);
            }
        }
        if (!on) box.querySelectorAll('.skeleton').forEach(function (n) { n.remove(); });
    }

    // fetch() that waits out the rate limit (429) instead of failing.
    // res.wait: pause before asking again while the file is indexed. A quick "still indexing" answer
    // means another request is doing the work, so each loop starts at most one request per 1.5 s.
    function get(url, options, onLimit) {
        var started = Date.now();
        return fetch(url, options).then(function (res) {
            res.wait = Math.max(150, 1500 - (Date.now() - started));
            var seconds = parseInt(res.headers.get('Retry-After'), 10) || 5;
            if (res.status !== 429 || seconds > 120 || (options.method || 'GET') !== 'GET') return res; // never repeat a delete later
            if (onLimit) onLimit(seconds);
            return new Promise(function (resolve) { setTimeout(resolve, seconds * 1000); })
                .then(function () { return get(url, options, onLimit); });
        });
    }

    function request(url, options) {
        if (state.controller) state.controller.abort();
        state.controller = new AbortController();
        options = options || {};
        options.signal = state.controller.signal;
        options.headers = Object.assign({ 'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest' }, options.headers || {});
        options.credentials = 'same-origin';

        return track(get(url, options, function (seconds) {
            var text = 'Too many requests. Continuing in ' + seconds + ' seconds…';
            showStatus(text, 0, true);
            setTimeout(function () { if ($('status-text').textContent === text) showStatus(null); }, seconds * 1000);
        })).then(function (res) {
            return res.json().catch(function () { return {}; }).then(function (data) {
                if (!res.ok && res.status !== 202) {
                    var msg = data.message || ('Request failed (' + res.status + ')');
                    if (data.errors) msg = Object.values(data.errors).flat().join(' ');
                    throw new Error(msg);
                }
                return { status: res.status, data: data, wait: res.wait };
            });
        });
    }

    function showError(message) {
        $('error').textContent = message;
        $('error').hidden = !message;
    }

    function showStatus(text, progress, stoppable) {
        $('status').hidden = text === null;
        if (text === null) return;
        $('status-text').textContent = text;
        $('status-bar').style.width = Math.round((progress || 0) * 100) + '%';
        $('status-stop').hidden = !stoppable;
    }

    function stopWork() {
        state.token++;
        if (state.controller) state.controller.abort();
        listLoading(false);
        showStatus(null);
    }

    /* ---------- files ---------- */

    function loadFiles() {
        return request(FILES_URL).then(function (res) {
            state.files = res.data.files || [];
            state.canDownload = !!res.data.can_download;
            state.canDelete = !!res.data.can_delete;
            state.canScanSecrets = !!res.data.can_scan_secrets;
            state.canManageIssues = !!res.data.can_manage_issues;
            renderFiles();
            var current = state.file && state.files.find(function (f) { return f.id === state.file.id; });
            var linked = initial && initial.file && state.files.find(function (f) { return f.id === initial.file; });
            if (current) {
                state.file = current;
            } else if (linked) {
                var shared = initial;
                initial = null;
                applyHash(shared);
                selectFile(linked, true);
                if (shared.entry) showPinned(shared.entry);
            } else if (state.files.length) {
                initial = null;
                selectFile(state.files[0]);
            } else {
                state.file = null;
                $('entries').replaceChildren(el('p', 'empty', 'No log files found.'));
            }
            renderFileActions();
        }).catch(handleError);
    }

    function renderFiles() {
        var list = $('file-list');
        list.replaceChildren();
        state.files.forEach(function (f) {
            var li = el('li');
            var btn = el('button', 'file' + (state.file && state.file.id === f.id ? ' active' : ''));
            btn.type = 'button';
            btn.appendChild(el('span', 'name', f.name));
            btn.appendChild(el('span', 'meta', formatBytes(f.size) + ' · ' + new Date(f.modified_at * 1000).toLocaleString()));
            btn.addEventListener('click', function () { selectFile(f); });
            li.appendChild(btn);
            list.appendChild(li);
        });
    }

    function renderFileActions() {
        var dl = $('download');
        dl.hidden = !(state.file && state.canDownload);
        if (state.file) dl.href = apiUrl('/' + state.file.id + '/download');
        $('delete').hidden = !(state.file && state.canDelete);
    }

    function selectFile(file, keepFilters) {
        // Another file: never show the old file's rows while the new one loads.
        if (!state.file || state.file.id !== file.id) {
            $('entries').replaceChildren();
            $('pager').hidden = true;
            $('levels').replaceChildren();
            $('issues-count').textContent = '';
            state.timeline = null;
            $('timeline').hidden = true;
            $('timeline-caption').textContent = '';
        }
        state.file = file;
        if (!keepFilters) {
            state.page = 1;
            state.level = null;
            state.issueKey = null;
        }
        state.levels = null;
        renderFiles();
        renderFileActions();
        refreshView();
        loadTimeline();
    }

    function refreshView() {
        if (state.view === 'issues') { if (state.issueKey) loadIssue(state.issueKey); else loadIssues(); return; }
        if (state.mode === 'list') loadEntries(); else runSearch();
    }

    /* ---------- entries ---------- */

    function loadEntries() {
        if (!state.file) return;
        var token = ++state.token;
        showError('');
        $('search-more').hidden = true;
        syncHash();
        listLoading(true);

        request(apiUrl('/' + state.file.id + '/entries', rangeParams({
            page: state.page, per_page: state.perPage, level: state.level, order: state.order,
        }))).then(function (res) {
            if (token !== state.token) return;
            if (res.data.indexing) {
                showStatus('Indexing file… ' + Math.round(res.data.progress * 100) + '%', res.data.progress, false);
                setTimeout(function () { if (token === state.token) loadEntries(); }, res.wait);
                return;
            }
            showStatus(null);
            state.levels = res.data.levels;
            state.lastPage = res.data.last_page;
            if (state.page > state.lastPage) {
                state.page = state.lastPage;
                loadEntries();
                return;
            }
            renderLevels();
            renderEntries(res.data.entries, false);
            renderPager(res.data.total);
        }).catch(handleError);
    }

    function renderLevels() {
        var nav = $('levels');
        nav.replaceChildren();
        // During a search the chips count matches, not all entries.
        var counting = state.mode === 'search' && state.count && state.count.key === countKey();
        var levels = counting ? state.count.levels : state.levels;
        if (!levels) return;
        var total = Object.values(levels).reduce(function (a, b) { return a + b; }, 0);
        var suffix = counting && !state.count.done ? '+' : '';
        nav.appendChild(levelChip(null, counting ? 'All matches' : 'All', total, suffix));
        LEVELS.forEach(function (lvl) {
            if (levels[lvl] || (counting && state.level === lvl)) nav.appendChild(levelChip(lvl, lvl, levels[lvl] || 0, suffix));
        });
        if (counting && !state.count.done) {
            nav.appendChild(el('span', 'count-progress', 'Counting matches… ' + Math.round(state.count.progress * 100) + '%'));
        }
    }

    function levelChip(level, label, count, suffix) {
        var btn = el('button', 'chip lvl-' + (level || 'all') + (state.level === level ? ' active' : ''));
        btn.type = 'button';
        btn.appendChild(el('span', null, label));
        btn.appendChild(el('span', 'count', count.toLocaleString() + (suffix || '')));
        btn.addEventListener('click', function () {
            state.level = level;
            state.page = 1;
            if (state.mode === 'secrets') setMode('list');
            refreshView();
            renderLevels();
        });
        return btn;
    }

    function renderEntries(entries, append) {
        listLoading(false);
        var box = $('entries');
        if (!append) box.replaceChildren();
        if (!entries.length && !append) {
            box.appendChild(el('p', 'empty', state.mode === 'secrets' ? 'No secrets found.' : state.mode === 'search' ? 'No matches.' : 'No entries.'));
            return;
        }
        var frag = document.createDocumentFragment();
        entries.forEach(function (e) { frag.appendChild(entryNode(e)); });
        box.appendChild(frag);
        // The whole area scrolls now: on a new page, bring the top of the list back into view.
        if (!append && box.getBoundingClientRect().top < 0) box.scrollIntoView({ block: 'start' });
    }

    function shortClass(name) {
        var i = name.lastIndexOf('\\');
        return i === -1 ? name : name.slice(i + 1);
    }

    function locationText(e) {
        return e.file ? e.file + (e.line ? ':' + e.line : '') : '';
    }

    function entryNode(e, preloaded) {
        var item = el('article', 'entry lvl-' + e.level);
        var head = el('button', 'entry-head');
        head.type = 'button';
        head.setAttribute('aria-expanded', 'false');
        head.appendChild(el('span', 'badge lvl-' + e.level, e.level));
        head.appendChild(el('span', 'time', e.datetime || ''));

        var text = el('span', 'text');
        var line1 = el('span', 'line1');
        if (e.exception) {
            var cls = el('span', 'exception', shortClass(e.exception));
            cls.title = e.exception;
            line1.appendChild(cls);
        }
        line1.appendChild(el('span', 'summary', e.summary || '(empty message)'));
        if (e.secrets && e.secrets.length) {
            var chip = el('span', 'secret-chip', e.secrets.length === 1 ? e.secrets[0] : e.secrets.length + ' secrets');
            chip.title = 'Hidden (secret or personal data): ' + e.secrets.join(', ');
            line1.appendChild(chip);
        }
        text.appendChild(line1);

        // Second line is always present, so every row has the same height.
        var line2 = el('span', 'line2');
        if (e.file) {
            var loc = el('span', 'location', locationText(e));
            loc.title = locationText(e);
            line2.appendChild(loc);
        }
        if (e.channel) line2.appendChild(el('span', 'meta', e.channel));
        line2.appendChild(el('span', 'meta', formatBytes(e.bytes)));
        text.appendChild(line2);
        head.appendChild(text);
        item.appendChild(head);

        var detail = null;
        head.addEventListener('click', function () {
            var open = item.classList.toggle('open');
            head.setAttribute('aria-expanded', open ? 'true' : 'false');
            if (open && !detail) {
                detail = el('div', 'detail');
                detail.appendChild(el('p', 'muted', 'Loading…'));
                item.appendChild(detail);
                loadFull(e, detail, function () {
                    detail.remove();
                    detail = null;
                    item.classList.remove('open');
                    head.setAttribute('aria-expanded', 'false');
                });
            }
        });
        if (preloaded) {
            detail = el('div', 'detail');
            item.appendChild(detail);
            renderFull(detail, preloaded);
            item.classList.add('open');
            head.setAttribute('aria-expanded', 'true');
        }
        return item;
    }

    // Separate from request(): opening an entry must not cancel the list or a running search.
    function fetchFull(fileId, n, offset) {
        return track(get(apiUrl('/' + fileId + '/entries/' + n, { offset: offset }), {
            headers: { 'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
            credentials: 'same-origin',
        })).then(function (res) {
            return res.json().catch(function () { return {}; }).then(function (data) {
                if (res.status === 202) throw new Error('The file is being indexed. Try again in a moment.');
                if (!res.ok) throw new Error(data.message || ('Request failed (' + res.status + ')'));
                return data;
            });
        });
    }

    function loadFull(e, detail, onFail) {
        fetchFull(state.file.id, e.n, e.offset).then(function (full) {
            renderFull(detail, full);
        }).catch(function (err) {
            onFail();
            showError(err.message || 'Could not load the entry.');
        });
    }

    // The clipboard API exists only on https and localhost. Elsewhere (http://app.test) use the old way.
    function copyText(text) {
        function oldWay() {
            var focused = document.activeElement;
            var area = el('textarea', 'copy-area');
            area.value = text;
            area.readOnly = true;
            document.body.appendChild(area);
            area.focus({ preventScroll: true });
            area.select();
            var ok = document.execCommand('copy');
            area.remove();
            if (focused) focused.focus({ preventScroll: true });
            if (!ok) throw new Error('Copy failed');
        }
        if (!navigator.clipboard) return new Promise(function (resolve) { oldWay(); resolve(); });
        return navigator.clipboard.writeText(text).catch(oldWay);
    }

    function copyButton(label, getText) {
        var btn = el('button', 'btn small ghost copy', label);
        var timer = null;
        btn.type = 'button';
        function show(text, cls) {
            btn.style.minWidth = btn.offsetWidth + 'px'; // no jump when the text gets shorter
            btn.classList.remove('copied', 'failed');
            void btn.offsetWidth; // restart the animation on a second click
            btn.classList.add(cls);
            btn.textContent = text;
            if (cls === 'copied') {
                var icon = svg('svg', { viewBox: '0 0 16 16', 'aria-hidden': 'true' });
                icon.appendChild(svg('path', { d: 'M3 8.5 6.5 12 13 4.5', pathLength: 1 }));
                btn.prepend(icon);
            }
            clearTimeout(timer);
            timer = setTimeout(function () {
                btn.classList.remove('copied', 'failed');
                btn.textContent = label;
                btn.style.minWidth = '';
            }, 1600);
        }
        btn.addEventListener('click', function () {
            copyText(getText()).then(function () { show('Copied', 'copied'); }, function () { show('Copy failed', 'failed'); });
        });
        return btn;
    }

    // Link to open file:line in the developer's editor. The URL template comes only from
    // a fixed server-side list; the path is encoded so it cannot change the scheme.
    function editorHref(file, line) {
        var tpl = body.dataset.editorUrl;
        if (!tpl || !file) return null;
        var absolute = /^([A-Za-z]:)?[\\/]/.test(file);
        var path = absolute ? file : (body.dataset.editorBase + '/' + file);
        var encoded = encodeURIComponent(path).replace(/%2F/g, '/').replace(/%3A/g, ':');
        return tpl.replace('{path}', encoded).replace('{line}', String(parseInt(line, 10) || 1));
    }

    function locationNode(file, line, cls) {
        var text = file + (line ? ':' + line : '');
        var href = editorHref(file, line);
        var node = el(href ? 'a' : 'span', cls, text);
        node.title = href ? 'Open in editor: ' + text : text;
        if (href) node.href = href;
        return node;
    }

    function framesNode(frames) {
        var list = el('ol', 'frames');
        var vendorRun = [];
        function flushVendor() {
            if (!vendorRun.length) return;
            var run = vendorRun;
            vendorRun = [];
            if (run.length === 1) { list.appendChild(frameNode(run[0])); return; }
            var li = el('li', 'frame-group');
            var toggle = el('button', 'frame-toggle', run.length + ' vendor frames');
            toggle.type = 'button';
            toggle.setAttribute('aria-expanded', 'false');
            toggle.addEventListener('click', function () {
                var inner = el('ol', 'frames inner');
                run.forEach(function (f) { inner.appendChild(frameNode(f)); });
                li.replaceChildren(inner);
            });
            li.appendChild(toggle);
            list.appendChild(li);
        }
        frames.forEach(function (f) {
            if (f.vendor) { vendorRun.push(f); return; }
            flushVendor();
            list.appendChild(frameNode(f));
        });
        flushVendor();
        return list;
    }

    function frameNode(f) {
        var li = el('li', 'frame' + (f.vendor ? ' vendor' : ' app'));
        li.appendChild(el('span', 'frame-n', '#' + f.n));
        var main = el('span', 'frame-main');
        main.appendChild(el('span', 'frame-call', f.call));
        if (f.file) main.appendChild(locationNode(f.file, f.line, 'frame-loc'));
        li.appendChild(main);
        return li;
    }

    function contextNode(context) {
        var dl = el('dl', 'context');
        Object.keys(context).forEach(function (k) {
            var v = context[k];
            dl.appendChild(el('dt', null, k));
            dl.appendChild(el('dd', null, typeof v === 'string' ? v : JSON.stringify(v)));
        });
        return dl;
    }

    function section(title, child) {
        var sec = el('section', 'detail-section');
        sec.appendChild(el('h3', 'detail-title', title));
        sec.appendChild(child);
        return sec;
    }

    function renderFull(detail, full) {
        detail.replaceChildren();
        var bar = el('div', 'detail-bar');
        var meta = [full.datetime, full.channel, full.exception].filter(Boolean).join(' · ');
        var left = el('span', 'detail-meta');
        left.appendChild(el('span', 'muted', meta));
        if (full.file) left.appendChild(locationNode(full.file, full.line, 'detail-loc'));
        bar.appendChild(left);
        var actions = el('span', 'detail-actions');
        actions.appendChild(copyButton('Copy link', function () { return shareUrl({ e: full.n + ':' + full.offset }); }));
        actions.appendChild(copyButton('Copy', function () { return full.message; }));
        bar.appendChild(actions);
        detail.appendChild(bar);

        var d = full.details || { frames: [], previous: [], context: null };
        var structured = d.frames.length > 0 || d.previous.length > 0;

        if (structured && full.summary) detail.appendChild(el('p', 'detail-message', full.summary));
        if (d.context) detail.appendChild(section('Context', contextNode(d.context)));
        if (d.frames.length) detail.appendChild(section('Stack trace', framesNode(d.frames)));
        d.previous.forEach(function (p) {
            var wrap = el('div', 'previous');
            var head = el('p', 'previous-head');
            head.appendChild(el('span', 'exception', p.exception ? shortClass(p.exception) : 'Previous'));
            head.appendChild(document.createTextNode(' ' + (p.message || '')));
            wrap.appendChild(head);
            if (p.file) wrap.appendChild(locationNode(p.file, p.line, 'detail-loc'));
            if (p.frames.length) wrap.appendChild(framesNode(p.frames));
            detail.appendChild(section('Caused by', wrap));
        });

        var pre = el('pre', 'full', full.message);
        if (structured || d.context) {
            var raw = el('details', 'raw');
            raw.appendChild(el('summary', null, 'Raw entry'));
            raw.appendChild(pre);
            detail.appendChild(raw);
        } else {
            detail.appendChild(pre);
        }
        if (full.truncated) {
            detail.appendChild(el('p', 'muted', 'This entry is ' + formatBytes(full.bytes) + '. Only the first part is shown. Download the file to see the rest.'));
        }
    }

    function renderPager(total) {
        $('pager').hidden = state.view !== 'entries';
        $('pager').querySelector('[data-go="last"]').disabled = false;
        $('page-input').value = state.page;
        $('page-input').max = state.lastPage;
        $('last-page').textContent = state.lastPage.toLocaleString();
        $('total').textContent = total.toLocaleString() + ' entries';
    }

    function go(where) {
        var p = state.page;
        if (where === 'first') p = 1;
        if (where === 'prev') p = Math.max(1, p - 1);
        if (where === 'next') p = Math.min(state.lastPage, p + 1);
        if (where === 'last') p = state.lastPage;
        if (typeof where === 'number') p = Math.min(Math.max(1, where), state.lastPage);
        if (p === state.page && typeof where !== 'number') return;
        state.page = p;
        if (state.mode === 'list') loadEntries(); else loadSearchPage();
    }

    /* ---------- search ---------- */

    function runSearch() {
        if (!state.file) return;
        state.search = { start: null, marks: [], total: null };
        $('entries').replaceChildren();
        $('pager').hidden = true;
        loadSearchPage();
    }

    // Starts at the nearest known place before the page and skips the matches in between.
    function loadSearchPage() {
        var token = ++state.token;
        showError('');
        syncHash();
        $('search-more').hidden = true;
        listLoading(true);
        state.found = 0;
        state.readBytes = 0;
        state.skippedBytes = 0;
        var before = (state.page - 1) * state.perPage;
        var count = currentCount();
        var from = [0, state.search.start];
        state.search.marks.concat(count ? count.marks[state.level || 'all'] || [] : []).forEach(function (m) {
            if (m[0] <= before && m[0] > from[0]) from = m;
        });
        state.step = { cursor: from[1], skip: before - from[0], want: state.perPage };
        searchStep(token);
    }

    // Keep calling the server (each call is time boxed) until a page is filled or the file is done.
    function searchStep(token) {
        var secrets = state.mode === 'secrets';
        var step = state.step;
        var url = secrets
            ? apiUrl('/' + state.file.id + '/secrets', rangeParams({ cursor: step.cursor, limit: step.want }))
            : apiUrl('/' + state.file.id + '/search', rangeParams({ q: state.query, level: state.level, cursor: step.cursor, limit: step.want, skip: step.skip || null }));
        request(url).then(function (res) {
            if (token !== state.token) return;
            var d = res.data;
            if (d.indexing) {
                showStatus('Indexing file… ' + Math.round(d.progress * 100) + '%', d.progress, true);
                setTimeout(function () { if (token === state.token) searchStep(token); }, res.wait);
                return;
            }
            if (secrets && state.levels === null) loadLevelsQuietly();
            if (!secrets) {
                // All pages and the count start at the same byte, so new log lines do not shift the pages.
                if (state.search.start === null) state.search.start = d.start;
                startCount();
            }
            if (d.entries.length) renderEntries(d.entries, state.found > 0);
            state.found += d.entries.length;
            state.readBytes += d.scanned_bytes || 0;
            state.skippedBytes += d.skipped_bytes || 0;
            step = state.step = { cursor: d.next_cursor, skip: d.skip_left || 0, want: step.want - d.entries.length };

            if (step.cursor !== null && step.want > 0) {
                showStatus((secrets ? 'Scanning for secrets… ' : 'Searching… ') + Math.round(d.progress * 100) + '% of file', d.progress, true);
                searchStep(token);
                return;
            }
            showStatus(null);
            if (step.cursor !== null) {
                state.search.marks.push([state.page * state.perPage, step.cursor]);
            } else {
                state.search.total = state.page * state.perPage - step.want - step.skip;
                if (state.found === 0 && state.page > 1) { // past the end: show the real last page
                    state.page = Math.max(1, Math.ceil(state.search.total / state.perPage));
                    loadSearchPage();
                    return;
                }
            }
            if (state.found === 0) renderEntries([], false);
            $('page-input').value = state.page;
            renderSearchPager();
        }).catch(handleError);
    }

    // The running or finished count, if it belongs to the search on screen.
    function currentCount() {
        var c = state.count;
        return state.mode === 'search' && c && c.key === countKey() && c.start === state.search.start ? c : null;
    }

    // Until the count is done the last page is not known: "Page 1 of 12+".
    function renderSearchPager() {
        var count = currentCount();
        var counted = !count ? 0 : state.level ? count.levels[state.level] || 0
            : Object.values(count.levels).reduce(function (a, b) { return a + b; }, 0);
        var total = state.search.total;
        if (total === null && count && count.done && !count.failed) total = counted;
        var exact = total !== null;
        if (!exact) total = Math.max(counted, (state.page - 1) * state.perPage + state.found);
        var last = Math.max(1, Math.ceil(total / state.perPage));
        var full = state.step.cursor !== null && state.step.want === 0;
        state.lastPage = !exact && full ? Math.max(last, state.page + 1) : last;

        $('pager').hidden = state.view !== 'entries';
        $('pager').querySelector('[data-go="last"]').disabled = !exact;
        $('page-input').max = state.lastPage;
        $('last-page').textContent = last.toLocaleString() + (exact ? '' : '+');
        var io = '';
        if (state.readBytes || state.skippedBytes) {
            io = ' · read ' + formatBytes(state.readBytes) + (state.skippedBytes ? ', skipped ' + formatBytes(state.skippedBytes) + ' with the index' : '');
        }
        $('total').textContent = total.toLocaleString() + (exact ? '' : '+')
            + (state.mode === 'secrets' ? ' entries with secrets' : ' matches' + (state.level ? ' (' + state.level + ')' : '')) + io;
    }

    // Switches between the normal list, text search and the secret scan.
    function setMode(mode) {
        state.mode = mode;
        state.page = 1;
        if (mode !== 'search') {
            state.query = '';
            $('search-input').value = '';
        }
        $('search-clear').hidden = mode === 'list';
        $('order').disabled = mode !== 'list';
        if ($('scan-secrets')) $('scan-secrets').setAttribute('aria-checked', mode === 'secrets' ? 'true' : 'false');
        if (mode !== 'search') {
            stopCount();
            state.levels = null;
        }
        if (mode === 'list') $('search-more').hidden = true;
    }

    /* ---------- match counts for the chips ---------- */

    var countToken = 0;

    // Same file + text + time range = same counts (a level chip only filters what is shown).
    function countKey() {
        return [state.file && state.file.id, state.query, state.since, state.from, state.to].join('|');
    }

    function startCount() {
        var key = countKey();
        if (currentCount()) return; // already counting or done for this search
        var token = ++countToken;
        state.count = { key: key, start: state.search.start, levels: {}, marks: {}, done: false, progress: 0 };
        renderLevels();
        countStep(token, key, state.search.start);
    }

    function stopCount() {
        countToken++;
        state.count = null;
    }

    function countStep(token, key, cursor) {
        var url = apiUrl('/' + state.file.id + '/search/count', rangeParams({ q: state.query, cursor: cursor }));
        get(url, { headers: { Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest' }, credentials: 'same-origin' })
            .then(function (r) { return r.json().then(function (d) { return { status: r.status, d: d, wait: r.wait }; }); })
            .then(function (res) {
                if (token !== countToken || !state.count || state.count.key !== key) return;
                if (res.status === 202) { setTimeout(function () { countStep(token, key, cursor); }, res.wait); return; }
                if (res.status !== 200) { state.count.done = true; state.count.failed = true; renderLevels(); return; }
                // Bookmarks count from the start of this call: add the matches counted before it.
                Object.keys(res.d.marks || {}).forEach(function (l) {
                    var before = l === 'all' ? Object.values(state.count.levels).reduce(function (a, b) { return a + b; }, 0) : state.count.levels[l] || 0;
                    state.count.marks[l] = (state.count.marks[l] || []).concat(res.d.marks[l].map(function (m) { return [before + m[0], m[1]]; }));
                });
                Object.keys(res.d.levels || {}).forEach(function (l) { state.count.levels[l] = (state.count.levels[l] || 0) + res.d.levels[l]; });
                state.count.progress = res.d.progress || 0;
                state.count.done = res.d.next_cursor === null;
                renderLevels();
                if (!state.count.done) {
                    // Also a bookmark where each call stopped, so no gap is longer than one call.
                    var all = 0;
                    LEVELS.forEach(function (l) {
                        var n = state.count.levels[l] || 0;
                        all += n;
                        (state.count.marks[l] = state.count.marks[l] || []).push([n, res.d.next_cursor]);
                    });
                    (state.count.marks.all = state.count.marks.all || []).push([all, res.d.next_cursor]);
                }
                if (!$('pager').hidden && currentCount()) renderSearchPager();
                if (!state.count.done) countStep(token, key, res.d.next_cursor);
            })
            .catch(function () { /* counts are extra; the search itself still works */ });
    }

    function loadLevelsQuietly() {
        state.levels = {};
        get(apiUrl('/' + state.file.id + '/entries', rangeParams({ per_page: 1 })), { headers: { Accept: 'application/json' }, credentials: 'same-origin' })
            .then(function (r) { return r.json(); })
            .then(function (d) { if (d.levels) { state.levels = d.levels; renderLevels(); } })
            .catch(function () { /* level chips are optional during search */ });
    }

    /* ---------- top issues ---------- */

    function setView(view) {
        state.view = view;
        state.issueKey = null;
        $('tab-entries').setAttribute('aria-selected', view === 'entries' ? 'true' : 'false');
        $('tab-issues').setAttribute('aria-selected', view === 'issues' ? 'true' : 'false');
        $('issues-tools').hidden = view !== 'issues';
        $('pager').hidden = true;
        $('search-more').hidden = true;
    }

    function loadIssues() {
        if (!state.file) return;
        var token = ++state.token;
        showError('');
        syncHash();
        listLoading(true);
        request(apiUrl('/' + state.file.id + '/issues', rangeParams({ level: state.level, sort: state.issueSort, status: state.issueStatus }))).then(function (res) {
            if (token !== state.token) return;
            if (res.data.indexing) {
                showStatus('Indexing file… ' + Math.round(res.data.progress * 100) + '%', res.data.progress, false);
                setTimeout(function () { if (token === state.token) loadIssues(); }, res.wait);
                return;
            }
            showStatus(null);
            if (state.levels === null) loadLevelsQuietly();
            renderIssues(res.data);
        }).catch(handleError);
    }

    // "New since your last visit": per browser, per file. The baseline is read once per visit.
    function seenBaseline(groups) {
        var id = state.file.id, store = {};
        try { store = JSON.parse(localStorage.getItem('log-lens-seen') || '{}'); } catch (e) { /* no storage */ }
        if (!(id in state.seenBaseline)) state.seenBaseline[id] = store[id] || null;
        var newest = groups.reduce(function (m, g) { return g.last_time && g.last_time > m ? g.last_time : m; }, store[id] || '');
        if (newest) {
            store[id] = newest;
            try { localStorage.setItem('log-lens-seen', JSON.stringify(store)); } catch (e) { /* ignore */ }
        }
        return state.seenBaseline[id];
    }

    function renderIssues(d) {
        listLoading(false);
        var counts = d.status_counts || {};
        $('issues-count').textContent = counts.active ? counts.active.toLocaleString() : '';
        [['active', 'Active'], ['resolved', 'Resolved'], ['ignored', 'Ignored'], ['all', 'All']].forEach(function (o) {
            var opt = $('issues-status').querySelector('option[value="' + o[0] + '"]');
            var n = o[0] === 'all' ? (counts.active || 0) + (counts.resolved || 0) + (counts.ignored || 0) : counts[o[0]];
            opt.textContent = o[1] + (n !== undefined ? ' (' + n.toLocaleString() + ')' : '');
        });
        $('issues-status').value = state.issueStatus;
        state.trendDays = d.trend_days || [];
        var baseline = seenBaseline(d.groups);
        var box = $('entries');
        box.replaceChildren();
        var notes = [];
        if (d.since_time) notes.push('Counting since ' + d.since_time + '.');
        if (d.range) notes.push('Showing issues seen in the selected time range. Counts are for the whole file.');
        if (d.other) notes.push(d.other.toLocaleString() + ' more entries did not fit in the group list.');
        if (notes.length) box.appendChild(el('p', 'issues-note', notes.join(' ')));
        if (!d.groups.length) {
            box.appendChild(el('p', 'empty', state.issueStatus === 'active' ? 'No open warnings or errors.' : 'Nothing here.'));
            return;
        }
        var max = d.groups.reduce(function (m, g) { return Math.max(m, g.count); }, 1);
        d.groups.forEach(function (g) { box.appendChild(issueNode(g, max, baseline)); });
    }

    function sparkline(values, days) {
        var max = Math.max.apply(null, values.concat([1]));
        var w = 4, gap = 2, h = 18;
        var root = svg('svg', { class: 'spark', width: values.length * (w + gap) - gap, height: h, viewBox: '0 0 ' + (values.length * (w + gap) - gap) + ' ' + h, role: 'img',
            'aria-label': 'Last 7 days: ' + values.join(', ') });
        values.forEach(function (v, i) {
            var bh = v === 0 ? 1 : Math.max(2, Math.round(v / max * h));
            var bar = svg('rect', { x: i * (w + gap), y: h - bh, width: w, height: bh, rx: v === 0 ? 0 : 1, class: v === 0 ? 'spark-zero' : 'spark-bar' });
            var title = svg('title', {});
            title.textContent = (days[i] || '') + ': ' + v.toLocaleString();
            bar.appendChild(title);
            root.appendChild(bar);
        });
        return root;
    }

    function changeNode(change) {
        if (change === null || change === undefined) return null;
        var node = el('span', 'change ' + (change > 0 ? 'up' : change < 0 ? 'down' : 'flat'), (change > 0 ? '+' : '') + change + '%');
        node.title = 'Newest day compared with the day before';
        return node;
    }

    var STATUS_LABEL = { regressed: 'Regressed', resolved: 'Resolved', ignored: 'Ignored' };

    function issueNode(g, max, baseline) {
        var btn = el('button', 'issue lvl-' + g.level);
        btn.type = 'button';
        var count = el('span', 'issue-count');
        count.appendChild(el('span', 'issue-number', g.count.toLocaleString()));
        var meter = el('span', 'issue-meter');
        var fill = el('span', 'issue-meter-fill');
        fill.style.width = Math.max(2, Math.round(g.count / max * 100)) + '%';
        meter.appendChild(fill);
        count.appendChild(meter);
        btn.appendChild(count);

        var text = el('span', 'text');
        var line1 = el('span', 'line1');
        line1.appendChild(el('span', 'badge lvl-' + g.level, g.level));
        if (STATUS_LABEL[g.status]) {
            var st = el('span', 'status-chip st-' + g.status, STATUS_LABEL[g.status]);
            if (g.status_by) st.title = 'Marked by ' + g.status_by;
            line1.appendChild(st);
        }
        if (baseline && g.first_time && g.first_time > baseline) line1.appendChild(el('span', 'status-chip st-new', 'New'));
        if (g.exception) {
            var cls = el('span', 'exception', shortClass(g.exception));
            cls.title = g.exception;
            line1.appendChild(cls);
        }
        line1.appendChild(el('span', 'summary', g.file ? g.sample || g.title : g.title));
        text.appendChild(line1);
        var line2 = el('span', 'line2');
        if (g.file) line2.appendChild(el('span', 'location', g.file + (g.line ? ':' + g.line : '')));
        line2.appendChild(el('span', 'meta', 'last ' + (g.last_time || '?')));
        line2.appendChild(el('span', 'meta', 'first ' + (g.first_time || '?')));
        text.appendChild(line2);
        btn.appendChild(text);
        if (g.trend) {
            var trend = el('span', 'issue-trend');
            trend.appendChild(sparkline(g.trend, state.trendDays || []));
            var ch = changeNode(g.change);
            if (ch) trend.appendChild(ch);
            btn.appendChild(trend);
        }
        btn.addEventListener('click', function () { loadIssue(g.key); });
        return btn;
    }

    function loadIssue(key) {
        var token = ++state.token;
        state.issueKey = key;
        syncHash();
        listLoading(true);
        request(apiUrl('/' + state.file.id + '/issues/' + key)).then(function (res) {
            if (token !== state.token) return;
            var d = res.data;
            if (d.indexing) {
                setTimeout(function () { if (token === state.token) loadIssue(key); }, res.wait);
                return;
            }
            listLoading(false);
            var box = $('entries');
            box.replaceChildren();
            var head = el('div', 'issue-head');
            var back = el('button', 'btn small ghost', '← All issues');
            back.type = 'button';
            back.addEventListener('click', function () { state.issueKey = null; loadIssues(); });
            head.appendChild(back);
            head.appendChild(el('span', 'issue-title', d.title));
            var all = el('button', 'btn small', 'Find all ' + d.count.toLocaleString());
            all.type = 'button';
            all.title = 'Search the file for: ' + d.query;
            all.addEventListener('click', function () {
                setView('entries');
                $('search-input').value = d.query;
                setMode('search');
                state.query = d.query;
                runSearch();
            });
            head.appendChild(all);
            if (state.canManageIssues) {
                [['resolved', 'Resolve'], ['ignored', 'Ignore'], ['open', 'Reopen']].forEach(function (a) {
                    var b = el('button', 'btn small ghost', a[1]);
                    b.type = 'button';
                    b.title = a[0] === 'resolved' ? 'Hide until it happens again (then it shows as Regressed)'
                        : a[0] === 'ignored' ? 'Hide for good, also in alerts about regressions' : 'Show as an open issue again';
                    b.addEventListener('click', function () { setIssueStatus(key, a[0]); });
                    head.appendChild(b);
                });
            }
            box.appendChild(head);
            box.appendChild(el('p', 'issues-note', 'The ' + d.entries.length + ' most recent of ' + d.count.toLocaleString() + '.'));
            renderEntries(d.entries, true);
        }).catch(function (err) {
            if (err && err.name === 'AbortError') return;
            state.issueKey = null;
            handleError(err);
        });
    }

    function setIssueStatus(key, status) {
        track(fetch(apiUrl('/' + state.file.id + '/issues/' + key + '/status'), {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Accept': 'application/json', 'Content-Type': 'application/json', 'X-CSRF-TOKEN': CSRF, 'X-Requested-With': 'XMLHttpRequest' },
            body: JSON.stringify({ status: status }),
        })).then(function (res) {
            return res.json().catch(function () { return {}; }).then(function (d) {
                if (!res.ok) throw new Error(d.message || ('Request failed (' + res.status + ')'));
                state.issueKey = null;
                loadIssues();
            });
        }).catch(handleError);
    }

    /* ---------- timeline ---------- */

    var SERIES = [
        { label: 'Errors', cls: 's-err', levels: ['emergency', 'alert', 'critical', 'error'] },
        { label: 'Warnings', cls: 's-warn', levels: ['warning'] },
        { label: 'Other', cls: 's-other', levels: ['notice', 'info', 'debug', 'unknown'] },
    ];
    var SVG = 'http://www.w3.org/2000/svg';
    var timelineToken = 0;

    function svg(tag, attrs) {
        var node = document.createElementNS(SVG, tag);
        Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, attrs[k]); });
        return node;
    }

    function loadTimeline() {
        if (!state.file) return;
        var token = ++timelineToken;
        var url = apiUrl('/' + state.file.id + '/timeline', rangeParams({ buckets: 60 }));
        $('timeline').classList.add('loading');
        track(get(url, { headers: { Accept: 'application/json' }, credentials: 'same-origin' }))
            .finally(function () { if (token === timelineToken) $('timeline').classList.remove('loading'); })
            .then(function (r) { return r.json().then(function (d) { return { status: r.status, d: d, wait: r.wait }; }); })
            .then(function (res) {
                if (token !== timelineToken) return;
                if (res.status === 202) { setTimeout(function () { if (token === timelineToken) loadTimeline(); }, res.wait); return; }
                if (res.status !== 200) { $('timeline').hidden = true; return; }
                state.timeline = res.d;
                renderTimeline();
            })
            .catch(function () { $('timeline').hidden = true; });
    }

    function seriesValue(bucket, serie) {
        return serie.levels.reduce(function (sum, l) { return sum + (bucket.levels[l] || 0); }, 0);
    }

    function compact(n) {
        if (n >= 1e6) return (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + 'M';
        if (n >= 1e4) return Math.round(n / 1e3) + 'K';
        return n.toLocaleString();
    }

    function niceMax(v) {
        if (v <= 5) return 5;
        var p = Math.pow(10, Math.floor(Math.log10(v)));
        var steps = [1, 2, 2.5, 5, 10];
        for (var i = 0; i < steps.length; i++) if (steps[i] * p >= v) return steps[i] * p;
        return 10 * p;
    }

    function shortTime(t, width) {
        if (!t) return '';
        return width >= 86400 ? t.slice(0, 10) : t.slice(5, 16);
    }

    function rangeActive() {
        return !!(state.since || state.from || state.to);
    }

    var SPAN_LABELS = { '15m': 'last 15 minutes', '1h': 'last hour', '6h': 'last 6 hours', '24h': 'last 24 hours', '7d': 'last 7 days', '30d': 'last 30 days' };

    function durationLabel(sec) {
        var units = [[604800, 'week'], [86400, 'day'], [3600, 'hour'], [60, 'minute'], [1, 'second']];
        for (var i = 0; i < units.length; i++) {
            if (sec >= units[i][0] && sec % units[i][0] === 0) {
                var n = sec / units[i][0];
                return n + ' ' + units[i][1] + (n === 1 ? '' : 's');
            }
        }
        return sec + ' seconds';
    }

    // "2026-11-10 11:00 → 2026-11-17 10:59 · each bar = 3 hours · 1,234 entries (last 7 days)"
    function timelineCaption(d) {
        if (!d || !d.from || !d.to) return '';
        var text = d.from.slice(0, 16) + ' → ' + d.to.slice(0, 16);
        if (d.width) text += ' · each bar = ' + durationLabel(d.width);
        text += ' · ' + (d.total || 0).toLocaleString() + ' entries';
        if (d.default_range && SPAN_LABELS[d.default_span]) text += ' (' + SPAN_LABELS[d.default_span] + ')';
        return text;
    }

    // The chart can scroll when a range is chosen, or when its default span hides older entries.
    function chartScrollable() {
        var d = state.timeline;
        return rangeActive() || !!(d && d.default_range && d.earliest && d.from && toSeconds(d.earliest) < toSeconds(d.from));
    }

    function renderTimeline() {
        var d = state.timeline;
        var box = $('timeline-chart');
        box.replaceChildren();
        $('timeline-caption').textContent = timelineCaption(d);
        $('timeline-pan').hidden = !chartScrollable();
        updatePanButtons();
        if (!d || !d.buckets.length) {
            // Keep the chart (and its Earlier / Later buttons) when a range is simply empty.
            $('timeline').hidden = !rangeActive();
            if (rangeActive()) box.appendChild(el('p', 'timeline-empty', 'No entries in this time range.'));
            return;
        }
        $('timeline').hidden = false;

        var legend = $('timeline-legend');
        legend.replaceChildren();
        SERIES.forEach(function (s) {
            var item = el('span', 'legend-item');
            item.appendChild(el('span', 'swatch ' + s.cls));
            item.appendChild(document.createTextNode(s.label));
            legend.appendChild(item);
        });

        var W = Math.max(280, box.clientWidth || 600), H = 104, padL = 36, padR = 4, padT = 8, padB = 18;
        var plotH = H - padT - padB, n = d.buckets.length, slot = (W - padL - padR) / n;
        var barW = Math.max(1, Math.min(24, slot - 2));
        var max = niceMax(d.buckets.reduce(function (m, b) { return Math.max(m, b.total); }, 0));
        var y = function (v) { return padT + plotH - (v / max) * plotH; };

        var root = svg('svg', { viewBox: '0 0 ' + W + ' ' + H, width: '100%', height: H, role: 'img', 'aria-label': 'Entries over time, ' + n + ' bars' });
        root.appendChild(svg('line', { x1: padL, x2: W - padR, y1: y(max), y2: y(max), class: 'grid' }));
        root.appendChild(svg('line', { x1: padL, x2: W - padR, y1: y(max / 2), y2: y(max / 2), class: 'grid' }));
        root.appendChild(svg('line', { x1: padL, x2: W - padR, y1: y(0), y2: y(0), class: 'axis' }));
        [[max, y(max)], [max / 2, y(max / 2)], [0, y(0)]].forEach(function (t) {
            var label = svg('text', { x: padL - 6, y: t[1] + 4, 'text-anchor': 'end', class: 'tick' });
            label.textContent = compact(t[0]);
            root.appendChild(label);
        });

        var marks = svg('g', {});
        d.buckets.forEach(function (b, i) {
            var x = padL + i * slot + (slot - barW) / 2, base = 0;
            var parts = SERIES.map(function (s) { return [s, seriesValue(b, s)]; }).filter(function (p) { return p[1] > 0; });
            parts.forEach(function (p, k) {
                var top = y(base + p[1]), bottom = y(base);
                base += p[1];
                var last = k === parts.length - 1;
                var h = bottom - top - (k > 0 ? 2 : 0); // 2px surface gap between stacked segments
                if (h < 0.5) h = 0.5;
                var yTop = bottom - (k > 0 ? 2 : 0) - h;
                var r = last ? Math.min(4, barW / 2, h) : 0; // rounded data end, square at the baseline
                var path = 'M' + x + ',' + (yTop + h) + 'V' + (yTop + r) + (r ? 'Q' + x + ',' + yTop + ' ' + (x + r) + ',' + yTop : '')
                    + 'H' + (x + barW - r) + (r ? 'Q' + (x + barW) + ',' + yTop + ' ' + (x + barW) + ',' + (yTop + r) : '') + 'V' + (yTop + h) + 'Z';
                marks.appendChild(svg('path', { d: path, class: 'bar ' + p[0].cls }));
            });
        });
        root.appendChild(marks);

        // Start, middle and end labels only when there is room and they say something different.
        var labels = [[0, 'start']];
        if (n >= 5 && W >= 420) labels.push([Math.floor(n / 2), 'middle']);
        if (n >= 2 && (n - 1) * slot >= 90 && shortTime(d.buckets[n - 1].start, d.width) !== shortTime(d.buckets[0].start, d.width)) labels.push([n - 1, 'end']);
        labels.forEach(function (l) {
            var t = svg('text', { x: padL + l[0] * slot + slot / 2, y: H - 4, 'text-anchor': l[1] === 'start' ? 'start' : l[1] === 'end' ? 'end' : 'middle', class: 'tick' });
            t.textContent = shortTime(d.buckets[l[0]].start, d.width);
            root.appendChild(t);
        });

        var selection = svg('rect', { x: 0, y: padT, width: 0, height: plotH, class: 'selection', visibility: 'hidden' });
        root.appendChild(selection);
        var hover = svg('rect', { x: padL, y: padT, width: W - padL - padR, height: plotH, class: 'hit' });
        root.appendChild(hover);
        box.appendChild(root);
        box.appendChild(timelineTable(d));

        var tip = $('timeline-tip');
        var dragFrom = null;
        function indexAt(evt) {
            var rect = root.getBoundingClientRect();
            var px = (evt.clientX - rect.left) * (W / rect.width);
            return Math.max(0, Math.min(n - 1, Math.floor((px - padL) / slot)));
        }
        function showTip(i, evt) {
            var b = d.buckets[i];
            tip.replaceChildren();
            tip.appendChild(el('div', 'tip-title', b.start + ' – ' + b.end.slice(11)));
            SERIES.forEach(function (s) {
                var row = el('div', 'tip-row');
                row.appendChild(el('span', 'swatch ' + s.cls));
                row.appendChild(el('span', 'tip-label', s.label));
                row.appendChild(el('span', 'tip-value', seriesValue(b, s).toLocaleString()));
                tip.appendChild(row);
            });
            var total = el('div', 'tip-row tip-total');
            total.appendChild(el('span', 'tip-label', 'Total'));
            total.appendChild(el('span', 'tip-value', b.total.toLocaleString()));
            tip.appendChild(total);
            tip.hidden = false;
            var wrap = $('timeline').getBoundingClientRect();
            var left = evt.clientX - wrap.left + 12;
            if (left + tip.offsetWidth > wrap.width) left = evt.clientX - wrap.left - tip.offsetWidth - 12;
            tip.style.left = Math.max(0, left) + 'px';
            tip.style.top = (evt.clientY - wrap.top + 12) + 'px';
        }
        function paintSelection(a, b) {
            var lo = Math.min(a, b), hi = Math.max(a, b);
            selection.setAttribute('x', padL + lo * slot);
            selection.setAttribute('width', (hi - lo + 1) * slot);
            selection.setAttribute('visibility', 'visible');
        }
        hover.addEventListener('pointerdown', function (evt) {
            dragFrom = indexAt(evt);
            if (hover.setPointerCapture && evt.pointerId !== undefined) hover.setPointerCapture(evt.pointerId);
            paintSelection(dragFrom, dragFrom);
        });
        hover.addEventListener('pointermove', function (evt) {
            var i = indexAt(evt);
            showTip(i, evt);
            if (dragFrom !== null) paintSelection(dragFrom, i);
        });
        hover.addEventListener('pointerleave', function () { if (dragFrom === null) tip.hidden = true; });
        hover.addEventListener('pointerup', function (evt) {
            if (dragFrom === null) return;
            var i = indexAt(evt), lo = Math.min(dragFrom, i), hi = Math.max(dragFrom, i);
            dragFrom = null;
            tip.hidden = true;
            setCustomRange(d.buckets[lo].start, d.buckets[hi].end);
        });
    }

    /* Scrolling through time: move the current window half its width earlier or later. */

    function toSeconds(t) {
        t = String(t).replace(' ', 'T');
        if (t.length === 10) t += 'T00:00:00';
        if (t.length === 16) t += ':00';
        return Date.parse(t + 'Z') / 1000;
    }

    function fromSeconds(sec) {
        return new Date(sec * 1000).toISOString().replace('T', ' ').slice(0, 19);
    }

    // The window on screen as absolute times (quick ranges like "24h" are turned into dates).
    function visibleWindow() {
        var d = state.timeline;
        var from = state.from ? toSeconds(state.from) : (d && d.from ? toSeconds(d.from) : NaN);
        var to = state.to ? toSeconds(state.to) : (d && d.to ? toSeconds(d.to) : NaN);
        return isNaN(from) || isNaN(to) || to < from ? null : [from, to];
    }

    function pan(direction) {
        if (!chartScrollable() || !canPan(direction)) return;
        var w = visibleWindow();
        if (!w) return;
        var step = Math.max(1, Math.round((w[1] - w[0] + 1) / 2));
        var from = fromSeconds(w[0] + direction * step), to = fromSeconds(w[1] + direction * step);
        state.since = '';
        state.from = from;
        state.to = to;
        $('since').value = 'custom';
        $('custom-range').hidden = false;
        $('range-from').value = from.replace(' ', 'T');
        $('range-to').value = to.replace(' ', 'T');
        applyRange();
    }

    // Stop at the first and last entry of the file.
    function canPan(direction) {
        var d = state.timeline, w = visibleWindow();
        if (!d || !w) return false;
        if (direction > 0) return !!d.latest && w[1] < toSeconds(d.latest);
        return !!d.earliest && w[0] > toSeconds(d.earliest);
    }

    function updatePanButtons() {
        $('tl-prev').disabled = !canPan(-1);
        $('tl-next').disabled = !canPan(1);
    }

    $('tl-prev').addEventListener('click', function () { pan(-1); });
    $('tl-next').addEventListener('click', function () { pan(1); });

    // Sideways swipe on a trackpad, or Shift + wheel. Vertical wheel still scrolls the page.
    var wheelSum = 0, wheelTimer = null;
    $('timeline-chart').addEventListener('wheel', function (evt) {
        if (!chartScrollable()) return;
        var dx = evt.shiftKey && !evt.deltaX ? evt.deltaY : evt.deltaX;
        if (Math.abs(dx) <= Math.abs(evt.shiftKey ? 0 : evt.deltaY)) return;
        evt.preventDefault();
        wheelSum += dx;
        clearTimeout(wheelTimer);
        wheelTimer = setTimeout(function () {
            if (Math.abs(wheelSum) >= 40) pan(wheelSum > 0 ? 1 : -1);
            wheelSum = 0;
        }, 180);
    }, { passive: false });

    // Same numbers as the chart, for screen readers.
    function timelineTable(d) {
        var table = el('table', 'sr-only');
        table.appendChild(el('caption', null, 'Entries per time bucket'));
        var head = el('tr');
        ['From', 'To'].concat(SERIES.map(function (s) { return s.label; }), ['Total']).forEach(function (h) { head.appendChild(el('th', null, h)); });
        table.appendChild(head);
        d.buckets.forEach(function (b) {
            var row = el('tr');
            [b.start, b.end].concat(SERIES.map(function (s) { return String(seriesValue(b, s)); }), [String(b.total)]).forEach(function (v) { row.appendChild(el('td', null, v)); });
            table.appendChild(row);
        });
        return table;
    }

    function currentRange() {
        return { since: state.since, from: state.from, to: state.to };
    }

    function setCustomRange(from, to) {
        state.rangeStack.push(currentRange());
        if (state.rangeStack.length > 20) state.rangeStack.shift();
        state.since = '';
        state.from = from;
        state.to = to;
        $('since').value = 'custom';
        $('custom-range').hidden = false;
        $('range-from').value = from.replace(' ', 'T');
        $('range-to').value = to.replace(' ', 'T');
        applyRange();
    }

    /* ---------- shareable links (state in the URL hash) ---------- */

    function hashParams(extra) {
        var p = new URLSearchParams();
        if (state.file) p.set('f', state.file.id);
        if (state.view === 'issues') p.set('v', 'issues');
        if (state.issueKey) p.set('i', state.issueKey);
        if (state.mode === 'search' && state.query) p.set('q', state.query);
        if (state.mode === 'secrets') p.set('m', 'secrets');
        if (state.level) p.set('l', state.level);
        if (state.since) p.set('since', state.since);
        if (state.from) p.set('from', state.from);
        if (state.to) p.set('to', state.to);
        if (state.view === 'entries' && state.mode !== 'secrets' && state.page > 1) p.set('p', String(state.page));
        Object.keys(extra || {}).forEach(function (k) { p.set(k, extra[k]); });
        return p.toString();
    }

    function syncHash() {
        try { history.replaceState(null, '', '#' + hashParams()); } catch (e) { /* ignore */ }
    }

    function shareUrl(extra) {
        return window.location.href.split('#')[0] + '#' + hashParams(extra);
    }

    // Reads a shared link. Every value is checked before use.
    function readHash() {
        var p = new URLSearchParams(window.location.hash.slice(1));
        var out = {};
        if (/^[a-f0-9]{16}$/.test(p.get('f') || '')) out.file = p.get('f');
        if (p.get('v') === 'issues') out.view = 'issues';
        if (/^[a-f0-9]{16}$/.test(p.get('i') || '')) out.issue = p.get('i');
        if (p.get('q')) out.query = p.get('q').slice(0, parseInt(body.dataset.searchMax, 10) || 200);
        if (p.get('m') === 'secrets') out.secrets = true;
        if (LEVELS.indexOf(p.get('l')) !== -1) out.level = p.get('l');
        if (['15m', '1h', '6h', '24h', '7d', '30d'].indexOf(p.get('since')) !== -1) out.since = p.get('since');
        var dt = /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2})?$/;
        if (dt.test(p.get('from') || '')) out.from = p.get('from');
        if (dt.test(p.get('to') || '')) out.to = p.get('to');
        if (/^\d{1,9}$/.test(p.get('p') || '')) out.page = parseInt(p.get('p'), 10);
        var e = /^(\d{1,12}):(\d{1,15})$/.exec(p.get('e') || '');
        if (e) out.entry = { n: parseInt(e[1], 10), offset: parseInt(e[2], 10) };
        return out;
    }

    function applyHash(h) {
        if (h.level) state.level = h.level;
        if (h.since) { state.since = h.since; $('since').value = h.since; }
        if (h.from || h.to) {
            state.since = '';
            state.from = h.from || '';
            state.to = h.to || '';
            $('since').value = 'custom';
            $('custom-range').hidden = false;
            $('range-from').value = state.from.replace(' ', 'T');
            $('range-to').value = state.to.replace(' ', 'T');
        }
        updateRangeButtons();
        if (h.view === 'issues') { setView('issues'); state.issueKey = h.issue || null; }
        if (h.query) { $('search-input').value = h.query; setMode('search'); state.query = h.query; }
        else if (h.secrets && $('scan-secrets')) setMode('secrets');
        if (h.page && state.mode !== 'secrets') state.page = h.page;
    }

    function showPinned(entry) {
        var box = $('pinned');
        box.hidden = false;
        box.replaceChildren(el('p', 'muted', 'Loading shared entry…'));
        fetchFull(state.file.id, entry.n, entry.offset).then(function (full) {
            box.replaceChildren();
            var head = el('div', 'pinned-head');
            head.appendChild(el('span', 'pinned-title', 'Shared entry'));
            var close = el('button', 'btn small ghost', 'Close');
            close.type = 'button';
            close.addEventListener('click', function () { box.hidden = true; box.replaceChildren(); syncHash(); });
            head.appendChild(close);
            box.appendChild(head);
            box.appendChild(entryNode(full, full));
        }).catch(function (err) {
            box.replaceChildren(el('p', 'error', 'Shared entry: ' + (err.message || 'could not be loaded.')));
        });
    }

    /* ---------- actions ---------- */

    function deleteFile() {
        if (!state.file) return;
        if (!window.confirm('Delete "' + state.file.name + '"? This cannot be undone.')) return;
        request(apiUrl('/' + state.file.id), { method: 'DELETE', headers: { 'X-CSRF-TOKEN': CSRF } })
            .then(function () { state.file = null; return loadFiles(); })
            .catch(handleError);
    }

    function handleError(err) {
        if (err && err.name === 'AbortError') return;
        listLoading(false);
        showStatus(null);
        showError(err && err.message ? err.message : 'Something went wrong.');
    }

    /* ---------- wiring ---------- */

    $('order').value = state.order;
    $('per-page').value = String(state.perPage);

    $('reload-files').addEventListener('click', loadFiles);
    $('order').addEventListener('change', function () {
        state.order = this.value; state.page = 1; savePrefs();
        if (state.mode === 'list') loadEntries();
    });
    $('per-page').addEventListener('change', function () {
        state.perPage = parseInt(this.value, 10); state.page = 1; savePrefs();
        refreshView();
    });
    $('pager').addEventListener('click', function (e) {
        var target = e.target.closest('[data-go]');
        if (target) go(target.dataset.go);
    });
    $('page-input').addEventListener('change', function () { go(parseInt(this.value, 10) || 1); });
    $('search-form').addEventListener('submit', function (e) {
        e.preventDefault();
        var q = $('search-input').value.trim();
        if (state.view === 'issues') setView('entries');
        setMode(q ? 'search' : 'list');
        state.query = q;
        refreshView();
    });
    $('search-clear').addEventListener('click', function () {
        stopWork();
        setMode('list');
        loadEntries();
    });
    // Only rendered when secret scan is enabled in config.
    if ($('scan-secrets')) $('scan-secrets').addEventListener('click', function () {
        if (state.mode === 'secrets') { stopWork(); setMode('list'); loadEntries(); return; }
        if (state.view === 'issues') setView('entries');
        setMode('secrets');
        runSearch();
    });
    // One on/off switch. Starts from the saved choice, else the system setting.
    var darkQuery = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
    function isDark() {
        var t = document.documentElement.dataset.theme;
        return t ? t === 'dark' : !!(darkQuery && darkQuery.matches);
    }
    function syncThemeSwitch() { $('theme-toggle').setAttribute('aria-checked', isDark() ? 'true' : 'false'); }
    $('theme-toggle').addEventListener('click', function () {
        var value = isDark() ? 'light' : 'dark';
        document.documentElement.dataset.theme = value;
        try { localStorage.setItem('log-lens-theme', value); } catch (e) { /* ignore */ }
        syncThemeSwitch();
    });
    if (darkQuery && darkQuery.addEventListener) darkQuery.addEventListener('change', syncThemeSwitch);
    syncThemeSwitch();
    $('more').addEventListener('click', function () { // continue a stopped search
        $('search-more').hidden = true;
        showError('');
        if (state.found === 0) listLoading(true);
        searchStep(++state.token);
    });

    // Time filter. Quick ranges apply at once; a custom range applies with the button.
    function applyRange() {
        state.page = 1;
        state.levels = null;
        state.issueKey = null;
        updateRangeButtons();
        refreshView();
        loadTimeline();
    }

    function updateRangeButtons() {
        $('range-back').hidden = state.rangeStack.length === 0;
        $('range-reset').hidden = !(state.since || state.from || state.to);
    }

    // Puts a saved range back into the controls and the state.
    function showRange(r) {
        state.since = r.since || '';
        state.from = r.from || '';
        state.to = r.to || '';
        var custom = !state.since && !!(state.from || state.to);
        $('since').value = custom ? 'custom' : state.since;
        $('custom-range').hidden = !custom;
        $('range-from').value = state.from.replace(' ', 'T');
        $('range-to').value = state.to.replace(' ', 'T');
    }

    $('range-back').addEventListener('click', function () {
        if (!state.rangeStack.length) return;
        showRange(state.rangeStack.pop());
        applyRange();
    });
    $('range-reset').addEventListener('click', function () {
        state.rangeStack = [];
        showRange({});
        applyRange();
    });
    // Reload what is on screen (new log lines are indexed on the way).
    $('refresh-view').addEventListener('click', function () {
        var btn = this;
        if (btn.disabled) return;
        btn.disabled = true;
        btn.classList.add('busy');
        btn.setAttribute('aria-busy', 'true');
        busy(1); // held until the follow-up requests have started, so the spinner does not stop in between
        // One after the other: requests share one abort controller.
        loadFiles().then(function () {
            state.levels = null;
            refreshView();
            loadTimeline();
        }).finally(function () { busy(-1); });
    });
    $('since').addEventListener('change', function () {
        var custom = this.value === 'custom';
        $('custom-range').hidden = !custom;
        if (custom) { $('range-from').focus(); return; }
        state.rangeStack.push(currentRange());
        state.since = this.value;
        state.from = state.to = '';
        applyRange();
    });
    $('apply-range').addEventListener('click', function () {
        var from = $('range-from').value, to = $('range-to').value;
        if (from && to && from > to) {
            showError('The start of the range is after the end.');
            return;
        }
        showError('');
        state.rangeStack.push(currentRange());
        state.since = '';
        state.from = from;
        state.to = to;
        applyRange();
    });
    $('status-stop').addEventListener('click', function () {
        stopWork();
        if (state.mode === 'list' || state.view === 'issues') return;
        if (state.found === 0) $('entries').replaceChildren(); // rows of the page before
        $('search-more').hidden = false;
        $('page-input').value = state.page;
        renderSearchPager();
    });
    $('delete').addEventListener('click', deleteFile);

    $('tab-entries').addEventListener('click', function () {
        if (state.view === 'entries') return;
        setView('entries');
        refreshView();
    });
    $('tab-issues').addEventListener('click', function () {
        if (state.view === 'issues' && !state.issueKey) return;
        stopWork();
        setView('issues');
        loadIssues();
    });
    $('issues-status').addEventListener('change', function () {
        state.issueStatus = this.value;
        state.issueKey = null;
        loadIssues();
    });
    $('issues-sort').addEventListener('change', function () {
        state.issueSort = this.value;
        state.issueKey = null;
        loadIssues();
    });

    var resizeTimer = null;
    window.addEventListener('resize', function () {
        clearTimeout(resizeTimer);
        resizeTimer = setTimeout(renderTimeline, 150);
    });
    // A pasted link in the same tab: start over from that link.
    window.addEventListener('hashchange', function () { window.location.reload(); });

    var initial = readHash();
    loadFiles();
})();
