'use strict';

(function () {
    /* ---------------- error reporting ---------------- */

    const reportedErrors = {};
    function reportClientError(message, source, line) {
        try {
            const key = (message || '') + '|' + (source || '') + '|' + (line || '');
            if (reportedErrors[key]) return;
            reportedErrors[key] = true;
            const body = new URLSearchParams({
                message: String(message || '').slice(0, 500),
                source: String(source || '').slice(0, 200),
                line: String(line || ''),
            });
            if (navigator.sendBeacon) {
                navigator.sendBeacon('client-error.php', body);
            } else {
                fetch('client-error.php', { method: 'POST', body: body, keepalive: true }).catch(function () {});
            }
        } catch (e) { /* error reporting must never break the page */ }
    }

    window.addEventListener('error', function (event) {
        reportClientError(event.message, event.filename, event.lineno);
    });
    window.addEventListener('unhandledrejection', function (event) {
        const reason = event.reason;
        reportClientError('Unhandled rejection: ' + (reason && reason.message ? reason.message : String(reason)), '', 0);
    });

    const form = document.getElementById('scan-form');
    const button = document.getElementById('scan-button');
    const results = document.getElementById('results');
    const progress = document.getElementById('progress');
    const progressText = document.getElementById('progress-text');
    const report = document.getElementById('report');

    if (!form) { return; } // not on the scanner page (e.g. the login page)

    const SEV_LABEL = { high: 'High', medium: 'Medium', low: 'Low', info: 'Info', ok: 'Pass' };
    const SEV_POINTS = { high: 15, medium: 8, low: 3, info: 1 };
    let lastData = null;
    const T = window.HTReportTools;

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null && text !== '') {
            node.textContent = text;
        }
        return node;
    }

    function clearReport() {
        if (window.HTReportCharts) window.HTReportCharts.destroy();
        report.replaceChildren();
    }

    function showError(message) {
        clearReport();
        const card = el('div', 'error-card');
        card.append(el('h2', null, 'Scan failed'), el('p', null, message));
        report.append(card);
    }

    function renderScore(data) {
        const bar = el('div', 'scorebar');
        bar.append(el('div', 'grade g-' + data.grade.toLowerCase(), String(data.score)));
        const meta = el('div', 'score-meta');
        meta.append(el('div', 'score-number', 'Score ' + data.score + ' / 100'));
        const counts = el('div', 'counts');
        ['high', 'medium', 'low', 'info', 'ok'].forEach(function (s) {
            if (data.counts[s]) {
                counts.append(el('span', 'count c-' + s, SEV_LABEL[s] + ': ' + data.counts[s]));
            }
        });
        meta.append(counts);
        bar.append(meta);

        const actions = el('div', 'score-actions');
        const copyBtn = el('button', 'secondary', 'Copy report');
        copyBtn.type = 'button';
        copyBtn.id = 'copy-button';
        copyBtn.addEventListener('click', copyReport);
        actions.append(copyBtn);

        const pdfBtn = el('button', 'secondary', 'Export PDF');
        pdfBtn.type = 'button';
        pdfBtn.id = 'pdf-button';
        pdfBtn.addEventListener('click', function () {
            T.downloadPdf([lastData], 'hacktext-report.pdf');
        });
        actions.append(pdfBtn);

        const shareBtn = el('button', 'secondary', 'Share');
        shareBtn.type = 'button';
        shareBtn.id = 'share-button';
        shareBtn.title = 'Share this report with a question that asks for verification';
        shareBtn.addEventListener('click', shareReport);
        actions.append(shareBtn);
        bar.append(actions);

        return bar;
    }

    function renderTarget(data) {
        const wrap = el('div', null);
        const card = el('div', 'target-card');
        const dl = el('dl');
        const t = data.target;
        const rows = [
            ['URL', t.url],
            ['Final URL', t.final_url],
            ['HTTP status', String(t.status)],
            ['Resolved IP', (t.ips && t.ips.length ? t.ips.join(', ') : '-')],
            ['Duration', data.meta.duration + ' s'],
        ];
        rows.forEach(function (row) { dl.append(el('dt', null, row[0]), el('dd', null, row[1])); });
        card.append(dl);
        wrap.append(card);
        if (data.meta.note) wrap.append(el('p', 'note', data.meta.note));
        return wrap;
    }

    function findingCopyButton(f) {
        const btn = el('button', 'finding-copy');
        btn.type = 'button';
        btn.title = 'Copy this finding';
        btn.setAttribute('aria-label', 'Copy finding: ' + f.title);
        btn.innerHTML = '<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><rect x="9" y="9" width="11" height="13" rx="2" fill="none" stroke="currentColor" stroke-width="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" fill="none" stroke="currentColor" stroke-width="2"/></svg>';
        btn.addEventListener('click', async function (e) {
            e.stopPropagation();
            const ok = await T.copyText(T.findingCopyText(f));
            btn.textContent = ok ? '✓' : '✗';
            setTimeout(function () { btn.innerHTML = '<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><rect x="9" y="9" width="11" height="13" rx="2" fill="none" stroke="currentColor" stroke-width="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" fill="none" stroke="currentColor" stroke-width="2"/></svg>'; }, 1200);
        });
        return btn;
    }

    function findingShareButton(f) {
        const btn = el('button', 'finding-share');
        btn.type = 'button';
        btn.title = 'Share this finding';
        btn.setAttribute('aria-label', 'Share finding: ' + f.title);
        btn.innerHTML = '<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><path d="M12 3v12" fill="none" stroke="currentColor" stroke-width="2"/><path d="M7 8l5-5 5 5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/><path d="M5 14v5a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-5" fill="none" stroke="currentColor" stroke-width="2"/></svg>';
        btn.addEventListener('click', async function (e) {
            e.stopPropagation();
            const url = (lastData && lastData.target && lastData.target.url) ? lastData.target.url : '';
            const result = await T.shareText('HackText finding — ' + f.title, T.findingShareText(f, url));
            if (result === 'shared' || result === 'cancelled') return;
            btn.textContent = result === 'copied' ? '✓' : '✗';
            setTimeout(function () {
                btn.innerHTML = '<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><path d="M12 3v12" fill="none" stroke="currentColor" stroke-width="2"/><path d="M7 8l5-5 5 5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/><path d="M5 14v5a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-5" fill="none" stroke="currentColor" stroke-width="2"/></svg>';
            }, 1200);
        });
        return btn;
    }

    function renderFinding(f) {
        const li = el('li', 'finding sev-' + f.severity);
        const head = el('div', 'f-head');
        head.append(el('span', 'badge sev-' + f.severity, SEV_LABEL[f.severity] || f.severity));
        head.append(el('span', null, f.title));
        head.append(findingCopyButton(f));
        head.append(findingShareButton(f));
        li.append(head);
        if (f.detail) li.append(el('div', 'f-detail', f.detail));
        if (f.caveat) {
            const caveat = el('div', 'f-caveat');
            caveat.append(el('strong', null, 'Could be a false positive: '));
            caveat.append(document.createTextNode(f.caveat));
            li.append(caveat);
        }
        if (f.fix) {
            const fix = el('div', 'f-fix');
            fix.append(el('strong', null, 'Fix: '));
            fix.append(document.createTextNode(f.fix));
            li.append(fix);
        }
        return li;
    }

    function renderGroup(group) {
        const section = el('section', 'group');
        const h = el('h3');
        h.append(document.createTextNode(group.title));
        const issueCount = group.findings.filter(function (f) { return f.severity !== 'ok'; }).length;
        const pts = group.findings.reduce(function (n, f) { return n + (SEV_POINTS[f.severity] || 0); }, 0);
        h.append(el('span', 'group-count', issueCount + ' issue' + (issueCount === 1 ? '' : 's') + ' · ' + pts + ' pts'));
        section.append(h);
        const ul = el('ul', 'findings');
        group.findings.forEach(function (f) { ul.append(renderFinding(f)); });
        section.append(ul);
        return section;
    }

    function renderGroups(groups) {
        const wrap = el('div', null);
        wrap.append(el('h2', null, 'Findings'));
        wrap.append(el('p', 'hint scan-caveat', 'HackText can only see what a website sends a visitor\'s browser. Server-side protections (such as rate limiting, validation or firewall rules) are invisible from outside, so a finding may be a false positive. Treat the results as pointers, not proof.'));
        groups.forEach(function (group) { wrap.append(renderGroup(group)); });
        return wrap;
    }

    function renderQuality(quality) {
        const wrap = el('div', 'quality');
        wrap.append(el('h2', null, 'Site quality'));
        wrap.append(el('p', 'hint', 'Accessibility, SEO/metadata and performance checks — scored separately and not counted in the security score.'));
        const counts = [];
        ['high', 'medium', 'low', 'info', 'ok'].forEach(function (s) {
            if (quality.counts && quality.counts[s]) counts.push((SEV_LABEL[s] || s) + ': ' + quality.counts[s]);
        });
        wrap.append(el('p', 'quality-score', 'Quality score ' + quality.score + ' / 100 (grade ' + quality.grade + ')' + (counts.length ? ' · ' + counts.join(' · ') : '')));
        (quality.groups || []).forEach(function (group) { wrap.append(renderGroup(group)); });
        return wrap;
    }

    function renderDiscovery(discovery) {
        if (!discovery) return null;
        const subs = Array.isArray(discovery.subdomains) ? discovery.subdomains : [];
        const pages = Array.isArray(discovery.pages) ? discovery.pages : [];
        if (!subs.length && !pages.length && !discovery.subdomains_error && !discovery.pages_error) return null;
        const wrap = el('section', 'discovery');
        wrap.append(el('h2', null, 'Site discovery'));
        wrap.append(el('p', 'hint', 'Found from public Certificate Transparency logs, a small DNS probe list and same-site links. Informational only — not counted in the security score.'));

        if (subs.length) {
            wrap.append(el('h3', null, 'Subdomains (' + subs.length + (discovery.subdomains_truncated ? '+' : '') + ')'));
            const ul = el('ul', 'discovery-list');
            subs.forEach(function (name) { ul.append(el('li', null, String(name))); });
            wrap.append(ul);
        } else if (discovery.subdomains_error) {
            wrap.append(el('p', 'hint', 'Subdomain lookup: ' + discovery.subdomains_error));
        }

        const pagesBrowser = discovery.pages_source === 'browser';
        if (pages.length) {
            wrap.append(el('h3', null, (pagesBrowser ? 'Pages captured in your browser (' : 'Pages crawled (') + pages.length + ')'));
            if (pagesBrowser) {
                wrap.append(el('p', 'hint', 'Linked pages were fetched by your browser using your current session. Only URL, title, status and depth are stored.'));
            }
            const ul = el('ul', 'discovery-pages');
            pages.forEach(function (page) {
                if (!page || typeof page !== 'object') return;
                const li = el('li');
                li.append(el('code', null, String(page.url || '')));
                if (page.title) li.append(document.createTextNode(' — ' + page.title));
                if (page.status) li.append(document.createTextNode(' (HTTP ' + page.status + ')'));
                ul.append(li);
            });
            wrap.append(ul);
        } else if (discovery.pages_error) {
            wrap.append(el('p', 'hint', 'Crawl: ' + discovery.pages_error));
        }

        if (discovery.pages_blocked) {
            const n = Number(discovery.pages_blocked) || 0;
            const provider = discovery.pages_blocked_provider || 'Bot protection';
            wrap.append(el('p', 'hint', provider + ' blocked ' + n + ' linked page' + (n === 1 ? '' : 's') +
                ' while crawling; ' + (n === 1 ? 'it is' : 'they are') + ' not listed above. The submitted page is still analysed. ' +
                'For a protected site, use browser capture or allowlist the scanner IP.'));
        }

        if (discovery.subdomains_truncated || discovery.pages_truncated) {
            wrap.append(el('p', 'hint', 'Discovery stopped at its item/time limit.'));
        }
        return wrap;
    }

    function renderAi(ai, groups) {
        const section = el('section', 'ai');
        section.append(el('h2', null, 'AI analysis'));

        if (!ai.available) {
            section.append(el('p', 'ai-warn', ai.error || 'AI is not configured.'));
            return section;
        }
        if (!ai.ok) {
            section.append(el('p', 'ai-warn', 'AI analysis skipped: ' + (ai.error || 'unknown error')));
            return section;
        }
        section.append(el('p', 'hint ai-caveat', 'The AI only knows what the scanner could see. Server-side protections it cannot see may already exist — treat its suggestions as things to check.'));
        if (ai.summary) section.append(el('p', 'ai-summary', T.aiClean(ai.summary)));

        function renderRisks(title, list) {
            if (!list || !list.length) return;
            const ul = el('ul', 'ai-list');
            list.forEach(function (r) {
                const li = el('li', 'ai-item sev-' + r.severity);
                const head = el('div', 'f-head');
                head.append(el('span', 'badge sev-' + r.severity, SEV_LABEL[r.severity] || r.severity));
                head.append(el('span', null, T.aiClean(r.title)));
                head.append(findingCopyButton(r));
                head.append(findingShareButton(r));
                li.append(head);
                if (r.detail) li.append(el('div', 'f-detail', T.aiClean(r.detail)));
                if (r.fix) {
                    const fix = el('div', 'f-fix');
                    fix.append(el('strong', null, 'Fix: '));
                    fix.append(document.createTextNode(T.aiClean(r.fix)));
                    li.append(fix);
                }
                ul.append(li);
            });
            section.append(el('h3', null, title), ul);
        }

        renderRisks('Security risks', ai.security);
        renderRisks('Privacy risks', ai.privacy);

        const recos = T.buildRecommendations(ai, groups);
        if (recos.length) {
            const ul = el('ul', 'reco');
            recos.forEach(function (r) { ul.append(el('li', null, T.aiClean(r))); });
            section.append(el('h3', null, 'Recommendations'), ul);
        }
        return section;
    }

    function render(data) {
        clearReport();
        lastData = data;
        if (data.access) updateAccess(data.access);
        if (data.tls_error) { showError('TLS problem: ' + data.message); return; }
        if (!data.ok) { showError(data.error || 'Scan failed.'); return; }

        if (data.blocked) report.append(renderBlocked(data.blocked));
        report.append(renderScore(data));
        if (window.HTReportCharts) {
            const charts = window.HTReportCharts.build(data, { history: localHistoryLoad() });
            if (charts) report.append(charts);
        }
        report.append(renderTarget(data));
        const discovery = renderDiscovery(data.discovery);
        if (discovery) report.append(discovery);
        report.append(renderGroups(data.groups));
        if (data.quality) report.append(renderQuality(data.quality));
        if (data.ai && data.ai.enabled) report.append(renderAi(data.ai, data.groups));
    }

    function renderBlocked(blocked) {
        const card = el('div', 'blocked-card');
        card.append(el('h2', null, 'Scan blocked by ' + (blocked.provider || 'bot protection')));
        const p = el('p', null,
            'The scanner received a ' + (blocked.kind || 'block page') + ' (HTTP ' + blocked.status +
            '), not the real site — the findings and score below describe that page, not the application. ' +
            'Re-scan from an allowed network, or use Manual assist → browser capture (it fetches the page in your own browser). ');
        const a = el('a', null, 'Open Manual assist');
        a.href = '#manual-assist';
        a.addEventListener('click', function () {
            const assist = document.getElementById('manual-assist');
            if (assist && assist.tagName === 'DETAILS') assist.open = true;
        });
        p.append(a);
        card.append(p);
        return card;
    }

    function updateAccess(access) {
        const box = document.getElementById('access-status');
        if (!box || !access) return;
        box.replaceChildren();
        if (access.unlimited) {
            box.textContent = 'Admin — unlimited scans.';
            return;
        }
        const pay = window.HACKTEXT || {};
        const payShort = pay.payShort || 'Buy more scans';
        const payLong = pay.payLong || 'Buy more scans';
        if (access.remaining > 0) {
            box.append(document.createTextNode(access.remaining + ' scan' + (access.remaining === 1 ? '' : 's') + ' remaining. '));
            const a = el('a', null, payShort);
            a.href = 'pay.php';
            box.append(a);
            return;
        }
        box.append(document.createTextNode('No scans left. '));
        const a = el('a', null, payLong);
        a.href = 'pay.php';
        box.append(a);
    }

    function progressCycle() {
        const steps = [
            'Scanning…',
            'Checking HTTPS and TLS…',
            'Checking headers, cookies and ports…',
            'Probing for exposed files…',
            'Running safe injection tests…',
            'Asking the AI…',
        ];
        let i = 0;
        progressText.textContent = steps[0];
        return setInterval(function () {
            i = (i + 1) % steps.length;
            progressText.textContent = steps[i];
        }, 2200);
    }

    /* ---------------- copy report ---------------- */

    async function copyReport() {
        if (!lastData) return;
        const btn = document.getElementById('copy-button');
        const ok = await T.copyText(T.buildReportText(lastData));
        if (btn) {
            const original = btn.textContent;
            btn.textContent = ok ? 'Copied ✓' : 'Copy failed';
            setTimeout(function () { btn.textContent = original; }, 1500);
        }
    }

    async function shareReport() {
        if (!lastData) return;
        const btn = document.getElementById('share-button');
        const text = T.SHARE_QUESTION + '\n\n' + T.buildReportText(lastData);
        if (navigator.share) {
            try {
                await navigator.share({ title: 'HackText security & privacy report', text: text });
                return;
            } catch (e) {
                if (e && e.name === 'AbortError') return; // user closed the share sheet
            }
        }
        // No Web Share API (or it failed) — fall back to copying the same text.
        const ok = await T.copyText(text);
        if (btn) {
            const original = btn.textContent;
            btn.textContent = ok ? 'Copied ✓' : 'Copy failed';
            setTimeout(function () { btn.textContent = original; }, 1500);
        }
    }

    /* ---------------- history ---------------- */

    // Scan history lives only in this browser (localStorage) — never on the server.
    const HISTORY_KEY = 'hacktext_history_v1';
    const HISTORY_MAX = 25;

    function localHistoryLoad() {
        try {
            const raw = localStorage.getItem(HISTORY_KEY);
            if (!raw) return [];
            const arr = JSON.parse(raw);
            return Array.isArray(arr) ? arr : [];
        } catch (e) { return []; }
    }

    function localHistoryStore(entries) {
        try {
            localStorage.setItem(HISTORY_KEY, JSON.stringify(entries.slice(0, HISTORY_MAX)));
        } catch (e) { /* storage may be full or blocked */ }
    }

    function addLocalHistory(data) {
        const entry = Object.assign({}, data);
        delete entry.access;
        delete entry.history_id;
        if (entry.ai && typeof entry.ai === 'object') {
            entry.ai = Object.assign({}, entry.ai);
            delete entry.ai.raw;
        }
        entry.ts = Math.floor(Date.now() / 1000);
        entry.id = 'local-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
        const entries = localHistoryLoad();
        entries.unshift(entry);
        localHistoryStore(entries);
    }

    function renderHistory(entries) {
        const list = document.getElementById('history-list');
        const empty = document.getElementById('history-empty');
        list.replaceChildren();
        empty.hidden = entries.length > 0;

        entries.forEach(function (entry) {
            const li = el('li', 'history-item');
            const view = el('button', 'history-entry');
            view.type = 'button';
            const meta = el('div', 'history-meta');
            meta.append(
                el('span', 'history-time', new Date((entry.ts || 0) * 1000).toLocaleString()),
                el('span', 'history-url', (entry.target && entry.target.url) || entry.url || '')
            );
            const right = el('div', 'history-right');
            if (entry.grade) right.append(el('span', 'grade-mini g-' + entry.grade.toLowerCase(), String(entry.score)));
            const c = entry.counts || {};
            right.append(el('span', 'history-counts', 'H' + (c.high || 0) + ' · M' + (c.medium || 0) + ' · L' + (c.low || 0)));
            view.append(meta, right);
            view.addEventListener('click', function () {
                render(entry);
                results.hidden = false;
                results.scrollIntoView({ behavior: 'smooth' });
            });

            const check = el('input', 'history-check');
            check.type = 'checkbox';
            check.title = 'Select this report for PDF export';
            check.setAttribute('aria-label', 'Select this report');
            check.dataset.id = String(entry.id || '');

            const pdfBtn = el('button', 'history-pdf', 'PDF');
            pdfBtn.type = 'button';
            pdfBtn.title = 'Download this report as PDF';
            pdfBtn.addEventListener('click', function (e) {
                e.stopPropagation();
                T.downloadPdf([entry], 'hacktext-report.pdf');
            });

            const del = el('button', 'history-delete', '✕');
            del.type = 'button';
            del.title = 'Delete this entry';
            del.addEventListener('click', function (e) {
                e.stopPropagation();
                const entries = localHistoryLoad().filter(function (x) { return x.id !== entry.id; });
                localHistoryStore(entries);
                renderHistory(entries);
            });

            li.append(check, view, pdfBtn, del);
            list.append(li);
        });
    }

    function loadHistory() {
        renderHistory(localHistoryLoad());
    }

    /* ---------------- wiring ---------------- */

    const clearBtn = document.getElementById('history-clear');
    if (clearBtn) {
        clearBtn.addEventListener('click', function () {
            if (!window.confirm('Clear your browser-local scan history?')) return;
            try { localStorage.removeItem(HISTORY_KEY); } catch (e) { /* ignore */ }
            loadHistory();
        });
    }

    const exportSelected = document.getElementById('history-export-selected');
    if (exportSelected) {
        exportSelected.addEventListener('click', function () {
            const ids = [];
            document.querySelectorAll('#history-list .history-check:checked').forEach(function (b) {
                ids.push(b.dataset.id);
            });
            if (!ids.length) {
                window.alert('Tick one or more reports to export.');
                return;
            }
            const entries = localHistoryLoad().filter(function (e) {
                return ids.indexOf(String(e.id)) !== -1;
            });
            T.downloadPdf(entries, 'hacktext-reports.pdf');
        });
    }

    const selectAll = document.getElementById('history-select-all');
    if (selectAll) {
        selectAll.addEventListener('change', function () {
            document.querySelectorAll('#history-list .history-check').forEach(function (b) {
                b.checked = selectAll.checked;
            });
        });
    }

    form.addEventListener('submit', async function (event) {
        event.preventDefault();
        const url = document.getElementById('url').value.trim();
        const captureEl = document.getElementById('snapshot-input');
        const capture = captureEl ? captureEl.value.trim() : '';

        // Empty capture = a normal scan. A JSON object is a browser capture
        // (analysed offline). Anything else is a Cookie header for a live scan.
        let mode = 'scan';
        if (capture !== '') {
            if (capture.charAt(0) === '{') {
                let parsed = null;
                try { parsed = JSON.parse(capture); } catch (e) { parsed = null; }
                if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                    showError('That looks like capture JSON but it could not be read. Copy it again with the bookmarklet, without editing it.');
                    results.hidden = false;
                    results.scrollIntoView({ behavior: 'smooth' });
                    return;
                }
                mode = 'capture';
            } else {
                mode = 'cookies';
            }
        }

        if (mode !== 'capture' && !url) {
            showError(mode === 'cookies'
                ? 'Enter the Website URL first, then paste the Cookie header.'
                : 'Enter a Website URL to scan, or paste a browser capture below.');
            results.hidden = false;
            results.scrollIntoView({ behavior: 'smooth' });
            return;
        }
        if (mode !== 'capture' && !document.getElementById('opt-confirm').checked) {
            showError('Confirm that you own the site or have permission to test it.');
            results.hidden = false;
            report.scrollIntoView({ behavior: 'smooth' });
            return;
        }

        const timer = progressCycle();
        button.disabled = true;
        results.hidden = false;
        progress.hidden = false;
        clearReport();
        results.scrollIntoView({ behavior: 'smooth' });

        try {
            let resp;
            if (mode === 'capture') {
                resp = await fetch('snapshot.php', { method: 'POST', body: new URLSearchParams({
                    snapshot: capture,
                    ai: document.getElementById('opt-ai').checked ? '1' : '0',
                }) });
            } else {
                const body = new FormData(form);
                if (mode === 'cookies') body.set('cookies', capture);
                resp = await fetch('scan.php', { method: 'POST', body: body });
            }
            const data = await resp.json().catch(function () { return null; });
            if (!data) {
                showError('The scanner returned an unreadable response.');
            } else {
                if (data.ok) addLocalHistory(data);
                render(data);
            }
        } catch (err) {
            showError('Could not reach the scanner: ' + err.message);
        } finally {
            clearInterval(timer);
            button.disabled = false;
            progress.hidden = true;
            loadHistory();
        }
    });

    if (location.hash === '#manual-assist') {
        const assist = document.getElementById('manual-assist');
        if (assist && assist.tagName === 'DETAILS') assist.open = true;
    }

    document.querySelectorAll('a.bookmarklet').forEach(function (link) {
        link.addEventListener('dragstart', function (event) {
            if (!event.dataTransfer) return;
            const href = link.getAttribute('href') || '';
            event.dataTransfer.setData('text/uri-list', href);
            event.dataTransfer.setData('text/plain', href);
            event.dataTransfer.effectAllowed = 'copyLink';
        });
    });

    /* ---------------- paste button for the capture box ---------------- */

    const pasteButton = document.getElementById('snapshot-paste');
    const pasteStatus = document.getElementById('paste-status');
    if (pasteButton) {
        pasteButton.addEventListener('click', async function () {
            const input = document.getElementById('snapshot-input');
            if (!input) return;
            pasteButton.disabled = true;
            try {
                const text = await navigator.clipboard.readText();
                if (!text.trim()) {
                    if (pasteStatus) pasteStatus.textContent = 'The clipboard is empty.';
                    return;
                }
                input.value = text;
                input.focus();
                input.setSelectionRange(text.length, text.length);
                if (pasteStatus) pasteStatus.textContent = 'Pasted from the clipboard (' + text.length + ' characters).';
            } catch (err) {
                input.focus();
                if (pasteStatus) pasteStatus.textContent = 'Clipboard access was blocked. Press Ctrl+V (Cmd+V on a Mac) inside the box.';
            } finally {
                pasteButton.disabled = false;
            }
        });
    }

    loadHistory();
})();
