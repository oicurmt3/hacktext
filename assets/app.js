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
    let lastData = null;

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null && text !== '') {
            node.textContent = text;
        }
        return node;
    }

    function clearReport() {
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
            downloadPdf([lastData], 'hacktext-report.pdf');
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

    function findingCopyText(f) {
        const lines = ['[' + (SEV_LABEL[f.severity] || f.severity) + '] ' + f.title];
        if (f.detail) lines.push(f.detail);
        if (f.caveat) lines.push('Could be a false positive: ' + f.caveat);
        if (f.fix) lines.push('Fix: ' + f.fix);
        return lines.join('\n');
    }

    function findingCopyButton(f) {
        const btn = el('button', 'finding-copy');
        btn.type = 'button';
        btn.title = 'Copy this finding';
        btn.setAttribute('aria-label', 'Copy finding: ' + f.title);
        btn.innerHTML = '<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><rect x="9" y="9" width="11" height="13" rx="2" fill="none" stroke="currentColor" stroke-width="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" fill="none" stroke="currentColor" stroke-width="2"/></svg>';
        btn.addEventListener('click', async function (e) {
            e.stopPropagation();
            const ok = await copyText(findingCopyText(f));
            btn.textContent = ok ? '✓' : '✗';
            setTimeout(function () { btn.innerHTML = '<svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><rect x="9" y="9" width="11" height="13" rx="2" fill="none" stroke="currentColor" stroke-width="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" fill="none" stroke="currentColor" stroke-width="2"/></svg>'; }, 1200);
        });
        return btn;
    }

    function renderFinding(f) {
        const li = el('li', 'finding sev-' + f.severity);
        const head = el('div', 'f-head');
        head.append(el('span', 'badge sev-' + f.severity, SEV_LABEL[f.severity] || f.severity));
        head.append(el('span', null, f.title));
        head.append(findingCopyButton(f));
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
        h.append(el('span', 'group-count', issueCount + ' issue' + (issueCount === 1 ? '' : 's')));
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

    function buildRecommendations(ai, groups) {
        const seen = new Set();
        const out = [];
        function add(text) {
            const t = String(text || '').trim();
            if (!t) return;
            const key = t.toLowerCase();
            if (seen.has(key)) return;
            seen.add(key);
            out.push(t);
        }
        if (ai) {
            (ai.recommendations || []).forEach(add);
        }
        (groups || []).forEach(function (g) {
            g.findings.forEach(function (f) {
                if (f.severity !== 'ok' && f.fix) add(f.fix);
            });
        });
        return out;
    }

    // AI replies can name their own provider — show it neutrally as "AI".
    function aiClean(text) {
        return String(text || '')
            .replace(/\s*\(\s*DeepSeek(?:\s+AI)?\s*\)/gi, '')
            .replace(/DeepSeek\s+AI/gi, 'AI')
            .replace(/DeepSeek/gi, 'AI')
            .replace(/ {2,}/g, ' ')
            .replace(/ +([.,;:])/g, '$1');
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
        if (ai.summary) section.append(el('p', 'ai-summary', aiClean(ai.summary)));

        function renderRisks(title, list) {
            if (!list || !list.length) return;
            const ul = el('ul', 'ai-list');
            list.forEach(function (r) {
                const li = el('li', 'ai-item sev-' + r.severity);
                const head = el('div', 'f-head');
                head.append(el('span', 'badge sev-' + r.severity, SEV_LABEL[r.severity] || r.severity));
                head.append(el('span', null, aiClean(r.title)));
                head.append(findingCopyButton(r));
                li.append(head);
                if (r.detail) li.append(el('div', 'f-detail', aiClean(r.detail)));
                if (r.fix) {
                    const fix = el('div', 'f-fix');
                    fix.append(el('strong', null, 'Fix: '));
                    fix.append(document.createTextNode(aiClean(r.fix)));
                    li.append(fix);
                }
                ul.append(li);
            });
            section.append(el('h3', null, title), ul);
        }

        renderRisks('Security risks', ai.security);
        renderRisks('Privacy risks', ai.privacy);

        const recos = buildRecommendations(ai, groups);
        if (recos.length) {
            const ul = el('ul', 'reco');
            recos.forEach(function (r) { ul.append(el('li', null, aiClean(r))); });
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
        report.append(renderTarget(data));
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
        if (access.remaining > 0) {
            box.append(document.createTextNode(access.remaining + ' scan' + (access.remaining === 1 ? '' : 's') + ' remaining. '));
            const a = el('a', null, 'Buy 10 for $10');
            a.href = 'pay.php';
            box.append(a);
            return;
        }
        box.append(document.createTextNode('No scans left. '));
        const a = el('a', null, 'Buy 10 scans for $10');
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

    function buildReportText(data) {
        const L = [];
        L.push('HackText security & privacy report');
        L.push('================================');
        L.push('Target: ' + data.target.url);
        L.push('Final URL: ' + data.target.final_url);
        L.push('HTTP status: ' + data.target.status);
        L.push('Score: ' + data.score + '/100 (grade ' + data.grade + ')');
        L.push('Findings: ' + data.counts.high + ' high, ' + data.counts.medium + ' medium, ' + data.counts.low + ' low, ' + data.counts.info + ' info');
        L.push('Note: HackText only sees what a site sends to a browser. Server-side protections (rate limiting, validation, firewall rules) cannot be seen from outside, so a finding may be a false positive — treat results as pointers, not proof.');
        L.push('');

        data.groups.forEach(function (g) {
            L.push('[' + g.title + ']');
            g.findings.forEach(function (f) {
                L.push('- [' + f.severity.toUpperCase() + '] ' + f.title);
                if (f.detail) L.push('    ' + f.detail);
                if (f.caveat) L.push('    Could be a false positive: ' + f.caveat);
                if (f.fix) L.push('    Fix: ' + f.fix);
            });
            L.push('');
        });

        if (data.quality) {
            L.push('[Site quality] (' + data.quality.score + '/100, grade ' + data.quality.grade + ' — not counted in the security score)');
            data.quality.groups.forEach(function (g) {
                L.push('[' + g.title + ']');
                g.findings.forEach(function (f) {
                    L.push('- [' + f.severity.toUpperCase() + '] ' + f.title);
                    if (f.detail) L.push('    ' + f.detail);
                    if (f.caveat) L.push('    Could be a false positive: ' + f.caveat);
                    if (f.fix) L.push('    Fix: ' + f.fix);
                });
                L.push('');
            });
        }

        const ai = data.ai;
        if (ai && ai.enabled && ai.ok) {
            L.push('[AI analysis]');
            L.push('Note: the AI only knows what the scanner could see. Server-side protections it cannot see may already exist.');
            if (ai.summary) L.push(aiClean(ai.summary));
            if (ai.security && ai.security.length) {
                L.push('Security risks:');
                ai.security.forEach(function (r) { L.push('- [' + r.severity + '] ' + aiClean(r.title) + (r.fix ? ' - Fix: ' + aiClean(r.fix) : '')); });
            }
            if (ai.privacy && ai.privacy.length) {
                L.push('Privacy risks:');
                ai.privacy.forEach(function (r) { L.push('- [' + r.severity + '] ' + aiClean(r.title) + (r.fix ? ' - Fix: ' + aiClean(r.fix) : '')); });
            }
            const recos = buildRecommendations(ai, data.groups);
            if (recos.length) {
                L.push('Recommendations:');
                recos.forEach(function (r) { L.push('- ' + aiClean(r)); });
            }
        }
        return L.join('\n');
    }

    async function copyText(text) {
        try {
            await navigator.clipboard.writeText(text);
            return true;
        } catch (e) {
            const ta = document.createElement('textarea');
            ta.value = text;
            ta.setAttribute('readonly', '');
            ta.style.position = 'fixed';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.select();
            let ok = false;
            try { ok = document.execCommand('copy'); } catch (e2) { ok = false; }
            document.body.removeChild(ta);
            return ok;
        }
    }

    async function copyReport() {
        if (!lastData) return;
        const btn = document.getElementById('copy-button');
        const ok = await copyText(buildReportText(lastData));
        if (btn) {
            const original = btn.textContent;
            btn.textContent = ok ? 'Copied ✓' : 'Copy failed';
            setTimeout(function () { btn.textContent = original; }, 1500);
        }
    }

    const SHARE_QUESTION = 'Can you analyse this HackText security & privacy report for me? Please verify and evaluate its findings and suggested fixes — flag anything that may be a false positive (the scanner can only see what a site sends a browser, so server-side protections may be invisible from outside). Then give your own findings and suggested fixes.';

    async function shareReport() {
        if (!lastData) return;
        const btn = document.getElementById('share-button');
        const text = SHARE_QUESTION + '\n\n' + buildReportText(lastData);
        if (navigator.share) {
            try {
                await navigator.share({ title: 'HackText security & privacy report', text: text });
                return;
            } catch (e) {
                if (e && e.name === 'AbortError') return; // user closed the share sheet
            }
        }
        // No Web Share API (or it failed) — fall back to copying the same text.
        const ok = await copyText(text);
        if (btn) {
            const original = btn.textContent;
            btn.textContent = ok ? 'Copied ✓' : 'Copy failed';
            setTimeout(function () { btn.textContent = original; }, 1500);
        }
    }

    /* ---------------- PDF export ---------------- */

    function pdfSafeText(text) {
        return String(text)
            .replace(/[\u2018\u2019]/g, "'")
            .replace(/[\u201C\u201D]/g, '"')
            .replace(/[\u2013\u2014]/g, '-')
            .replace(/\u2026/g, '...')
            .replace(/\u00b7/g, '-')
            .replace(/\u00a0/g, ' ')
            .replace(/[^\x20-\x7E]/g, '?');
    }

    function pdfEscape(text) {
        return pdfSafeText(text).replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
    }

    function pdfWrap(line, maxChars) {
        const out = [];
        let rest = line;
        while (rest.length > maxChars) {
            let cut = rest.lastIndexOf(' ', maxChars);
            if (cut < maxChars / 2) cut = maxChars;
            out.push(rest.slice(0, cut));
            rest = rest.slice(cut).replace(/^ /, '');
        }
        out.push(rest);
        return out;
    }

    // Build a simple PDF (Helvetica 9pt, A4). Each entry starts on a new page.
    function buildReportPdf(entries) {
        const PAGE_W = 595, PAGE_H = 842, MARGIN = 40, FONT_SIZE = 9, LEADING = 12;
        const MAX_LINES = 62, MAX_CHARS = 100;

        const pages = [];
        let current = null;
        function newPage() { current = []; pages.push(current); }

        entries.forEach(function (entry) {
            newPage();
            const text = buildReportText(entry || {});
            text.split('\n').forEach(function (raw) {
                pdfWrap(raw, MAX_CHARS).forEach(function (line) {
                    if (current.length >= MAX_LINES) newPage();
                    current.push(line);
                });
            });
        });

        const objects = [];
        const kids = [];
        for (let i = 0; i < pages.length; i++) kids.push((5 + i * 2) + ' 0 R');
        objects.push('<< /Type /Catalog /Pages 2 0 R >>');
        objects.push('<< /Type /Pages /Kids [ ' + kids.join(' ') + ' ] /Count ' + pages.length + ' >>');
        objects.push('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
        objects.push('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');

        pages.forEach(function (lines, idx) {
            const content = ['BT', '/F1 ' + FONT_SIZE + ' Tf'];
            content.push('1 0 0 1 ' + MARGIN + ' ' + (PAGE_H - MARGIN) + ' Tm');
            content.push(LEADING + ' TL');
            lines.forEach(function (line) {
                const isHeading = /^\[.*\]$/.test(line) || line.indexOf('HackText security') === 0;
                if (isHeading) content.push('/F2 ' + FONT_SIZE + ' Tf');
                content.push('(' + pdfEscape(line) + ') Tj T*');
                if (isHeading) content.push('/F1 ' + FONT_SIZE + ' Tf');
            });
            content.push('/F1 8 Tf');
            content.push('1 0 0 1 ' + MARGIN + ' 24 Tm');
            content.push('(' + pdfEscape('HackText report - page ' + (idx + 1) + ' of ' + pages.length) + ') Tj');
            content.push('ET');
            const stream = content.join('\n') + '\n';
            const pageObjNum = 5 + idx * 2;
            objects.push('<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ' + PAGE_W + ' ' + PAGE_H + '] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ' + (pageObjNum + 1) + ' 0 R >>');
            objects.push('<< /Length ' + stream.length + ' >>\nstream\n' + stream + 'endstream');
        });

        let out = '%PDF-1.4\n';
        const offsets = [];
        for (let n = 1; n <= objects.length; n++) {
            offsets[n] = out.length;
            out += n + ' 0 obj\n' + objects[n - 1] + '\nendobj\n';
        }
        const xrefPos = out.length;
        out += 'xref\n0 ' + (objects.length + 1) + '\n';
        out += '0000000000 65535 f \n';
        for (let n = 1; n <= objects.length; n++) {
            out += ('000000000' + offsets[n]).slice(-10) + ' 00000 n \n';
        }
        out += 'trailer\n<< /Size ' + (objects.length + 1) + ' /Root 1 0 R >>\nstartxref\n' + xrefPos + '\n%%EOF\n';
        return out;
    }

    function downloadPdf(entries, filename) {
        if (!entries || !entries.length) return false;
        try {
            const pdf = buildReportPdf(entries);
            const blob = new Blob([pdf], { type: 'application/pdf' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = filename;
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(function () { URL.revokeObjectURL(url); }, 5000);
            return true;
        } catch (e) {
            return false;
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
                downloadPdf([entry], 'hacktext-report.pdf');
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
            downloadPdf(entries, 'hacktext-reports.pdf');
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
                render(data);
                if (data.ok) addLocalHistory(data);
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
