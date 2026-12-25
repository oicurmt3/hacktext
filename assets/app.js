'use strict';

(function () {
    const form = document.getElementById('scan-form');
    const button = document.getElementById('scan-button');
    const results = document.getElementById('results');
    const progress = document.getElementById('progress');
    const progressText = document.getElementById('progress-text');
    const report = document.getElementById('report');

    if (!form) { return; } // not on the scanner page (e.g. the login page)

    const SEV_LABEL = { high: 'High', medium: 'Medium', low: 'Low', info: 'Info', ok: 'Pass' };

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
        const h = el('h2', null, 'Scan failed');
        const p = el('p', null, message);
        card.append(h, p);
        report.append(card);
    }

    function renderScore(data) {
        const bar = el('div', 'scorebar');
        const grade = el('div', 'grade g-' + data.grade.toLowerCase(), data.grade);
        const meta = el('div', 'score-meta');
        meta.append(
            el('div', 'score-number', 'Score ' + data.score + ' / 100'),
            el('div', 'counts')
        );
        const counts = meta.querySelector('.counts');
        ['high', 'medium', 'low', 'info', 'ok'].forEach(function (s) {
            if (data.counts[s]) {
                counts.append(el('span', 'count c-' + s, SEV_LABEL[s] + ': ' + data.counts[s]));
            }
        });
        bar.append(grade, meta);
        return bar;
    }

    function renderTarget(data) {
        const card = el('div', 'target-card');
        const dl = el('dl');
        const t = data.target;
        const rows = [
            ['URL', t.url],
            ['Final URL', t.final_url],
            ['HTTP status', String(t.status)],
            ['Resolved IP', (t.ips && t.ips.length ? t.ips.join(', ') : '—')],
            ['Duration', data.meta.duration + ' s'],
        ];
        rows.forEach(function (row) {
            dl.append(el('dt', null, row[0]), el('dd', null, row[1]));
        });
        card.append(dl);
        const wrap = el('div', null);
        wrap.append(card);
        if (data.meta.note) {
            wrap.append(el('p', 'note', data.meta.note));
        }
        return wrap;
    }

    function renderFinding(f) {
        const li = el('li', 'finding sev-' + f.severity);
        const head = el('div', 'f-head');
        head.append(el('span', 'badge sev-' + f.severity, SEV_LABEL[f.severity] || f.severity));
        head.append(el('span', null, f.title));
        li.append(head);
        if (f.detail) li.append(el('div', 'f-detail', f.detail));
        if (f.fix) {
            const fix = el('div', 'f-fix');
            fix.append(el('strong', null, 'Fix: '));
            fix.append(document.createTextNode(f.fix));
            li.append(fix);
        }
        return li;
    }

    function renderGroups(groups) {
        const wrap = el('div', null);
        wrap.append(el('h2', null, 'Findings'));
        groups.forEach(function (group) {
            const section = el('section', 'group');
            const h = el('h3');
            h.append(document.createTextNode(group.title));
            const issueCount = group.findings.filter(function (f) { return f.severity !== 'ok'; }).length;
            h.append(el('span', 'group-count', issueCount + ' issue' + (issueCount === 1 ? '' : 's')));
            section.append(h);
            const ul = el('ul', 'findings');
            group.findings.forEach(function (f) { ul.append(renderFinding(f)); });
            section.append(ul);
            wrap.append(section);
        });
        return wrap;
    }

    function renderAi(ai) {
        const section = el('section', 'ai');
        section.append(el('h2', null, 'DeepSeek AI analysis'));

        if (!ai.available) {
            section.append(el('p', 'ai-warn', ai.error || 'DeepSeek is not configured.'));
            return section;
        }
        if (!ai.ok) {
            section.append(el('p', 'ai-warn', 'AI analysis skipped: ' + (ai.error || 'unknown error')));
            return section;
        }

        if (ai.summary) {
            section.append(el('p', 'ai-summary', ai.summary));
        }

        function renderRisks(title, list) {
            if (!list || !list.length) return;
            const h = el('h3', null, title);
            const ul = el('ul', 'ai-list');
            list.forEach(function (r) {
                const li = el('li', 'ai-item sev-' + r.severity);
                const head = el('div', 'f-head');
                head.append(el('span', 'badge sev-' + r.severity, SEV_LABEL[r.severity] || r.severity));
                head.append(el('span', null, r.title));
                li.append(head);
                if (r.detail) li.append(el('div', 'f-detail', r.detail));
                if (r.fix) {
                    const fix = el('div', 'f-fix');
                    fix.append(el('strong', null, 'Fix: '));
                    fix.append(document.createTextNode(r.fix));
                    li.append(fix);
                }
                ul.append(li);
            });
            section.append(h, ul);
        }

        renderRisks('Security risks', ai.security);
        renderRisks('Privacy risks', ai.privacy);

        if (ai.recommendations && ai.recommendations.length) {
            const h = el('h3', null, 'Recommendations');
            const ul = el('ul', 'reco');
            ai.recommendations.forEach(function (r) { ul.append(el('li', null, r)); });
            section.append(h, ul);
        }

        return section;
    }

    function render(data) {
        clearReport();
        if (data.tls_error) {
            showError('TLS problem: ' + data.message);
            return;
        }
        if (!data.ok) {
            showError(data.error || 'Scan failed.');
            return;
        }
        report.append(renderScore(data));
        report.append(renderTarget(data));
        report.append(renderGroups(data.groups));
        if (data.ai && data.ai.enabled) {
            report.append(renderAi(data.ai));
        }
    }

    function progressCycle() {
        const steps = [
            'Scanning…',
            'Checking HTTPS and TLS…',
            'Checking headers and cookies…',
            'Probing for exposed files…',
            'Running safe injection tests…',
            'Asking the DeepSeek AI…',
        ];
        let i = 0;
        progressText.textContent = steps[0];
        return setInterval(function () {
            i = (i + 1) % steps.length;
            progressText.textContent = steps[i];
        }, 2200);
    }

    form.addEventListener('submit', async function (event) {
        event.preventDefault();
        const url = document.getElementById('url').value.trim();
        if (!url) return;
        if (!document.getElementById('opt-confirm').checked) {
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
            const body = new FormData(form);
            const resp = await fetch('scan.php', { method: 'POST', body: body });
            if (resp.status === 401) {
                window.location.href = 'login.php';
                return;
            }
            const data = await resp.json().catch(function () { return null; });
            if (!data) {
                showError('The scanner returned an unreadable response.');
            } else {
                render(data);
            }
        } catch (err) {
            showError('Could not reach the scanner: ' + err.message);
        } finally {
            clearInterval(timer);
            button.disabled = false;
            progress.hidden = true;
        }
    });
})();
