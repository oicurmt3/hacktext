'use strict';

/**
 * Shared report tools: plain-text report builder, PDF builder, copy and share
 * helpers. Used by the scanner (app.js) and the admin scan view (scan-view.js).
 */
(function () {
const SEV_LABEL = { high: 'High', medium: 'Medium', low: 'Low', info: 'Info', ok: 'Pass' };
const SEV_POINTS = { high: 15, medium: 8, low: 3, info: 1 };

function groupPoints(g) {
    let lost = 0;
    (g.findings || []).forEach(function (f) { lost += SEV_POINTS[f.severity] || 0; });
    return lost;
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

        const disc = data.discovery;
        if (disc && ((disc.subdomains && disc.subdomains.length) || (disc.pages && disc.pages.length) || disc.subdomains_error || disc.pages_error)) {
            L.push('[Site discovery] — informational only, not counted in the security score');
            if (disc.subdomains && disc.subdomains.length) {
                L.push('Subdomains (' + disc.subdomains.length + (disc.subdomains_truncated ? '+' : '') + '):');
                disc.subdomains.forEach(function (name) { L.push('  - ' + name); });
            } else if (disc.subdomains_error) {
                L.push('Subdomain lookup: ' + disc.subdomains_error);
            }
            if (disc.pages && disc.pages.length) {
                L.push((disc.pages_source === 'browser' ? 'Pages captured in your browser' : 'Pages crawled') + ' (' + disc.pages.length + '):');
                disc.pages.forEach(function (p) {
                    if (!p) return;
                    L.push('  - [' + (p.status || 0) + '] ' + (p.url || '') + (p.title ? ' — ' + p.title : ''));
                });
            } else if (disc.pages_error) {
                L.push('Crawl: ' + disc.pages_error);
            }
            if (disc.pages_blocked) {
                L.push((disc.pages_blocked_provider || 'Bot protection') + ' blocked ' + disc.pages_blocked + ' linked page' + (disc.pages_blocked === 1 ? '' : 's') + ' while crawling; ' + (disc.pages_blocked === 1 ? 'it is' : 'they are') + ' not listed.');
            }
            if (disc.subdomains_truncated || disc.pages_truncated) L.push('Discovery stopped at its item/time limit.');
            L.push('');
        }

        data.groups.forEach(function (g) {
            L.push('[' + g.title + ' — ' + groupPoints(g) + ' pts]');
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
                L.push('[' + g.title + ' — ' + groupPoints(g) + ' pts]');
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

    function findingCopyText(f) {
        const lines = ['[' + (SEV_LABEL[f.severity] || f.severity) + '] ' + f.title];
        if (f.detail) lines.push(f.detail);
        if (f.caveat) lines.push('Could be a false positive: ' + f.caveat);
        if (f.fix) lines.push('Fix: ' + f.fix);
        return lines.join('\n');
    }

    const FINDING_SHARE_QUESTION = 'Can you verify and evaluate this HackText finding and its suggested fix — is it accurate or could it be a false positive (the scanner can only see what a site sends a browser)? Then give your own finding and fix if needed.';

    function findingSharePrefix(url) {
        var prefix = FINDING_SHARE_QUESTION;
        if (url) prefix += '\nURL: ' + url;
        return prefix;
    }

    function findingShareText(f, url) {
        return findingSharePrefix(url) + '\n\n' + findingCopyText(f);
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

    const SHARE_QUESTION = 'Can you analyse this HackText security & privacy report for me? Please verify and evaluate its findings and suggested fixes — flag anything that may be a false positive (the scanner can only see what a site sends a browser, so server-side protections may be invisible from outside). Then give your own findings and suggested fixes.';

    /** Web Share with a clipboard fallback. Returns 'shared' | 'cancelled' | 'copied' | 'failed'. */
    async function shareText(title, text) {
        if (navigator.share) {
            try {
                await navigator.share({ title: title, text: text });
                return 'shared';
            } catch (e) {
                if (e && e.name === 'AbortError') return 'cancelled';
            }
        }
        const ok = await copyText(text);
        return ok ? 'copied' : 'failed';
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

    window.HTReportTools = {
        aiClean: aiClean,
        buildRecommendations: buildRecommendations,
        buildReportText: buildReportText,
        findingCopyText: findingCopyText,
        findingSharePrefix: findingSharePrefix,
        findingShareText: findingShareText,
        copyText: copyText,
        shareText: shareText,
        SHARE_QUESTION: SHARE_QUESTION,
        FINDING_SHARE_QUESTION: FINDING_SHARE_QUESTION,
        buildReportPdf: buildReportPdf,
        downloadPdf: downloadPdf,
    };
})();
