'use strict';

/**
 * Admin scan view: wire up Copy report, Export PDF, Share and the per-finding
 * copy buttons. Uses the shared HTReportTools (report-tools.js).
 */
(function () {
    const T = window.HTReportTools;
    const dataEl = document.getElementById('scan-report-data');
    if (!T || !dataEl) return;

    let data = null;
    try { data = JSON.parse(dataEl.textContent || ''); } catch (e) { data = null; }
    if (!data) return;

    if (window.HTReportCharts) {
        const mount = document.getElementById('scan-chart-mount');
        if (mount) {
            const charts = window.HTReportCharts.build(data, {});
            if (charts) mount.append(charts);
        }
    }

    function flashText(btn, text) {
        const original = btn.innerHTML;
        btn.textContent = text;
        setTimeout(function () { btn.innerHTML = original; }, 1500);
    }

    const copyBtn = document.getElementById('copy-button');
    if (copyBtn) {
        copyBtn.addEventListener('click', async function () {
            const ok = await T.copyText(T.buildReportText(data));
            flashText(copyBtn, ok ? 'Copied ✓' : 'Copy failed');
        });
    }

    const pdfBtn = document.getElementById('pdf-button');
    if (pdfBtn) {
        pdfBtn.addEventListener('click', function () {
            T.downloadPdf([data], 'hacktext-report.pdf');
        });
    }

    const shareBtn = document.getElementById('share-button');
    if (shareBtn) {
        shareBtn.addEventListener('click', async function () {
            const text = T.SHARE_QUESTION + '\n\n' + T.buildReportText(data);
            if (navigator.share) {
                try {
                    await navigator.share({ title: 'HackText security & privacy report', text: text });
                    return;
                } catch (e) {
                    if (e && e.name === 'AbortError') return; // user closed the share sheet
                }
            }
            const ok = await T.copyText(text);
            flashText(shareBtn, ok ? 'Copied ✓' : 'Copy failed');
        });
    }

    document.addEventListener('click', async function (e) {
        const btn = e.target && e.target.closest ? e.target.closest('.finding-copy') : null;
        if (!btn) return;
        const ok = await T.copyText(btn.dataset.copy || '');
        const original = btn.innerHTML;
        btn.textContent = ok ? '✓' : '✗';
        setTimeout(function () { btn.innerHTML = original; }, 1200);
    });
})();
