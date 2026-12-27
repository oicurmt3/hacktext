'use strict';

/**
 * Admin "All scans": select checkboxes and export selected archive entries to
 * one PDF (fetches the admin-only history.php JSON for the chosen ids).
 */
(function () {
    const T = window.HTReportTools;
    const exportBtn = document.getElementById('scan-export-selected');
    if (!T || !exportBtn) return;

    const selectAll = document.getElementById('scan-select-all');
    if (selectAll) {
        selectAll.addEventListener('change', function () {
            document.querySelectorAll('.scan-check').forEach(function (b) {
                b.checked = selectAll.checked;
            });
        });
    }

    exportBtn.addEventListener('click', async function () {
        const ids = Array.prototype.map.call(
            document.querySelectorAll('.scan-check:checked'),
            function (b) { return b.value; }
        );
        if (!ids.length) {
            window.alert('Tick one or more scans to export.');
            return;
        }
        try {
            const r = await fetch('history.php');
            const d = await r.json();
            const entries = (d.entries || []).filter(function (e) {
                return ids.indexOf(String(e.id)) !== -1;
            });
            if (!entries.length) {
                window.alert('Could not load the selected scans.');
                return;
            }
            T.downloadPdf(entries, 'hacktext-scans.pdf');
        } catch (e) {
            window.alert('Could not load the selected scans.');
        }
    });
})();
