'use strict';

/**
 * Visual overview for a HackText report, drawn with the locally bundled Chart.js.
 * Builds a score doughnut, a category radar, site-quality bars and (when
 * provided) a score-history line. Everything is computed from the result JSON.
 */
(function () {
    const WEIGHT = { high: 15, medium: 8, low: 3, info: 1 };
    const SEV_NAME = { high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
    const SEV_ORDER = ['high', 'medium', 'low', 'info'];
    const SHORT_GROUP = {
        'HTTPS & TLS': 'HTTPS/TLS',
        'Security headers': 'Headers',
        'Cookies': 'Cookies',
        'Information disclosure': 'Disclosure',
        'Content & third-party': 'Content',
        'Privacy & tracking': 'Privacy',
        'Exposed files & directories': 'Files',
        'Open ports': 'Ports',
        'Email & DNS': 'DNS',
        'Injection detection': 'Injection',
        'Scan reliability': 'Reliability',
    };

    const charts = [];
    let chart3d = null;
    let chart3dModule = null;

    function destroy() {
        if (chart3d) {
            try { chart3d.destroy(); } catch (e) { /* already gone */ }
            chart3d = null;
        }
        while (charts.length) {
            const c = charts.pop();
            try { c.destroy(); } catch (e) { /* already gone */ }
        }
    }

    function cssVar(name, fallback) {
        try {
            const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
            return v || fallback;
        } catch (e) {
            return fallback;
        }
    }

    function colors() {
        return {
            text: cssVar('--text', '#1f2328'),
            muted: cssVar('--muted', '#59636e'),
            border: cssVar('--border', '#d6dbe0'),
            brand: cssVar('--brand', '#0f766e'),
            high: cssVar('--high', '#b42318'),
            medium: cssVar('--medium', '#9a6700'),
            low: cssVar('--low', '#0b5394'),
            info: cssVar('--info', '#59636e'),
            ok: cssVar('--ok', '#1a7f37'),
            surface: cssVar('--surface', '#ffffff'),
        };
    }

    function fade(hex, alpha) {
        const m = /^#([0-9a-f]{6})$/i.exec(String(hex).trim());
        if (!m) return hex;
        const n = parseInt(m[1], 16);
        return 'rgba(' + ((n >> 16) & 255) + ',' + ((n >> 8) & 255) + ',' + (n & 255) + ',' + alpha + ')';
    }

    function make(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = text;
        return node;
    }

    function pointsLost(findings) {
        let lost = 0;
        (findings || []).forEach(function (f) {
            lost += WEIGHT[f.severity] || 0;
        });
        return lost;
    }

    function makeCard(title, hint) {
        const fig = document.createElement('figure');
        fig.className = 'chart-card';
        const cap = document.createElement('figcaption');
        cap.append(make('h3', null, title));
        if (hint) cap.append(make('p', 'hint chart-hint', hint));
        fig.append(cap);
        return fig;
    }

    function makeCanvas(id, ariaLabel) {
        const canvas = document.createElement('canvas');
        canvas.id = id;
        canvas.setAttribute('role', 'img');
        canvas.setAttribute('aria-label', ariaLabel);
        return canvas;
    }

    function build(data, opts) {
        if (!window.Chart || !data || !data.counts || !Array.isArray(data.groups)) {
            return null;
        }
        destroy();

        const C = colors();
        try { window.Chart.defaults.font.family = getComputedStyle(document.body).fontFamily || 'sans-serif'; } catch (e) { /* ignore */ }
        const noMotion = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
        const anim = noMotion ? false : undefined;

        const section = document.createElement('section');
        section.className = 'report-charts';
        section.id = 'report-charts';

        const head = document.createElement('div');
        head.className = 'charts-head';
        head.append(make('h2', null, 'Visual overview'));
        const threeBtn = make('button', 'secondary chart3d-toggle', 'View in 3D');
        threeBtn.type = 'button';
        threeBtn.title = 'Show a rotatable 3D view of points lost by category';
        head.append(threeBtn);
        section.append(head);

        const stage = document.createElement('div');
        stage.className = 'chart3d-mount';
        stage.hidden = true;
        section.append(stage);

        const legend = document.createElement('ul');
        legend.className = 'chart3d-legend';
        legend.hidden = true;
        data.groups.forEach(function (g) {
            const li = document.createElement('li');
            const dot = document.createElement('span');
            dot.className = 'legend-dot';
            let worst = null;
            SEV_ORDER.forEach(function (sev) {
                if (!worst && (g.findings || []).some(function (f) { return f.severity === sev; })) worst = sev;
            });
            if (worst && worst !== 'info') dot.classList.add('sev-' + worst);
            else if (!worst) dot.classList.add('legend-dot-ok');
            li.append(dot, document.createTextNode((SHORT_GROUP[g.title] || g.title) + ' — ' + pointsLost(g.findings) + ' pts'));
            legend.append(li);
        });
        section.append(legend);

        const grid = document.createElement('div');
        grid.className = 'charts-grid';
        section.append(grid);

        /* ---------- 1. Score doughnut: where the points went ---------- */
        const scoreRows = [];
        SEV_ORDER.forEach(function (sev) {
            const n = Number(data.counts[sev] || 0);
            if (n > 0) scoreRows.push({ sev: sev, count: n });
        });
        const sevColor = { high: C.high, medium: C.medium, low: C.low, info: C.info };

        const dLabels = scoreRows.length
            ? scoreRows.map(function (r) { return SEV_NAME[r.sev] + ' (' + r.count + ')'; })
            : ['No findings'];
        const dValues = scoreRows.length
            ? scoreRows.map(function (r) { return r.count * WEIGHT[r.sev]; })
            : [1];
        const dColors = scoreRows.length
            ? scoreRows.map(function (r) { return sevColor[r.sev]; })
            : [C.ok];

        const scoreCard = makeCard('Where the points went', 'Points lost per severity — high 15 · medium 8 · low 3 · info 1 per finding.');
        scoreCard.classList.add('chart-card-score');
        const doughnutWrap = document.createElement('div');
        doughnutWrap.className = 'chart-doughnut-wrap';
        const sCanvas = makeCanvas('chart-score',
            'Points lost by severity. ' + scoreRows.map(function (r) { return r.count + ' ' + r.sev; }).join(', '));
        doughnutWrap.append(sCanvas);
        scoreCard.append(doughnutWrap);
        grid.append(scoreCard);

        const centrePlugin = {
            id: 'hacktextScoreCentre',
            afterDraw: function (chart) {
                const meta = chart.getDatasetMeta(0);
                const arc = meta && meta.data && meta.data[0];
                if (!arc) return;
                const c2 = chart.ctx;
                const family = (window.Chart.defaults.font.family || 'sans-serif');
                c2.save();
                c2.textAlign = 'center';
                c2.textBaseline = 'middle';
                c2.fillStyle = C.text;
                c2.font = '700 26px ' + family;
                c2.fillText(String(data.score), arc.x, arc.y - 6);
                c2.fillStyle = C.muted;
                c2.font = '600 12px ' + family;
                c2.fillText('grade ' + data.grade, arc.x, arc.y + 16);
                c2.restore();
            },
        };

        charts.push(new window.Chart(sCanvas.getContext('2d'), {
            type: 'doughnut',
            data: {
                labels: dLabels,
                datasets: [{
                    data: dValues,
                    backgroundColor: dColors,
                    borderColor: C.surface,
                    borderWidth: 2,
                    hoverOffset: 6,
                }],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                animation: anim,
                cutout: '66%',
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { color: C.text, boxWidth: 12, boxHeight: 12, usePointStyle: true, pointStyle: 'circle', padding: 12 },
                    },
                    tooltip: {
                        callbacks: {
                            label: function (ctx) {
                                if (!scoreRows.length) return 'No findings — nothing deducted';
                                const row = scoreRows[ctx.dataIndex];
                                return row.count + ' ' + SEV_NAME[row.sev].toLowerCase() + ' finding' + (row.count === 1 ? '' : 's')
                                    + ' × ' + WEIGHT[row.sev] + ' = ' + ctx.parsed + ' points lost';
                            },
                        },
                    },
                },
            },
            plugins: [centrePlugin],
        }));

        /* ---------- 2. Category radar: points lost per findings group ---------- */
        const groupRows = data.groups.map(function (g) {
            return { title: String(g.title || ''), lost: pointsLost(g.findings) };
        });
        const rLabels = groupRows.map(function (r) { return SHORT_GROUP[r.title] || r.title; });
        const rValues = groupRows.map(function (r) { return r.lost; });
        const rMax = Math.max.apply(null, rValues.concat([15]));

        const radarCard = makeCard('Risk hotspots by category', 'Points lost per findings group — a bigger spike means more to fix there.');
        const radarWrap = document.createElement('div');
        radarWrap.className = 'chart-radar-wrap';
        const rCanvas = makeCanvas('chart-radar', 'Radar chart of points lost by category: '
            + groupRows.map(function (r) { return r.title + ' ' + r.lost; }).join(', '));
        radarWrap.append(rCanvas);
        radarCard.append(radarWrap);
        grid.append(radarCard);

        charts.push(new window.Chart(rCanvas.getContext('2d'), {
            type: 'radar',
            data: {
                labels: rLabels,
                datasets: [{
                    label: 'Points lost',
                    data: rValues,
                    backgroundColor: fade(C.brand, 0.18),
                    borderColor: C.brand,
                    borderWidth: 2,
                    pointBackgroundColor: C.brand,
                    pointRadius: 3,
                    fill: true,
                }],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                animation: anim,
                plugins: {
                    legend: { display: false },
                    tooltip: {
                        callbacks: {
                            label: function (ctx) {
                                const row = groupRows[ctx.dataIndex];
                                return row.title + ': ' + row.lost + ' points lost';
                            },
                        },
                    },
                },
                scales: {
                    r: {
                        beginAtZero: true,
                        suggestedMax: rMax,
                        angleLines: { color: C.border },
                        grid: { color: C.border },
                        pointLabels: { color: C.text, font: { size: 11 } },
                        ticks: { color: C.muted, backdropColor: 'transparent', precision: 0, font: { size: 10 } },
                    },
                },
            },
        }));

        /* ---------- 3. Site quality bars ---------- */
        if (data.quality && Array.isArray(data.quality.groups) && data.quality.groups.length) {
            const qRows = data.quality.groups.map(function (g) {
                const lost = pointsLost(g.findings);
                return { title: String(g.title || ''), lost: lost, score: Math.max(0, 100 - lost) };
            });
            const qCard = makeCard('Site quality by area', 'Scored separately — not part of the security score.');
            const qWrap = document.createElement('div');
            qWrap.className = 'chart-bar-wrap';
            const qCanvas = makeCanvas('chart-quality', 'Site quality score by area: '
                + qRows.map(function (r) { return r.title + ' ' + r.score; }).join(', '));
            qWrap.append(qCanvas);
            qCard.append(qWrap);
            grid.append(qCard);

            charts.push(new window.Chart(qCanvas.getContext('2d'), {
                type: 'bar',
                data: {
                    labels: qRows.map(function (r) { return r.title; }),
                    datasets: [{
                        label: 'Quality score',
                        data: qRows.map(function (r) { return r.score; }),
                        backgroundColor: qRows.map(function (r) { return r.score >= 75 ? C.ok : (r.score >= 50 ? C.medium : C.high); }),
                        borderRadius: 4,
                        barThickness: 22,
                    }],
                },
                options: {
                    indexAxis: 'y',
                    responsive: true,
                    maintainAspectRatio: false,
                    animation: anim,
                    plugins: {
                        legend: { display: false },
                        tooltip: {
                            callbacks: {
                                label: function (ctx) {
                                    const row = qRows[ctx.dataIndex];
                                    return row.score + '/100 — ' + row.lost + ' points lost';
                                },
                            },
                        },
                    },
                    scales: {
                        x: { min: 0, max: 100, ticks: { color: C.muted }, grid: { color: C.border } },
                        y: { ticks: { color: C.text }, grid: { display: false } },
                    },
                },
            }));
        }

        /* ---------- 4. Score history (optional, needs >= 2 local scans) ---------- */
        const hist = (opts && Array.isArray(opts.history)) ? opts.history : null;
        if (hist && hist.length) {
            const valid = hist.filter(function (e) {
                return e && e.ts && isFinite(Number(e.score));
            }).sort(function (a, b) {
                return Number(a.ts) - Number(b.ts);
            });

            const curUrl = String((data.target && data.target.url) || '');
            const curFinal = String((data.target && data.target.final_url) || '');
            const isThisUrl = function (e) {
                const t = (e && e.target) || {};
                return (curUrl !== '' && String(t.url || '') === curUrl)
                    || (curFinal !== '' && String(t.final_url || '') === curFinal);
            };
            const thisCount = valid.filter(isThisUrl).length;

            if (valid.length >= 2) {
                const hCard = makeCard('Score history', 'Your recent scans on this browser (last 20).');
                const hWrap = document.createElement('div');
                hWrap.className = 'chart-line-wrap';
                const hCanvas = makeCanvas('chart-history', 'Line chart of your scores over time.');
                hWrap.append(hCanvas);
                hCard.append(hWrap);

                const filter = document.createElement('select');
                filter.className = 'history-filter';
                filter.id = 'chart-history-filter';
                filter.setAttribute('aria-label', 'Score history URL filter');
                const optAll = document.createElement('option');
                optAll.value = 'all';
                optAll.textContent = 'All URLs (' + valid.length + ')';
                const optThis = document.createElement('option');
                optThis.value = 'this';
                optThis.textContent = 'This URL only (' + thisCount + ')';
                filter.append(optAll, optThis);
                const filterLabel = document.createElement('label');
                filterLabel.className = 'history-filter-label';
                filterLabel.htmlFor = 'chart-history-filter';
                filterLabel.append(document.createTextNode('Show '), filter);
                hCard.querySelector('figcaption').append(filterLabel);

                const hEmpty = document.createElement('p');
                hEmpty.className = 'hint';
                hEmpty.hidden = true;
                hEmpty.textContent = 'Not enough scans of this URL yet — it needs at least two. Try "All URLs".';
                hCard.append(hEmpty);
                grid.append(hCard);

                let hChart = null;
                const drawHistory = function () {
                    if (hChart) {
                        const i = charts.indexOf(hChart);
                        if (i !== -1) charts.splice(i, 1);
                        try { hChart.destroy(); } catch (e) { /* ignore */ }
                        hChart = null;
                    }
                    const pts = (filter.value === 'this' ? valid.filter(isThisUrl) : valid).slice(-20);
                    if (pts.length < 2) {
                        hWrap.hidden = true;
                        hEmpty.hidden = false;
                        return;
                    }
                    hWrap.hidden = false;
                    hEmpty.hidden = true;
                    hCanvas.setAttribute('aria-label', 'Line chart of your scores over time: '
                        + pts.map(function (p) { return p.score; }).join(', '));
                    const hLabels = pts.map(function (p) {
                        try {
                            const d = new Date(Number(p.ts) * 1000);
                            return d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' });
                        } catch (e) { return ''; }
                    });
                    hChart = new window.Chart(hCanvas.getContext('2d'), {
                        type: 'line',
                        data: {
                            labels: hLabels,
                            datasets: [{
                                label: 'Security score',
                                data: pts.map(function (p) { return Number(p.score); }),
                                borderColor: C.brand,
                                backgroundColor: fade(C.brand, 0.12),
                                fill: true,
                                tension: 0.25,
                                pointRadius: 3,
                                pointBackgroundColor: C.brand,
                            }],
                        },
                        options: {
                            responsive: true,
                            maintainAspectRatio: false,
                            animation: anim,
                            plugins: {
                                legend: { display: false },
                                tooltip: {
                                    callbacks: {
                                        label: function (ctx) { return 'Score ' + ctx.parsed.y + '/100'; },
                                    },
                                },
                            },
                            scales: {
                                x: { ticks: { color: C.muted, maxRotation: 0, autoSkip: true }, grid: { display: false } },
                                y: { min: 0, max: 100, ticks: { color: C.muted }, grid: { color: C.border } },
                            },
                        },
                    });
                    charts.push(hChart);
                };

                filter.addEventListener('change', drawHistory);
                drawHistory();
            }
        }

        threeBtn.addEventListener('click', async function () {
            if (chart3d) {
                try { chart3d.destroy(); } catch (e) { /* ignore */ }
                chart3d = null;
                stage.hidden = true;
                legend.hidden = true;
                threeBtn.textContent = 'View in 3D';
                return;
            }
            threeBtn.disabled = true;
            stage.hidden = false;
            try {
                if (!chart3dModule) chart3dModule = await import('./report-3d.js?v=' + Date.now());
                chart3d = chart3dModule.create3D(stage, data, {});
                if (chart3d) {
                    threeBtn.textContent = 'Hide 3D';
                    legend.hidden = false;
                } else {
                    stage.hidden = true;
                    legend.hidden = true;
                    threeBtn.textContent = '3D unavailable';
                }
            } catch (e) {
                stage.hidden = true;
                threeBtn.textContent = '3D unavailable';
            }
            threeBtn.disabled = false;
        });

        return section;
    }

    window.HTReportCharts = { build: build, destroy: destroy };
})();
