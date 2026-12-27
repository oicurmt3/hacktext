import * as THREE from 'three';
import { OrbitControls } from './vendor/three/OrbitControls.js';

/**
 * Interactive 3D "risk terrain" for a HackText report.
 * One tower per findings group (height = points lost), orbit to rotate,
 * scroll/pinch to zoom, hover for a tooltip. Loaded on demand by report-charts.js.
 */

const WEIGHT = { high: 15, medium: 8, low: 3, info: 1 };
const SHORT = {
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

function cssVar(name, fallback) {
    try {
        const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
        return v || fallback;
    } catch (e) {
        return fallback;
    }
}

function textSprite(THREE, text, color, height, family) {
    const fontPx = 40;
    const pad = 16;
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d');
    const fontStr = '600 ' + fontPx + 'px ' + (family || 'sans-serif');
    ctx.font = fontStr;
    const w = Math.ceil(ctx.measureText(text).width) + pad * 2;
    const h = fontPx + pad * 2;
    canvas.width = w;
    canvas.height = h;
    const c2 = canvas.getContext('2d');
    c2.font = fontStr;
    c2.textBaseline = 'middle';
    c2.fillStyle = color;
    c2.fillText(text, pad, h / 2);

    const tex = new THREE.CanvasTexture(canvas);
    tex.colorSpace = THREE.SRGBColorSpace;
    tex.minFilter = THREE.LinearFilter;
    const mat = new THREE.SpriteMaterial({ map: tex, transparent: true, depthTest: false, depthWrite: false });
    const sprite = new THREE.Sprite(mat);
    sprite.scale.set(height * (w / h), height, 1);
    sprite.renderOrder = 10;
    return sprite;
}

export function create3D(container, data, opts) {
    if (!container || !data || !Array.isArray(data.groups)) return null;
    container.replaceChildren();

    const C = {
        text: cssVar('--text', '#1f2328'),
        muted: cssVar('--muted', '#59636e'),
        border: cssVar('--border', '#d6dbe0'),
        brand: cssVar('--brand', '#0f766e'),
        high: cssVar('--high', '#b42318'),
        medium: cssVar('--medium', '#9a6700'),
        low: cssVar('--low', '#0b5394'),
        info: cssVar('--info', '#59636e'),
        ok: cssVar('--ok', '#1a7f37'),
        surface2: cssVar('--surface-2', '#eef1f4'),
    };
    const family = getComputedStyle(document.body).fontFamily || 'sans-serif';

    let renderer;
    try {
        renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    } catch (e) {
        const err = document.createElement('p');
        err.className = 'hint';
        err.textContent = 'This browser cannot show the 3D view (WebGL unavailable). Use the charts above.';
        container.append(err);
        return null;
    }

    const width = container.clientWidth || 800;
    const height = container.clientHeight || 460;
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(width, height, false);
    renderer.setClearColor(0x000000, 0);

    const canvas = renderer.domElement;
    canvas.className = 'chart3d-canvas';
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', 'Interactive 3D chart of points lost by findings category: '
        + data.groups.map(function (g) { return (g.title || '') + ' ' + pointsOf(g).lost; }).join(', '));
    container.append(canvas);

    const tooltip = document.createElement('div');
    tooltip.className = 'chart3d-tooltip';
    tooltip.hidden = true;
    container.append(tooltip);

    const hint = document.createElement('p');
    hint.className = 'hint chart3d-hint';
    hint.textContent = 'Drag to rotate · scroll or pinch to zoom';
    container.append(hint);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(40, width / height, 0.1, 200);
    camera.position.set(0, 9.5, 15.5);

    scene.add(new THREE.HemisphereLight(0xffffff, 0x334155, 1.6));
    const dir = new THREE.DirectionalLight(0xffffff, 2.2);
    dir.position.set(7, 14, 9);
    scene.add(dir);

    const rows = data.groups.map(function (g) {
        const info = pointsOf(g);
        return {
            title: String(g.title || ''),
            label: SHORT[g.title] || String(g.title || ''),
            lost: info.lost,
            worst: info.worst,
        };
    });

    const maxLost = Math.max.apply(null, rows.map(function (r) { return r.lost; }).concat([15]));
    const R = 4.4;

    /* floor */
    const floorMat = new THREE.MeshStandardMaterial({ color: new THREE.Color(C.surface2), roughness: 0.95, metalness: 0 });
    const floor = new THREE.Mesh(new THREE.CylinderGeometry(R + 1.3, R + 1.3, 0.2, 64), floorMat);
    floor.position.y = -0.1;
    scene.add(floor);

    /* centre marker + score label */
    const centreMat = new THREE.MeshStandardMaterial({ color: new THREE.Color(C.brand), roughness: 0.35, metalness: 0.25, emissive: new THREE.Color(C.brand), emissiveIntensity: 0.25 });
    const centre = new THREE.Mesh(new THREE.CylinderGeometry(0.5, 0.62, 0.9, 24), centreMat);
    centre.position.y = 0.45;
    scene.add(centre);
    const scoreLabel = textSprite(THREE, data.score + ' / 100 · grade ' + data.grade, C.text, 0.52, family);
    scoreLabel.position.set(0, 2.05, 0);
    scene.add(scoreLabel);

    /* towers + labels */
    const bars = [];
    const n = Math.max(rows.length, 1);
    rows.forEach(function (row, i) {
        const angle = (i / n) * Math.PI * 2;
        const x = Math.cos(angle) * R;
        const z = Math.sin(angle) * R;
        const h = 0.35 + (row.lost / maxLost) * 4.8;
        const geo = new THREE.CylinderGeometry(0.3, 0.45, h, 28);
        geo.translate(0, h / 2, 0);
        let color = C.ok;
        if (row.lost > 0) {
            color = row.worst === 'high' ? C.high : row.worst === 'medium' ? C.medium : row.worst === 'low' ? C.low : C.info;
        }
        const mat = new THREE.MeshStandardMaterial({ color: new THREE.Color(color), roughness: 0.45, metalness: 0.1 });
        const mesh = new THREE.Mesh(geo, mat);
        mesh.position.set(x, 0, z);
        mesh.userData = { title: row.title, lost: row.lost };
        scene.add(mesh);
        bars.push(mesh);

    });

    /* controls */
    const controls = new OrbitControls(camera, canvas);
    controls.target.set(0, 1.9, 0);
    controls.enableDamping = true;
    controls.dampingFactor = 0.08;
    controls.minDistance = 7;
    controls.maxDistance = 32;
    controls.maxPolarAngle = Math.PI * 0.49;
    controls.enablePan = false;
    const noMotion = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
    controls.autoRotate = !noMotion;
    controls.autoRotateSpeed = 0.8;
    controls.addEventListener('start', function () { controls.autoRotate = false; });
    controls.update();

    /* hover tooltip */
    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();
    let hovered = null;

    function onPointerMove(ev) {
        const rect = canvas.getBoundingClientRect();
        if (!rect.width || !rect.height) return;
        pointer.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
        pointer.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;
        raycaster.setFromCamera(pointer, camera);
        const hits = raycaster.intersectObjects(bars, false);
        if (hits.length) {
            const b = hits[0].object;
            tooltip.hidden = false;
            tooltip.textContent = b.userData.title + ' — ' + b.userData.lost + ' points lost';
            tooltip.style.left = (ev.clientX - rect.left + 14) + 'px';
            tooltip.style.top = (ev.clientY - rect.top + 14) + 'px';
            canvas.style.cursor = 'pointer';
            hovered = b;
        } else if (hovered) {
            hovered = null;
            tooltip.hidden = true;
            canvas.style.cursor = 'grab';
        }
    }

    function hideTip() {
        hovered = null;
        tooltip.hidden = true;
    }

    canvas.addEventListener('pointermove', onPointerMove);
    canvas.addEventListener('pointerleave', hideTip);

    /* resize */
    function resize() {
        const w = container.clientWidth;
        const h = container.clientHeight;
        if (!w || !h) return;
        renderer.setSize(w, h, false);
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
    }
    window.addEventListener('resize', resize);
    let ro = null;
    if (window.ResizeObserver) {
        ro = new ResizeObserver(resize);
        ro.observe(container);
    }

    /* render loop */
    let raf = 0;
    let dead = false;
    function tick() {
        if (dead) return;
        raf = requestAnimationFrame(tick);
        controls.update();
        renderer.render(scene, camera);
    }
    tick();

    return {
        destroy: function () {
            dead = true;
            cancelAnimationFrame(raf);
            window.removeEventListener('resize', resize);
            if (ro) ro.disconnect();
            canvas.removeEventListener('pointermove', onPointerMove);
            canvas.removeEventListener('pointerleave', hideTip);
            controls.dispose();
            scene.traverse(function (obj) {
                if (obj.geometry) obj.geometry.dispose();
                if (obj.material) {
                    const mats = Array.isArray(obj.material) ? obj.material : [obj.material];
                    mats.forEach(function (m) {
                        if (m.map) m.map.dispose();
                        m.dispose();
                    });
                }
            });
            renderer.dispose();
            try { renderer.forceContextLoss(); } catch (e) { /* ignore */ }
            container.replaceChildren();
        },
    };
}

function pointsOf(group) {
    let lost = 0;
    let worst = null;
    const rank = { info: 0, low: 1, medium: 2, high: 3 };
    (group.findings || []).forEach(function (f) {
        const w = WEIGHT[f.severity] || 0;
        lost += w;
        if (w > 0 && (worst === null || (rank[f.severity] || 0) > (rank[worst] || 0))) {
            worst = f.severity;
        }
    });
    return { lost: lost, worst: worst };
}
