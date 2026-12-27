import * as THREE from 'three';
import { OrbitControls } from './vendor/three/OrbitControls.js';

/**
 * "Decagon score halo" — an interactive 3D overview for a HackText report.
 * A glowing n-gon (a decagon for the normal 10-group scan) floats in space.
 * On every side sits a glowing ball whose size/height shows the points lost by
 * that findings group and whose colour shows its worst severity. Drag to orbit,
 * scroll/pinch to zoom, hover for details.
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

const NEON = {
    high: 0xff5d6c,
    medium: 0xffc857,
    low: 0x4fb6ff,
    info: 0x9aa7b8,
    ok: 0x4ade80,
    brand: 0x2dd4bf,
};

function textSprite(text, color, height, family) {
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

function glowTexture() {
    const c = document.createElement('canvas');
    c.width = 128;
    c.height = 128;
    const ctx = c.getContext('2d');
    const g = ctx.createRadialGradient(64, 64, 0, 64, 64, 64);
    g.addColorStop(0, 'rgba(255,255,255,1)');
    g.addColorStop(0.22, 'rgba(255,255,255,0.62)');
    g.addColorStop(0.55, 'rgba(255,255,255,0.16)');
    g.addColorStop(1, 'rgba(255,255,255,0)');
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, 128, 128);
    const tex = new THREE.CanvasTexture(c);
    tex.colorSpace = THREE.SRGBColorSpace;
    return tex;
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

export function create3D(container, data, opts) {
    if (!container || !data || !Array.isArray(data.groups)) return null;
    container.replaceChildren();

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
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.15;

    const canvas = renderer.domElement;
    canvas.className = 'chart3d-canvas';
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', 'Interactive 3D decagon score ring: points lost by findings category — '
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
    scene.fog = new THREE.FogExp2(0x040a12, 0.022);

    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 300);
    camera.position.set(0, 7.6, 15.6);

    scene.add(new THREE.HemisphereLight(0x88ccff, 0x06121a, 2.0));
    const dir = new THREE.DirectionalLight(0xffffff, 2.3);
    dir.position.set(6, 14, 8);
    scene.add(dir);

    /* -------------------- starfield -------------------- */
    const starCount = 650;
    const starPos = new Float32Array(starCount * 3);
    for (let i = 0; i < starCount; i++) {
        const r = 16 + Math.random() * 30;
        const th = Math.random() * Math.PI * 2;
        const ph = Math.acos(2 * Math.random() - 1);
        starPos[i * 3] = r * Math.sin(ph) * Math.cos(th);
        starPos[i * 3 + 1] = r * Math.cos(ph) * 0.75;
        starPos[i * 3 + 2] = r * Math.sin(ph) * Math.sin(th);
    }
    const starGeo = new THREE.BufferGeometry();
    starGeo.setAttribute('position', new THREE.BufferAttribute(starPos, 3));
    const stars = new THREE.Points(starGeo, new THREE.PointsMaterial({
        color: 0x9ccfff, size: 0.14, transparent: true, opacity: 0.8,
        depthWrite: false, blending: THREE.AdditiveBlending,
    }));
    scene.add(stars);

    const glow = glowTexture();

    /* -------------------- the decagon ring -------------------- */
    const rows = data.groups.map(function (g) {
        const info = pointsOf(g);
        return { title: String(g.title || ''), lost: info.lost, worst: info.worst };
    });
    const maxLost = Math.max.apply(null, rows.map(function (r) { return r.lost; }).concat([15]));

    const R = 5.6;
    const RING_Y = 1.7;
    const n = Math.max(rows.length, 3);

    const ringGroup = new THREE.Group();
    scene.add(ringGroup);

    const verts = [];
    for (let i = 0; i < n; i++) {
        const a = (i / n) * Math.PI * 2;
        verts.push(new THREE.Vector3(Math.cos(a) * R, RING_Y, Math.sin(a) * R));
    }

    /* edges: glowing tubes */
    const edgeMat = new THREE.MeshBasicMaterial({ color: NEON.brand, transparent: true, opacity: 0.72 });
    for (let i = 0; i < n; i++) {
        const a = verts[i];
        const b = verts[(i + 1) % n];
        const len = a.distanceTo(b);
        const edge = new THREE.Mesh(new THREE.CylinderGeometry(0.035, 0.035, len, 6), edgeMat);
        edge.position.copy(a).add(b).multiplyScalar(0.5);
        edge.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), b.clone().sub(a).normalize());
        ringGroup.add(edge);
    }

    /* vertex studs */
    const studGeo = new THREE.OctahedronGeometry(0.12);
    const studMat = new THREE.MeshStandardMaterial({ color: NEON.brand, emissive: NEON.brand, emissiveIntensity: 0.8, roughness: 0.2, metalness: 0.4 });
    verts.forEach(function (v) {
        const stud = new THREE.Mesh(studGeo, studMat);
        stud.position.copy(v);
        ringGroup.add(stud);
    });

    /* faint inner decagon for depth */
    const innerPts = verts.map(function (v) { return new THREE.Vector3(v.x * 0.74, RING_Y, v.z * 0.74); });
    ringGroup.add(new THREE.LineLoop(
        new THREE.BufferGeometry().setFromPoints(innerPts),
        new THREE.LineBasicMaterial({ color: NEON.brand, transparent: true, opacity: 0.16 })
    ));

    /* -------------------- score balls on each side -------------------- */
    const balls = [];
    const haloSprites = [];
    const beams = [];
    const ballBaseYs = [];
    const labelSprites = [];

    rows.forEach(function (row, i) {
        const a = verts[i % n];
        const b = verts[(i + 1) % n];
        const mid = a.clone().add(b).multiplyScalar(0.5);
        const outward = new THREE.Vector3(mid.x, 0, mid.z).normalize();
        const sx = mid.x + outward.x * 0.55;
        const sz = mid.z + outward.z * 0.55;
        const baseY = RING_Y + 0.45 + (row.lost / maxLost) * 3.2;

        const color = row.lost === 0 ? NEON.ok
            : row.worst === 'high' ? NEON.high
            : row.worst === 'medium' ? NEON.medium
            : row.worst === 'low' ? NEON.low : NEON.info;
        const rad = 0.27 + (row.lost / maxLost) * 0.3;

        const ball = new THREE.Mesh(
            new THREE.SphereGeometry(rad, 24, 18),
            new THREE.MeshStandardMaterial({
                color: color, emissive: color, emissiveIntensity: 0.65,
                roughness: 0.25, metalness: 0.35,
            })
        );
        ball.position.set(sx, baseY, sz);
        ball.userData = { title: row.title, lost: row.lost };
        ringGroup.add(ball);
        balls.push(ball);
        ballBaseYs.push(baseY);

        const halo = new THREE.Sprite(new THREE.SpriteMaterial({
            map: glow, color: color, transparent: true, depthWrite: false, blending: THREE.AdditiveBlending,
        }));
        halo.position.copy(ball.position);
        halo.scale.set(rad * 5.6, rad * 5.6, 1);
        ringGroup.add(halo);
        haloSprites.push(halo);

        /* glowing stalk from the side of the decagon up to the ball */
        const lineGeo = new THREE.BufferGeometry().setFromPoints([
            new THREE.Vector3(mid.x, RING_Y, mid.z),
            ball.position.clone(),
        ]);
        const beam = new THREE.Line(lineGeo, new THREE.LineBasicMaterial({
            color: color, transparent: true, opacity: 0.35, depthWrite: false, blending: THREE.AdditiveBlending,
        }));
        ringGroup.add(beam);
        beams.push(beam);

        const label = textSprite((SHORT[row.title] || row.title) + ' · ' + row.lost, '#d9f4ff', 0.32, family);
        const lx = sx + outward.x * 0.8;
        const lz = sz + outward.z * 0.8;
        const labelOffset = rad + 0.42;
        label.position.set(lx, baseY + labelOffset, lz);
        ringGroup.add(label);
        labelSprites.push({ sprite: label, x: lx, z: lz, offset: labelOffset });
    });

    /* -------------------- score gem in the middle -------------------- */
    const GEM_Y = 2.7;
    const gemGroup = new THREE.Group();
    gemGroup.position.y = GEM_Y;
    scene.add(gemGroup);

    const gemHalo = new THREE.Sprite(new THREE.SpriteMaterial({
        map: glow, color: NEON.brand, transparent: true, depthWrite: false, blending: THREE.AdditiveBlending,
    }));
    gemHalo.scale.set(5.0, 5.0, 1);
    gemGroup.add(gemHalo);

    const gemGeo = new THREE.OctahedronGeometry(0.8, 0);
    const gem = new THREE.Mesh(gemGeo, new THREE.MeshStandardMaterial({
        color: 0x0a5c56, emissive: NEON.brand, emissiveIntensity: 0.75,
        roughness: 0.25, metalness: 0.4, flatShading: true,
    }));
    gemGroup.add(gem);
    gem.add(new THREE.LineSegments(
        new THREE.EdgesGeometry(gemGeo),
        new THREE.LineBasicMaterial({ color: 0xc4fff7, transparent: true, opacity: 0.5 })
    ));
    gemGroup.add(new THREE.PointLight(NEON.brand, 18, 18));

    const scoreLabel = textSprite(data.score + ' / 100 · grade ' + data.grade, '#eaffff', 0.56, family);
    scoreLabel.position.set(0, 1.75, 0);
    gemGroup.add(scoreLabel);

    /* -------------------- controls -------------------- */
    const controls = new OrbitControls(camera, canvas);
    controls.target.set(0, 2.4, 0);
    controls.enableDamping = true;
    controls.dampingFactor = 0.08;
    controls.minDistance = 9;
    controls.maxDistance = 36;
    controls.maxPolarAngle = Math.PI * 0.49;
    controls.enablePan = false;
    const noMotion = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
    controls.autoRotate = !noMotion;
    controls.autoRotateSpeed = 0.7;
    controls.addEventListener('start', function () { controls.autoRotate = false; });
    controls.update();

    /* -------------------- hover tooltip -------------------- */
    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();
    let hovered = null;

    function onPointerMove(ev) {
        const rect = canvas.getBoundingClientRect();
        if (!rect.width || !rect.height) return;
        pointer.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
        pointer.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;
        raycaster.setFromCamera(pointer, camera);
        const hits = raycaster.intersectObjects(balls, false);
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

    /* -------------------- resize -------------------- */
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

    /* -------------------- render loop -------------------- */
    const clock = new THREE.Clock();
    let raf = 0;
    let dead = false;

    function tick() {
        if (dead) return;
        raf = requestAnimationFrame(tick);
        const t = clock.getElapsedTime();

        if (!noMotion) {
            gem.rotation.y = t * 0.4;
            gem.rotation.x = Math.sin(t * 0.5) * 0.18;
            gemGroup.position.y = GEM_Y + Math.sin(t * 1.3) * 0.08;
            gemGroup.scale.setScalar(1 + Math.sin(t * 1.8) * 0.03);
            ringGroup.rotation.y = t * 0.035;
            stars.rotation.y = t * 0.006;
            balls.forEach(function (ball, i) {
                ball.position.y = ballBaseYs[i] + Math.sin(t * 1.4 + i * 0.9) * 0.07;
                haloSprites[i].position.copy(ball.position);
                if (labelSprites[i]) {
                    labelSprites[i].sprite.position.set(labelSprites[i].x, ball.position.y + labelSprites[i].offset, labelSprites[i].z);
                }
            });
            beams.forEach(function (beam, i) {
                beam.material.opacity = 0.25 + 0.15 * Math.sin(t * 1.6 + i * 0.8);
            });
        }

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
