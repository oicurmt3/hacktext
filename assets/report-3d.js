import * as THREE from 'three';
import { OrbitControls } from './vendor/three/OrbitControls.js';

/**
 * Pentagonal bipyramid score lantern — an interactive 3D overview for a HackText report.
 * A pentagonal bipyramid (two five-sided pyramids sharing a pentagonal equator,
 * 10 triangular faces) carries one glowing ball on every face. Ball size shows
 * that group's points lost (its score weight); colour runs green → amber → red
 * with the same weight. Drag to orbit, scroll/pinch to zoom, hover for details.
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
    brand: 0x2dd4bf,
    ok: 0x4ade80,
    high: 0xff5d6c,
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
    (group.findings || []).forEach(function (f) {
        lost += WEIGHT[f.severity] || 0;
    });
    return lost;
}

/** Green (no weight) → yellow → red (heaviest weight). */
function weightHue(t) {
    return 140 - 140 * Math.min(1, Math.max(0, t));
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
    renderer.toneMappingExposure = 1.0;

    const canvas = renderer.domElement;
    canvas.className = 'chart3d-canvas';
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', 'Interactive 3D pentagonal bipyramid: points lost by findings category — '
        + data.groups.map(function (g) { return (g.title || '') + ' ' + pointsOf(g); }).join(', '));
    container.append(canvas);

    const tooltip = document.createElement('div');
    tooltip.className = 'chart3d-tooltip';
    tooltip.hidden = true;
    container.append(tooltip);

    const hint = document.createElement('p');
    hint.className = 'hint chart3d-hint';
    hint.textContent = 'Drag to rotate · scroll or pinch to zoom · ball colour = points lost (green → red)';
    container.append(hint);

    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0x040a12, 0.022);

    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 300);
    camera.position.set(0, 8.0, 16.0);

    scene.add(new THREE.HemisphereLight(0x88ccff, 0x06121a, 1.1));
    const dir = new THREE.DirectionalLight(0xffffff, 2.0);
    dir.position.set(6, 14, 8);
    scene.add(dir);

    /* tiny procedural environment so the painted metal faces catch light */
    const envCanvas = document.createElement('canvas');
    envCanvas.width = 64;
    envCanvas.height = 32;
    const ectx = envCanvas.getContext('2d');
    const eg = ectx.createLinearGradient(0, 0, 0, 32);
    eg.addColorStop(0, '#7fb0c4');
    eg.addColorStop(0.45, '#22384a');
    eg.addColorStop(1, '#0a1118');
    ectx.fillStyle = eg;
    ectx.fillRect(0, 0, 64, 32);
    const egr = ectx.createRadialGradient(48, 10, 0, 48, 10, 12);
    egr.addColorStop(0, 'rgba(255,255,255,0.95)');
    egr.addColorStop(1, 'rgba(255,255,255,0)');
    ectx.fillStyle = egr;
    ectx.fillRect(0, 0, 64, 32);
    const env = new THREE.CanvasTexture(envCanvas);
    env.mapping = THREE.EquirectangularReflectionMapping;
    env.colorSpace = THREE.SRGBColorSpace;
    scene.environment = env;
    scene.environmentIntensity = 0.55;

    /* -------------------- starfield -------------------- */
    const starCount = 650;
    const starPos = new Float32Array(starCount * 3);
    for (let i = 0; i < starCount; i++) {
        // keep stars well beyond the camera orbit so none becomes a giant point sprite
        const r = 28 + Math.random() * 24;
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

    /* -------------------- the pentagonal bipyramid -------------------- */
    const rows = data.groups.map(function (g) {
        return { title: String(g.title || ''), lost: pointsOf(g) };
    });
    const maxLost = Math.max.apply(null, rows.map(function (r) { return r.lost; }).concat([1]));
    // 10 groups → 5 equator sides → a pentagonal bipyramid with 10 triangular faces.
    const k = Math.max(3, Math.ceil(rows.length / 2));

    const R = 4.3;
    const H = 3.7;
    const CENTER_Y = 3.0;
    const TOP_Y = CENTER_Y + H;
    const BOTTOM_Y = CENTER_Y - H;

    const prism = new THREE.Group();
    scene.add(prism);

    const equator = [];
    for (let i = 0; i < k; i++) {
        const a = (i / k) * Math.PI * 2;
        equator.push(new THREE.Vector3(R * Math.sin(a), CENTER_Y, R * Math.cos(a)));
    }
    const topApex = new THREE.Vector3(0, TOP_Y, 0);
    const bottomApex = new THREE.Vector3(0, BOTTOM_Y, 0);

    /* opaque powder-coated metal faces: every triangular side is painted its group's score colour */
    function faceColor(lost) {
        return new THREE.Color().setHSL(weightHue(Math.min(1, lost / maxLost)) / 360, 0.84, 0.47);
    }
    function addFace(a, b, c, color) {
        const geo = new THREE.BufferGeometry();
        geo.setAttribute('position', new THREE.Float32BufferAttribute([a.x, a.y, a.z, b.x, b.y, b.z, c.x, c.y, c.z], 3));
        geo.computeVertexNormals();
        const mat = new THREE.MeshPhysicalMaterial({
            color: color, roughness: 0.42, metalness: 0.38,
            clearcoat: 0.45, clearcoatRoughness: 0.35, flatShading: true,
        });
        const mesh = new THREE.Mesh(geo, mat);
        prism.add(mesh);
        return mesh;
    }
    for (let i = 0; i < k; i++) {
        const a = equator[i];
        const b = equator[(i + 1) % k];
        const upperRow = rows[i];
        const lowerRow = rows[i + k];
        addFace(a, b, topApex, upperRow ? faceColor(upperRow.lost) : new THREE.Color(0x233844));
        addFace(a, b, bottomApex, lowerRow ? faceColor(lowerRow.lost) : new THREE.Color(0x233844));
    }

    /* glowing bipyramid edges (tubes) + vertex studs */
    const edgeMat = new THREE.MeshBasicMaterial({ color: NEON.brand, transparent: true, opacity: 0.72 });
    const sideMat = new THREE.MeshBasicMaterial({ color: NEON.brand, transparent: true, opacity: 0.32 });
    function tube(a, b, radius, mat) {
        const len = a.distanceTo(b);
        const mesh = new THREE.Mesh(new THREE.CylinderGeometry(radius, radius, len, 6), mat);
        mesh.position.copy(a).add(b).multiplyScalar(0.5);
        mesh.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), b.clone().sub(a).normalize());
        prism.add(mesh);
    }
    for (let i = 0; i < k; i++) {
        tube(equator[i], equator[(i + 1) % k], 0.04, edgeMat);
        tube(equator[i], topApex, 0.04, edgeMat);
        tube(equator[i], bottomApex, 0.035, sideMat);
    }
    const studGeo = new THREE.OctahedronGeometry(0.11);
    const studMat = new THREE.MeshStandardMaterial({ color: NEON.brand, emissive: NEON.brand, emissiveIntensity: 0.8, roughness: 0.2, metalness: 0.4 });
    equator.concat([topApex, bottomApex]).forEach(function (v) {
        const stud = new THREE.Mesh(studGeo, studMat);
        stud.position.copy(v);
        prism.add(stud);
    });

    /* -------------------- balls on every face (colour = score weight) -------------------- */
    const balls = [];
    const haloSprites = [];
    const beams = [];
    const ballBaseYs = [];
    const labelSprites = [];
    const shapeCentre = new THREE.Vector3(0, CENTER_Y, 0);

    rows.forEach(function (row, i) {
        const upper = i < k;
        const fi = upper ? i : i - k;
        const a = equator[fi];
        const b = equator[(fi + 1) % k];
        const apex = upper ? topApex : bottomApex;
        const centroid = new THREE.Vector3().add(a).add(b).add(apex).multiplyScalar(1 / 3);
        const normal = new THREE.Vector3().subVectors(b, a).cross(new THREE.Vector3().subVectors(apex, a)).normalize();
        if (normal.dot(centroid.clone().sub(shapeCentre)) < 0) normal.negate();

        const t = Math.min(1, row.lost / maxLost);
        const hue = weightHue(t) / 360;
        const color = new THREE.Color().setHSL(hue, 0.82, 0.58);
        const rad = 0.25 + t * 0.3;
        const ballPos = centroid.clone().add(normal.clone().multiplyScalar(0.55));

        const ball = new THREE.Mesh(
            new THREE.SphereGeometry(rad, 24, 18),
            new THREE.MeshStandardMaterial({
                color: color, emissive: color, emissiveIntensity: 0.6,
                roughness: 0.25, metalness: 0.35,
            })
        );
        ball.position.copy(ballPos);
        ball.userData = { title: row.title, lost: row.lost };
        prism.add(ball);
        balls.push(ball);
        ballBaseYs.push(ballPos.y);

        const halo = new THREE.Sprite(new THREE.SpriteMaterial({
            map: glow, color: color, transparent: true, depthWrite: false, blending: THREE.AdditiveBlending,
        }));
        halo.position.copy(ballPos);
        halo.scale.set(rad * 5.6, rad * 5.6, 1);
        prism.add(halo);
        haloSprites.push(halo);

        /* short beam from the face out to the ball */
        const beam = new THREE.Line(
            new THREE.BufferGeometry().setFromPoints([centroid.clone(), ballPos.clone()]),
            new THREE.LineBasicMaterial({ color: color, transparent: true, opacity: 0.4, depthWrite: false, blending: THREE.AdditiveBlending })
        );
        prism.add(beam);
        beams.push(beam);

        /* name · points label above the ball */
        const label = textSprite((SHORT[row.title] || row.title) + ' · ' + row.lost, '#d9f4ff', 0.32, family);
        const labelOffset = rad + 0.42;
        label.position.set(ballPos.x, ballPos.y + labelOffset, ballPos.z);
        prism.add(label);
        labelSprites.push({ sprite: label, x: ballPos.x, z: ballPos.z, offset: labelOffset });
    });

    /* -------------------- score gem inside the prism -------------------- */
    const gemGroup = new THREE.Group();
    gemGroup.position.y = CENTER_Y;
    prism.add(gemGroup);

    const gemHalo = new THREE.Sprite(new THREE.SpriteMaterial({
        map: glow, color: NEON.brand, transparent: true, depthWrite: false, blending: THREE.AdditiveBlending,
    }));
    gemHalo.scale.set(4.4, 4.4, 1);
    gemGroup.add(gemHalo);

    const gemGeo = new THREE.OctahedronGeometry(0.72, 0);
    const gem = new THREE.Mesh(gemGeo, new THREE.MeshStandardMaterial({
        color: 0x0a5c56, emissive: NEON.brand, emissiveIntensity: 0.75,
        roughness: 0.25, metalness: 0.4, flatShading: true,
    }));
    gemGroup.add(gem);
    gem.add(new THREE.LineSegments(
        new THREE.EdgesGeometry(gemGeo),
        new THREE.LineBasicMaterial({ color: 0xc4fff7, transparent: true, opacity: 0.5 })
    ));
    gemGroup.add(new THREE.PointLight(NEON.brand, 16, 16));

    const scoreLabel = textSprite(data.score + ' / 100 · grade ' + data.grade, '#eaffff', 0.56, family);
    scoreLabel.position.set(0, TOP_Y + 0.85, 0);
    prism.add(scoreLabel);

    /* -------------------- controls -------------------- */
    const controls = new OrbitControls(camera, canvas);
    controls.target.set(0, CENTER_Y, 0);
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
            gemGroup.position.y = CENTER_Y + Math.sin(t * 1.3) * 0.08;
            prism.rotation.y = t * 0.035;
            stars.rotation.y = t * 0.006;
            balls.forEach(function (ball, i) {
                ball.position.y = ballBaseYs[i] + Math.sin(t * 1.4 + i * 0.9) * 0.06;
                haloSprites[i].position.copy(ball.position);
                if (labelSprites[i]) {
                    labelSprites[i].sprite.position.set(labelSprites[i].x, ball.position.y + labelSprites[i].offset, labelSprites[i].z);
                }
            });
            beams.forEach(function (beam, i) {
                beam.material.opacity = 0.28 + 0.16 * Math.sin(t * 1.6 + i * 0.8);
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
            try { env.dispose(); } catch (e) { /* ignore */ }
            try { renderer.forceContextLoss(); } catch (e) { /* ignore */ }
            container.replaceChildren();
        },
    };
}
