{
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
const D = JSON.parse($('#data').textContent), calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
const NS = 'http://www.w3.org/2000/svg', TAU = Math.PI * 2;
document.documentElement.classList.add('js');
const el = (n, a, p) => { const e = document.createElementNS(NS, n); for (const k in a) e.setAttribute(k, a[k]); p?.append(e); return e; };

/* the logo's ring, six times: [radius, number of dashes] from the outside in */
const R = [[470, 17], [402, 15], [334, 12], [266, 10], [198, 7], [130, 5]], W = 26;
function rings(svg, dim) {
  return R.map(([r, n], i) => {
    const step = TAU / n, gap = (W + 26) / r;                       // round caps eat one stroke width of the gap
    const c = el('circle', { class: 'ring', cx: 500, cy: 500, r, 'stroke-width': W, stroke: dim, 'stroke-dasharray': `${(step - gap) * r} ${gap * r}` }, svg);
    return { c, r, step, gap, rot: i * 0.7, v: (i % 2 ? -1 : 1) * (0.03 + i * 0.008), to: null,
      put() { this.c.setAttribute('transform', `rotate(${this.rot * 360 / TAU} 500 500)`); } };
  });
}
/* turn a ring so that a gap (or the middle of a dash) lies at angle a, by the shortest way */
function aim(k, a, open) {
  const local = open ? k.step - k.gap / 2 : (k.step - k.gap) / 2;
  let d = (a - local - k.rot) % k.step; if (d > k.step / 2) d -= k.step; if (d < -k.step / 2) d += k.step;
  k.to = k.rot + d;
}

/* hero: a request flies at the rings; the ones it passes turn a gap towards it, like a lock. A shot has one or more steps
   (first hit, second hit, ban), a step one or more requests. The last shot is a wave: every request finds its own way. */
const S = $('#stage'), DIM = '#383838', LIT = '#f2f2f2', MINT = '#6ee7b7', A = [3.5, 2.75, 3.3, 2.95, 3.75, 3.1, 2.85, 0];
const WAVE = [1, 0, 2, 6, 0, 3, 5, 0, 1, 4, 0, 2, 5, 6, 3, 0, 1, 4, 2, 0, 3, 5, 0, 6, 1, 4, 0, 2, 3, 0, 5, 1, 6, 0];
const rs = rings(S, DIM), fx = el('g', {}, S), core = el('circle', { cx: 500, cy: 500, r: 52, fill: LIT }, S);
core.style.transition = 'fill .4s';
rs.forEach((k) => k.put());
const out = $('#out'), btns = $$('.picks button'), chk = $$('.chk li'), chkBox = $('.chk');
let shot = null, seen = true, auto = true, next = 1, balls = [], waves = [];
const P = (a, r) => [500 + Math.cos(a) * r, 500 + Math.sin(a) * r], ease = (x) => x * x * (3 - 2 * x);
function say(s, code = s.code) {
  if (s.q) $('.req', out).textContent = s.q;
  $('.code', out).textContent = code; $('strong', out).textContent = s.t + '.'; $('.res span', out).textContent = s.d; out.classList.toggle('ok', code === '200');
}
const fade = (v) => { for (const x of [$('.code', out), $('.res', out)]) { x.style.transition = `opacity ${v ? .3 : .15}s`; x.style.opacity = v; } };
function checks(hit, passed) { chk.forEach((x, i) => { x.classList.toggle('pass', i < Math.min(hit, passed)); x.classList.toggle('stop', i === hit && passed >= hit); }); chkBox.classList.toggle('all', hit === 6 && passed >= 6); }
function flash(k) { k.c.setAttribute('stroke', LIT); k.lit = .22; }
function pulse(x, y, r, big, col) { waves.push({ c: el('circle', { cx: x, cy: y, r, fill: 'none', stroke: col, 'stroke-width': big ? 8 : 5, opacity: .8 }, fx), r, grow: big ? 130 : 60, q: 0 }); }
function ball(hit, a, wait, small) {
  const g = el('g', { opacity: 0 }, fx);
  return { hit, a, wait, small, r: 640, n: 0, path: [], stop: hit < 6 ? R[hit][0] + W / 2 + (small ? 12 : 17) : 0, g,
    trail: el('polyline', { fill: 'none', stroke: LIT, 'stroke-width': small ? 7 : 10, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', opacity: .35 }, g), dot: el('circle', { r: small ? 11 : 17, fill: LIT }, g) };
}
/* where ring j lets a request through (or stops it) that arrives at angle a: the nearest gap (or dash) */
function spot(j, a, open) {
  const k = rs[j], local = open ? k.step - k.gap / 2 : (k.step - k.gap) / 2;
  let d = (k.rot + local - a) % k.step; if (d > k.step / 2) d -= k.step; if (d < -k.step / 2) d += k.step;
  return a + d;
}
/* of a few random directions the one with the straightest way in */
function way(hit) {
  let best = 1e9, pick = 0;
  for (let i = 0; i < 24; i++) { const s = Math.random() * TAU; let a = s, sum = 0; for (let j = 0; j <= Math.min(hit, 5); j++) { const b = spot(j, a, j < hit); sum += Math.abs(b - a) * R[j][0]; a = b; } if (sum < best) { best = sum; pick = s; } }
  return pick;
}
function clear() { fx.replaceChildren(); balls = []; waves = []; rs.forEach((k) => { k.c.setAttribute('stroke', DIM); k.lit = 0; }); core.setAttribute('fill', LIT); }
function fire(i) {
  const s = D.shots[i];
  next = i; btns.forEach((b, j) => b.setAttribute('aria-pressed', i === j));
  const row = btns[i].parentElement; row.scrollTo({ left: btns[i].offsetLeft - row.clientWidth / 2 + btns[i].offsetWidth / 2, behavior: calm ? 'auto' : 'smooth' });
  clear(); checks(-1, 0); chk.forEach((x) => { $('b', x).textContent = ''; });
  shot = { s, a: A[i], i: -1, t: 0, stopped: 0, end: 0 };
  if (s.wave) {
    rs.forEach((k) => { k.to = null; });
    say(s.steps[0], '0'); fade(1); chk.forEach((x) => { $('b', x).textContent = '0'; });
    if (calm) { WAVE.forEach(count); shot.end = 1; } else { shot.left = WAVE.map((hit, j) => ({ hit, at: .3 + j * .15 })); shot.open = WAVE.length; }
  } else step();
}
function step() {
  const s = shot.s.steps[++shot.i], first = !shot.i;
  shot.landed = false; shot.t = 0;
  balls.forEach((b) => { b.gone = true; }); core.setAttribute('fill', LIT);
  rs.forEach((k, j) => { if (j <= s.hit) aim(k, shot.a, j < s.hit); else k.to = null; });
  checks(-1, 0);
  if (calm) { rs.forEach((k) => { if (k.to !== null) { k.rot = k.to; k.put(); } k.c.setAttribute('stroke', DIM); }); clear(); if (s.hit < 6) rs[s.hit].c.setAttribute('stroke', LIT); else core.setAttribute('fill', s.code === '200' ? MINT : LIT); say(s); checks(s.hit, 6); return; }
  $('.req', out).textContent = s.q; if (first) fade(0);
  for (let j = 0; j < (s.n || 1); j++) balls.push(ball(s.hit, shot.a, .42 + j * .26));
}
function count(hit) {
  if (hit < 6) { const b = $('b', chk[hit]); b.textContent = +b.textContent + 1; $('.code', out).textContent = ++shot.stopped; }
}
function land(b, x, y) {
  const s = shot.s.steps[shot.i], col = b.hit < 6 ? LIT : MINT;
  b.landed = true;
  if (b.hit < 6) flash(rs[b.hit]);
  if (b.small) { count(b.hit); b.gone = true; pulse(x, y, 10, false, col); if (b.hit === 6) core.setAttribute('fill', MINT); if (!--shot.open) shot.end = 1e-6; return; }
  const good = b.hit === 6 && s.code === '200';
  pulse(x, y, b.hit < 6 ? 20 : 60, b.hit < 6 || good, good ? MINT : LIT);
  if (b.hit === 6) { b.gone = true; if (good) core.setAttribute('fill', MINT); }
  if (!shot.landed) { shot.landed = true; shot.t = 0; say(s); fade(1); checks(b.hit, 6); }
}
function fly(b, dt) {
  if ((b.wait -= dt) > 0) return;
  b.g.setAttribute('opacity', b.o = b.gone ? Math.max(0, (b.o ?? 1) - dt * 4) : 1);
  if (b.landed) { b.path.splice(0, 1); b.trail.setAttribute('points', b.path.join(' ')); return; }
  b.r = Math.max(b.stop, b.r - (b.small ? 330 : 560) * dt);
  if (b.small) {                                                    // steer from gap to gap between two rings
    while (b.n < 6 && b.n < b.hit && b.r < R[b.n][0] - 14) { b.n++; b.from = b.a; }
    if (b.n < 6) { const top = b.n ? R[b.n - 1][0] - 14 : 640, end = R[b.n][0] + 30; b.from ??= b.a; b.a = b.from + (spot(b.n, b.from, b.n < b.hit) - b.from) * ease(Math.min(1, Math.max(0, (top - b.r) / (top - end)))); }
  } else {
    while (b.n < Math.min(6, b.hit) && b.r < R[b.n][0]) { rs[b.n].c.setAttribute('stroke', '#7c7c7c'); b.n++; if (!shot.landed) checks(-2, 0), chk.forEach((x, i) => x.classList.toggle('pass', i < b.n)); }
  }
  const [x, y] = P(b.a, b.r);
  b.dot.setAttribute('cx', x); b.dot.setAttribute('cy', y);
  b.path.push(`${x.toFixed(1)},${y.toFixed(1)}`); if (b.path.length > 11) b.path.shift();
  b.trail.setAttribute('points', b.path.join(' '));
  if (b.r <= b.stop) land(b, x, y);
}
let last = 0;
function frame(t) {
  const dt = Math.min(.05, (t - last) / 1000 || 0); last = t;
  if (seen && !document.hidden) {
    for (const k of rs) {
      if (k.to !== null) k.rot += (k.to - k.rot) * Math.min(1, dt * 9); else k.rot += k.v * dt; k.put();
      if (k.lit > 0 && (k.lit -= dt) <= 0 && shot?.s.wave) k.c.setAttribute('stroke', DIM);
    }
    if (shot) {
      shot.t += dt;
      if (shot.left) while (shot.left.length && shot.left[0].at < shot.t) { const { hit } = shot.left.shift(); balls.push(ball(hit, way(hit), 0, true)); }
      for (const b of balls) fly(b, dt);
      balls = balls.filter((b) => { if (b.o === 0) b.g.remove(); return b.o !== 0; });
      for (const w of waves) { w.q = Math.min(1, w.q + dt / .8); w.c.setAttribute('r', w.r + w.grow * (1 - (1 - w.q) ** 3)); w.c.setAttribute('opacity', .8 * (1 - w.q)); if (w.q === 1) w.c.remove(); }
      waves = waves.filter((w) => w.q < 1);
      if (shot.landed && balls.every((b) => b.landed)) {
        const more = shot.i < shot.s.steps.length - 1;
        if (shot.t > 2.6 && more) { rs.forEach((k) => k.c.setAttribute('stroke', DIM)); step(); }
        else if (!more && shot.t > 1.8) { const h = shot.s.steps[shot.i].hit; rs.forEach((k, j) => { if (j !== h) { k.to = null; k.c.setAttribute('stroke', DIM); } }); if (auto && shot.t > 4.6) fire((next + 1) % D.shots.length); }
      }
      if (shot.end && (shot.end += dt) > 4.6 && auto) fire((next + 1) % D.shots.length);
    }
  }
  requestAnimationFrame(frame);
}
btns.forEach((b, i) => b.addEventListener('click', () => { auto = false; out.setAttribute('aria-live', D.shots[i].wave ? 'off' : 'polite'); fire(i); }));
new IntersectionObserver(([e]) => { seen = e.isIntersecting; }, { threshold: .05 }).observe(S);
if (calm) { fire(1); setInterval(() => { if (shot.i >= 0 && shot.i < shot.s.steps.length - 1 && !document.hidden) step(); }, 3200); }
else { setTimeout(() => { if (!shot) fire(1); }, 900); requestAnimationFrame(frame); }

/* six rings, explained: the pinned drawing lights the ring you are reading about */
const L_DIM = '#dedede', INK = '#121212', pin = $('#pin'), pr = rings(pin, L_DIM);
el('circle', { cx: 500, cy: 500, r: 52, fill: INK }, pin); pr.forEach((k) => k.put());
$$('.mini').forEach((m) => { rings(m, '#cfcfcf').forEach((k, i) => { k.put(); k.c.setAttribute('stroke-width', 34); if (i === +m.dataset.on) k.c.setAttribute('stroke', INK); }); el('circle', { cx: 500, cy: 500, r: 52, fill: INK }, m); });
const items = $$('.layers li');
const light = (n) => { items.forEach((x, i) => x.classList.toggle('on', i === n)); pr.forEach((k, i) => { k.c.setAttribute('stroke', i === n ? INK : L_DIM); k.c.style.transition = 'stroke .4s, transform 1s cubic-bezier(.2,.9,.25,1)'; k.c.style.transformOrigin = '500px 500px'; k.c.style.transform = `rotate(${(k.rot * 57.3) + (i === n && !calm ? 40 : 0) * (i % 2 ? -1 : 1)}deg)`; }); };
light(0);
const io2 = new IntersectionObserver((es) => es.forEach((e) => { if (e.isIntersecting) light(+e.target.dataset.i); }), { rootMargin: '-49% 0px -49% 0px' });
items.forEach((x) => io2.observe(x));

/* operating modes */
const M = $('#modes');
$$('.sw input').forEach((r) => r.addEventListener('change', () => { const m = D.modes[r.value]; M.dataset.mode = r.value; $('.say-t').textContent = m[3]; $('.say-o').textContent = m[1]; $('.say-l').textContent = m[2]; }));

/* copy the install commands without the comments */
$('.copy').addEventListener('click', async (e) => {
  const b = e.currentTarget, was = b.dataset.was ||= b.textContent, text = $('.term code').textContent.split('\n').filter((x) => x && !x.startsWith('#')).join('\n');
  try { await navigator.clipboard.writeText(text); b.textContent = b.dataset.copied; setTimeout(() => { b.textContent = was; }, 1800); }
  catch { getSelection().selectAllChildren($('.term code')); }
});

/* entrances, staggered among neighbours */
const io = new IntersectionObserver((es) => { let n = 0; for (const e of es) if (e.isIntersecting) { e.target.style.setProperty('--d', `${n++ * .08}s`); e.target.classList.add('in'); io.unobserve(e.target); } }, { rootMargin: '0px 0px -8% 0px' });
$$('.rv').forEach((x) => io.observe(x));
}
