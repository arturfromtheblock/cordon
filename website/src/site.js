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

/* hero: requests fly at the rings; the ones they pass turn a gap towards them, like a lock */
const S = $('#stage'), DIM = '#383838', LIT = '#f2f2f2', MINT = '#6ee7b7', A = [3.5, 2.75, 3.3, 2.95, 3.75, 3.1];
const rs = rings(S, DIM), core = el('circle', { cx: 500, cy: 500, r: 52, fill: LIT }, S);
core.style.transition = 'fill .4s';
const wave = el('circle', { cx: 500, cy: 500, r: 0, fill: 'none', stroke: LIT, 'stroke-width': 8, opacity: 0 }, S);
const trail = el('line', { stroke: LIT, 'stroke-width': 10, 'stroke-linecap': 'round', opacity: 0 }, S), ball = el('circle', { r: 17, fill: LIT, opacity: 0 }, S);
rs.forEach((k) => k.put());
const out = $('#out'), btns = $$('.picks button');
let shot = null, seen = true, auto = true, next = 0;
const P = (a, r) => [500 + Math.cos(a) * r, 500 + Math.sin(a) * r];
function say(s) {
  $('.code', out).textContent = s.code; $('strong', out).textContent = s.t + '.'; $('span', out).textContent = s.d; out.classList.toggle('ok', s.hit === 6);
}
function fire(i) {
  const s = D.shots[i], a = A[i];
  btns.forEach((b, j) => b.setAttribute('aria-pressed', i === j));
  rs.forEach((k, j) => { k.c.setAttribute('stroke', DIM); if (j <= s.hit) aim(k, a, j < s.hit); else k.to = null; });
  core.setAttribute('fill', LIT); wave.setAttribute('opacity', 0);
  shot = { s, a, r: 640, stop: s.hit < 6 ? R[s.hit][0] + W / 2 + 17 : 0, n: 0, done: 0, wait: 0.42 };
  if (calm) land();
  else { out.style.opacity = .0; out.style.transition = 'opacity .15s'; }
}
function land() {
  const { s, a } = shot; shot.done = 1e-6; out.style.transition = 'opacity .3s'; out.style.opacity = 1; say(s);
  const [x, y] = P(a, shot.stop);
  ball.setAttribute('cx', x); ball.setAttribute('cy', y);
  if (s.hit < 6) { rs[s.hit].c.setAttribute('stroke', LIT); ball.setAttribute('opacity', 1); if (calm) { rs.forEach((k) => { if (k.to !== null) { k.rot = k.to; k.put(); } }); } }
  else { core.setAttribute('fill', MINT); ball.setAttribute('opacity', 0); rs.forEach((k) => k.c.setAttribute('stroke', DIM)); }
  wave.setAttribute('cx', x); wave.setAttribute('cy', y); wave.setAttribute('stroke', s.hit < 6 ? LIT : MINT);
}
let last = 0;
function frame(t) {
  const dt = Math.min(.05, (t - last) / 1000 || 0); last = t;
  if (seen) {
    for (const k of rs) { if (k.to !== null) k.rot += (k.to - k.rot) * Math.min(1, dt * 9); else k.rot += k.v * dt; k.put(); }
    if (shot && !shot.done) {
      if ((shot.wait -= dt) < 0) {
        shot.r = Math.max(shot.stop, shot.r - 560 * dt);
        const [x, y] = P(shot.a, shot.r), [u, v] = P(shot.a, Math.min(640, shot.r + 95));
        ball.setAttribute('cx', x); ball.setAttribute('cy', y); ball.setAttribute('opacity', 1);
        for (const [n, q] of Object.entries({ x1: x, y1: y, x2: u, y2: v, opacity: .35 })) trail.setAttribute(n, q);
        while (shot.n < Math.min(6, shot.s.hit) && shot.r < R[shot.n][0]) rs[shot.n++].c.setAttribute('stroke', '#7c7c7c');
        if (shot.r <= shot.stop) land();
      } else { ball.setAttribute('opacity', 0); trail.setAttribute('opacity', 0); }
    } else if (shot) {
      shot.done += dt; const q = Math.min(1, shot.done / .8);
      trail.setAttribute('opacity', .35 * (1 - Math.min(1, q * 3)));
      wave.setAttribute('r', (shot.s.hit < 6 ? 20 : 60) + 130 * (1 - (1 - q) ** 3)); wave.setAttribute('opacity', .8 * (1 - q));
      if (shot.done > 2.2) rs.forEach((k, j) => { if (j !== shot.s.hit) k.to = null; });
      if (auto && shot.done > 4.6) fire(next = (next + 1) % D.shots.length);
    }
  }
  requestAnimationFrame(frame);
}
btns.forEach((b, i) => b.addEventListener('click', () => { auto = false; fire(i); }));
new IntersectionObserver(([e]) => { seen = e.isIntersecting; }, { threshold: .05 }).observe(S);
next = 1;
if (calm) fire(1); else { setTimeout(() => { if (!shot) fire(1); }, 900); requestAnimationFrame(frame); }

/* six rings, explained: the pinned drawing lights the ring you are reading about */
const L_DIM = '#dedede', INK = '#121212', pin = $('#pin'), pr = rings(pin, L_DIM);
el('circle', { cx: 500, cy: 500, r: 52, fill: INK }, pin); pr.forEach((k) => k.put());
$$('.mini').forEach((m) => { rings(m, '#cfcfcf').forEach((k, i) => { k.put(); k.c.setAttribute('stroke-width', 34); if (i === +m.dataset.on) k.c.setAttribute('stroke', INK); }); el('circle', { cx: 500, cy: 500, r: 52, fill: INK }, m); });
const items = $$('.layers li');
const light = (n) => { items.forEach((x, i) => x.classList.toggle('on', i === n)); pr.forEach((k, i) => { k.c.setAttribute('stroke', i === n ? INK : L_DIM); k.c.style.transition = 'stroke .4s, transform 1s cubic-bezier(.2,.9,.25,1)'; k.c.style.transformOrigin = '500px 500px'; k.c.style.transform = calm ? '' : `rotate(${(k.rot * 57.3) + (i === n ? 40 : 0) * (i % 2 ? -1 : 1)}deg)`; }); };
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
