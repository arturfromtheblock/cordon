'use client';
// Left half of the pages without a session (sign-in, invitation, reset, first passkey): the logo and the moving rings of the
// website (website/src/site.js, there with captions). Requests fly at the six rings of the logo; most end at one of them, a
// few find a gap in every ring and reach the middle. Decoration only: hidden from screen readers, still when the system asks
// for less motion, paused in a background tab.
import { useEffect, useRef } from 'react';
import { Logo } from './Logo';

const TAU = Math.PI * 2, NS = 'http://www.w3.org/2000/svg', W = 26;
/** [radius, number of dashes], from the outside in */
const RINGS: [number, number][] = [[470, 17], [402, 15], [334, 12], [266, 10], [198, 7], [130, 5]];
const geo = RINGS.map(([r, n], i) => {
  const step = TAU / n, gap = (W + 26) / r; // round caps eat one stroke width of the gap
  return { r, step, gap, rot: i * 0.7, speed: (i % 2 ? -1 : 1) * (0.03 + i * 0.008), dash: `${((step - gap) * r).toFixed(1)} ${(gap * r).toFixed(1)}` };
});
const turn = (rot: number) => `rotate(${((rot * 360) / TAU).toFixed(2)} 500 500)`;
/** ring that stops each request, in turn; 6 = gets through to the middle */
const HITS = [1, 0, 2, 6, 0, 3, 5, 0, 1, 4, 0, 2, 6, 3, 0, 1, 5, 2, 0, 4];
const START = 640, SPEED = 330, EVERY = 0.55, TRAIL = 11;

type Ball = { hit: number; a: number; from: number; r: number; n: number; stop: number; o: number; done: boolean; path: string[]; g: SVGGElement; dot: SVGElement; trail: SVGElement };
type Wave = { c: SVGElement; r: number; grow: number; q: number };

export function SignInStory() {
  const svg = useRef<SVGSVGElement>(null);
  useEffect(() => {
    const root = svg.current;
    if (!root) return;
    const calm = matchMedia('(prefers-reduced-motion: reduce)');
    const fx = root.querySelector('.fx')!, core = root.querySelector('.core')!;
    const rings = geo.map((k, i) => ({ ...k, c: root.querySelectorAll('.ring')[i], lit: 0 }));
    const add = (name: string, cls: string, to: Element) => { const e = document.createElementNS(NS, name); e.setAttribute('class', cls); to.append(e); return e; };
    let balls: Ball[] = [], waves: Wave[] = [], raf = 0, last = 0, wait = 0.4, next = 0, mint = 0;

    /** nearest gap (or dash) of ring j to the angle a */
    const spot = (j: number, a: number, open: boolean) => {
      const k = rings[j], local = open ? k.step - k.gap / 2 : (k.step - k.gap) / 2;
      let d = (k.rot + local - a) % k.step;
      if (d > k.step / 2) d -= k.step;
      if (d < -k.step / 2) d += k.step;
      return a + d;
    };
    /** of a few random directions the one with the straightest way in */
    const way = (hit: number) => {
      let best = Infinity, pick = 0;
      for (let i = 0; i < 24; i++) {
        const s = Math.random() * TAU;
        let a = s, sum = 0;
        for (let j = 0; j <= Math.min(hit, 5); j++) { const b = spot(j, a, j < hit); sum += Math.abs(b - a) * RINGS[j][0]; a = b; }
        if (sum < best) { best = sum; pick = s; }
      }
      return pick;
    };
    const shoot = () => {
      const hit = HITS[next++ % HITS.length], a = way(hit), g = add('g', '', fx) as SVGGElement;
      const trail = add('polyline', 'trail', g), dot = add('circle', 'dot-in', g);
      dot.setAttribute('r', '12');
      balls.push({ hit, a, from: a, r: START, n: 0, stop: hit < 6 ? RINGS[hit][0] + W / 2 + 12 : 0, o: 1, done: false, path: [], g, dot, trail });
    };
    const land = (b: Ball, x: number, y: number) => {
      const c = add('circle', b.hit < 6 ? 'wave' : 'wave through', fx);
      c.setAttribute('cx', String(x)); c.setAttribute('cy', String(y));
      waves.push({ c, r: b.hit < 6 ? 10 : 52, grow: 60, q: 0 });
      if (b.hit < 6) { rings[b.hit].lit = 0.25; rings[b.hit].c.classList.add('lit'); } else { mint = 0.9; core.classList.add('through'); }
      b.done = true;
    };
    const fly = (b: Ball, dt: number) => {
      if (b.done) { b.o = Math.max(0, b.o - dt * 4); b.g.setAttribute('opacity', b.o.toFixed(2)); return; }
      b.r = Math.max(b.stop, b.r - SPEED * dt);
      while (b.n < b.hit && b.n < 6 && b.r < RINGS[b.n][0] - 14) { b.n++; b.from = b.a; } // through a gap: steer to the next one
      if (b.n < 6) {
        const top = b.n ? RINGS[b.n - 1][0] - 14 : START, end = RINGS[b.n][0] + 30, x = Math.min(1, Math.max(0, (top - b.r) / (top - end)));
        b.a = b.from + (spot(b.n, b.from, b.n < b.hit) - b.from) * x * x * (3 - 2 * x);
      }
      const x = 500 + Math.cos(b.a) * b.r, y = 500 + Math.sin(b.a) * b.r;
      b.dot.setAttribute('cx', x.toFixed(1)); b.dot.setAttribute('cy', y.toFixed(1));
      b.path.push(`${x.toFixed(1)},${y.toFixed(1)}`);
      if (b.path.length > TRAIL) b.path.shift();
      b.trail.setAttribute('points', b.path.join(' '));
      if (b.r <= b.stop) land(b, x, y);
    };
    const frame = (t: number) => {
      const dt = Math.min(0.05, last ? (t - last) / 1000 : 0);
      last = t;
      for (const k of rings) {
        k.rot += k.speed * dt; k.c.setAttribute('transform', turn(k.rot));
        if (k.lit > 0 && (k.lit -= dt) <= 0) k.c.classList.remove('lit');
      }
      if (mint > 0 && (mint -= dt) <= 0) core.classList.remove('through');
      if ((wait -= dt) <= 0) { wait = EVERY; shoot(); }
      for (const b of balls) fly(b, dt);
      balls = balls.filter((b) => { if (b.o === 0) b.g.remove(); return b.o > 0; });
      for (const w of waves) {
        w.q = Math.min(1, w.q + dt / 0.8);
        w.c.setAttribute('r', (w.r + w.grow * (1 - (1 - w.q) ** 3)).toFixed(1)); w.c.setAttribute('opacity', (0.8 * (1 - w.q)).toFixed(2));
        if (w.q === 1) w.c.remove();
      }
      waves = waves.filter((w) => w.q < 1);
      raf = requestAnimationFrame(frame);
    };
    const clear = () => { cancelAnimationFrame(raf); raf = 0; last = 0; balls = []; waves = []; mint = 0; fx.replaceChildren(); core.classList.remove('through'); for (const k of rings) { k.lit = 0; k.c.classList.remove('lit'); } };
    const start = () => { clear(); if (!calm.matches) raf = requestAnimationFrame(frame); };
    start();
    calm.addEventListener('change', start);
    return () => { calm.removeEventListener('change', start); clear(); };
  }, []);
  return (
    <section className="story">
      <span className="brand" style={{ fontSize: 20 }}><Logo size={40} /> Cordon</span>
      <div className="story-stage" aria-hidden="true">
        <svg ref={svg} viewBox="0 0 1000 1000" focusable="false">
          {geo.map((k) => <circle key={k.r} className="ring" cx="500" cy="500" r={k.r} strokeWidth={W} strokeDasharray={k.dash} transform={turn(k.rot)} />)}
          <g className="fx" />
          <circle className="core" cx="500" cy="500" r="52" />
        </svg>
      </div>
    </section>
  );
}
