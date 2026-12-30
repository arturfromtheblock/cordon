// Builds the website: node website/src/build.mjs  →  website/dist/ (English) and website/dist/de/ (German). No dependencies.
import fs from 'node:fs';
import path from 'node:path';
import { copy, GH } from './copy.mjs';
const root = path.resolve(import.meta.dirname, '..'), dist = path.join(root, 'dist');
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const SITE = 'https://arturfromtheblock.github.io/cordon/';
const mark = (cls = '') => `<svg class="mark ${cls}" viewBox="0 0 48 48" aria-hidden="true"><circle cx="24" cy="24" r="16" fill="none" stroke="currentColor" stroke-width="5" stroke-linecap="round" stroke-dasharray="14.1 6.0" transform="rotate(-80 24 24)"/><circle cx="24" cy="24" r="6" fill="currentColor"/></svg>`;

function page(t) {
  const up = t.lang === 'en' ? '' : '../', a = `${up}assets/`, l = t.lang;
  const img = (name, w, h, alt, m, lazy = true) => `<picture>${m ? `<source media="(max-width:700px)" srcset="${a}${m[0]}-${l}.webp" width="${m[1]}" height="${m[2]}">` : ''}<img src="${a}${name}-${l}.webp" width="${w}" height="${h}" alt="${esc(alt)}"${lazy ? ' loading="lazy"' : ''} decoding="async"></picture>`;
  return `<!DOCTYPE html>
<html lang="${l}">
<head>
<meta charset="utf-8">
<title>${esc(t.title)}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="description" content="${esc(t.desc)}">
<meta name="theme-color" content="#121212">
<meta property="og:type" content="website"><meta property="og:title" content="${esc(t.title)}"><meta property="og:description" content="${esc(t.desc)}"><meta property="og:image" content="${SITE}assets/og.png"><meta name="twitter:card" content="summary_large_image">
<link rel="canonical" href="${SITE}${l === 'de' ? 'de/' : ''}">
<link rel="alternate" hreflang="en" href="${SITE}"><link rel="alternate" hreflang="de" href="${SITE}de/">
<link rel="icon" href="${a}icon.svg" type="image/svg+xml">
<link rel="preload" href="${a}inter.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="${a}site.css">
</head>
<body>
<a class="skip" href="#main">${t.skip}</a>
<header class="top wrap">
  <a class="brand" href="#main">${mark()}Cordon</a>
  <nav>${t.nav.map(([h, n]) => `<a href="${h}">${n}</a>`).join('')}</nav>
  <a class="lang" href="${l === 'en' ? 'de/' : '../'}" hreflang="${t.other}" lang="${t.other}">${t.otherName}</a>
</header>
<main id="main">
<section class="hero">
  <div class="wrap hero-in">
    <div class="hero-text">
      <h1>${t.h1.map((x) => `<span class="ln"><span>${x}</span></span>`).join(' ')}</h1>
      <p class="lead">${t.lead}</p>
      <p class="acts"><a class="btn" href="#install">${t.cta}</a><a class="lnk" href="${GH}">${t.gh}</a></p>
    </div>
    <div class="stage" role="img" aria-label="${esc(t.stageLabel)}"><svg id="stage" viewBox="0 0 1000 1000" aria-hidden="true"></svg></div>
    <div class="try">
      <p class="try-h" id="try-h">${t.try}</p>
      <div class="picks" role="group" aria-labelledby="try-h">${t.shots.map((s, i) => `<button type="button" data-i="${i}" aria-pressed="${i === 1}">${s.b}</button>`).join('')}</div>
      <div class="out" id="out"><p class="req">${esc(t.shots[1].steps[0].q)}</p><b class="code">${t.shots[1].steps[0].code}</b><p class="res"><strong>${t.shots[1].steps[0].t}.</strong> <span>${t.shots[1].steps[0].d}</span></p></div>
    </div>
    <ol class="chk" aria-hidden="true">${t.rings.map((x) => `<li><i></i><span>${x}</span><b></b></li>`).join('')}</ol>
  </div>
</section>

<section class="grey uses" id="uses">
  <div class="wrap">
    <div class="dash-head"><h2 class="rv">${t.usesH}</h2><p class="big rv">${t.usesP}</p></div>
    <ul class="use-l">${t.uses.map(([n, d, f]) => `<li class="rv"><h3>${n}</h3><p>${d}</p><p class="fn">${f}</p></li>`).join('')}</ul>
    <p class="limits rv">${t.limits}</p>
  </div>
</section>

<section class="paper rings" id="rings">
  <div class="wrap">
    <h2 class="rv">${t.ringsH}</h2>
    <div class="rings-in">
      <div class="pin"><svg id="pin" viewBox="0 0 1000 1000" aria-hidden="true"></svg></div>
      <ol class="layers">${t.layers.map(([n, d], i) => `<li data-i="${i}"><svg class="mini" viewBox="0 0 1000 1000" data-on="${i}" aria-hidden="true"></svg><h3>${n}</h3><p>${d}</p></li>`).join('')}</ol>
    </div>
  </div>
</section>

<section class="grey detect" id="detection">
  <div class="wrap">
    <div class="dash-head"><h2 class="rv">${t.detH}</h2><p class="big rv">${t.detP}</p></div>
    <div class="det-in">
      <dl>${t.det.map(([n, d]) => `<div class="rv"><dt>${n}</dt><dd>${d}</dd></div>`).join('')}</dl>
      <figure class="rv">${img('detect', 1300, l === 'en' ? 1772 : 1809, t.detAlt, ['detect-m', 780, l === 'en' ? 1172 : 1257])}</figure>
    </div>
  </div>
</section>

<section class="dash" id="dashboard">
  <div class="wrap">
    <div class="dash-head"><h2 class="rv">${t.dashH}</h2><p class="big rv">${t.dashP}</p></div>
    <figure class="globe rv">${img('globe', 2400, 1052, t.globeAlt, ['globe-m', 1000, 734])}</figure>
    <div class="pair one"><div class="tx rv"><h3>${t.ipH}</h3><p>${t.ipP}</p></div><figure class="rv">${img('ip', 1680, 1270, t.ipAlt)}</figure></div>
    <div class="pair rep"><div class="sheets"><figure class="rv">${img('report', 1240, 1754, t.repAlt[0])}</figure><figure class="rv">${img('abuse', 1240, 1754, t.repAlt[1])}</figure></div><div class="tx rv"><h3>${t.repH}</h3><p>${t.repP}</p></div></div>
    <div class="duo">
      <div><figure class="rv">${img('bans', 1626, 750, t.bansAlt)}</figure><div class="tx rv"><h3>${t.bansH}</h3><p>${t.bansP}</p></div></div>
      <div><figure class="rv">${img('firewall', 1500, 995, t.fwAlt, ['firewall-m', 1000, 1000])}</figure><div class="tx rv"><h3>${t.fwH}</h3><p>${t.fwP}</p></div></div>
    </div>
  </div>
</section>

<section class="modes" id="modes" data-mode="0">
  <div class="wrap modes-in">
    <div class="modes-l">
      <h2 class="rv">${t.modesH}</h2>
      <p class="rv">${t.modesP}</p>
      <div class="sw" role="radiogroup" aria-label="${esc(t.modesH)}">${t.modes.map(([n], i) => `<label><input type="radio" name="mode" value="${i}"${i ? '' : ' checked'}><span>${n}</span></label>`).join('')}</div>
    </div>
    <div class="modes-r">
      <svg class="seal" viewBox="0 0 48 48" aria-hidden="true"><circle class="sr" cx="24" cy="24" r="16" pathLength="100" transform="rotate(-80 24 24)"/><circle class="sd" cx="24" cy="24" r="6"/></svg>
    </div>
    <div class="say" aria-live="polite"><p class="say-t">${t.modes[0][3]}</p><dl><div><dt>${t.outside}</dt><dd class="say-o">${t.modes[0][1]}</dd></div><div><dt>${t.lan}</dt><dd class="say-l">${t.modes[0][2]}</dd></div></dl></div>
  </div>
</section>

<section class="paper phone">
  <div class="wrap phone-in">
    <div class="tx"><h2 class="rv">${t.phoneH}</h2><p class="big rv">${t.phoneP}</p></div>
    <div class="phones">${['overview', 'act', 'sites'].map((n, i) => `<div class="rv">${img('ph-' + n, 780, 1688, t.phoneAlt[i])}</div>`).join('')}</div>
  </div>
</section>

<section class="grey inside" id="inside">
  <div class="wrap">
    <div class="dash-head"><h2 class="rv">${t.insideH}</h2><p class="big rv">${t.insideP}</p></div>
    <ol class="path">${t.path.map(([n, d], i) => `<li class="rv p${i}"><strong>${n}</strong><span>${d}</span></li>`).join('')}</ol>
    <dl class="boxes">${t.boxes.map(([n, d]) => `<div class="rv"><dt>${n}</dt><dd>${d}</dd></div>`).join('')}</dl>
    <p class="big safe rv">${t.safe}</p>
  </div>
</section>

<section class="paper more">
  <div class="wrap more-in">
    <h2 class="rv">${t.moreH}</h2>
    <div class="more-l">${t.more.map(([n, d]) => `<div class="rv"><h3>${n}</h3><p>${d}</p></div>`).join('')}</div>
  </div>
</section>

<section class="install" id="install">
  <div class="wrap">
    <div class="dash-head"><h2 class="rv">${t.instH}</h2><p class="big rv">${t.instP}</p></div>
    <div class="term rv" data-ui><button type="button" class="copy" data-copied="${t.copied}">${t.copyBtn}</button><pre><code><i>${t.code[0]}</i>
git clone ${GH}.git &amp;&amp; cd cordon

<i>${t.code[1]}</i>
sudo ./setup.sh

<i>${t.code[2]}</i>
sudo ./deploy.sh --rebuild</code></pre></div>
    <div class="pair one"><div class="tx rv"><h3>${t.asH}</h3><p>${t.asP}</p></div><figure class="rv">${img('setup', 2400, 1316, t.asAlt, ['setup-m', 732, 1140])}</figure></div>
    <div class="inst-in">
      <div class="rv"><h3>${t.needH}</h3><ul>${t.need.map((x) => `<li>${x}</li>`).join('')}</ul></div>
      <div class="rv"><h3>${t.thenH}</h3><ol>${t.then.map((x) => `<li>${x}</li>`).join('')}</ol></div>
      <div class="rv"><p>${t.demo}</p><pre><code>cd monitor/app
npm install
npm run demo</code></pre><p><a class="btn" href="${GH}#readme">${t.close}</a></p></div>
    </div>
  </div>
</section>
</main>
<footer>
  <div class="wrap">
    <p class="word" aria-hidden="true">C${mark('o1')}rd<span>o</span>n</p>
    <div class="foot"><p>${t.foot}</p><p>${t.thanks}</p><nav>${t.links.map(([n, h]) => `<a href="${GH}${h}">${n}</a>`).join('')}<a href="${l === 'en' ? 'de/' : '../'}" lang="${t.other}">${t.otherName}</a></nav></div>
  </div>
</footer>
<script type="application/json" id="data">${JSON.stringify({ shots: t.shots, modes: t.modes }).replace(/</g, '\\u003c')}</script>
<script src="${a}site.js"></script>
</body>
</html>
`;
}
fs.rmSync(dist, { recursive: true, force: true });
fs.mkdirSync(path.join(dist, 'de'), { recursive: true });
fs.cpSync(path.join(root, 'static'), path.join(dist, 'assets'), { recursive: true });
fs.writeFileSync(path.join(dist, 'index.html'), page(copy.en));
fs.writeFileSync(path.join(dist, 'de', 'index.html'), page(copy.de));
for (const f of ['site.css', 'site.js', 'icon.svg']) fs.copyFileSync(path.join(root, 'src', f), path.join(dist, 'assets', f));
