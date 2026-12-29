// Results → docs/waf-results.md, and the comparison of two results. Pure (no Docker, no files).
import { ATTACKS, HARMLESS } from './corpus.mjs';
import { PLACES } from './requests.mjs';

/** the three runs, in the order of the letters in results.json */
export const RUNS = {
  default: { paranoia: 1, optional: false, name: 'Default (level 1)' },
  strict: { paranoia: 2, optional: false, name: 'Level 2' },
  optional: { paranoia: 1, optional: true, name: 'Level 1 with ban paths and attack-tool list' },
};
const NAMES = Object.keys(RUNS);
/** f = refused by the firewall rules, n = refused by nginx, c = arrived without the dangerous header, p = arrived */
const stopped = (l) => l !== 'p';

/** "query:ffp form:fff" → { query: 'ffp', form: 'fff' } */
const places = (text) => Object.fromEntries(text.split(' ').map((x) => x.split(':')));

/** what is worse in `now` than in `before`: [run, "kind/sample", place, 'attack' | 'harmless']. Only requests both contain. */
export function worse(before, now) {
  const out = [];
  for (const [key, text] of Object.entries(now.requests)) {
    if (!before.requests[key]) continue;
    const old = places(before.requests[key]);
    for (const [place, letters] of Object.entries(places(text))) {
      if (!old[place]) continue;
      NAMES.forEach((run, i) => {
        const a = old[place][i], b = letters[i];
        if (key.startsWith('ok-')) { if (a === 'p' && b !== 'p') out.push([run, key, place, 'harmless']); }
        else if (stopped(a) && !stopped(b)) out.push([run, key, place, 'attack']);
      });
    }
  }
  return out;
}

/** per kind: { sent, f, n, c, p } for one run */
export function counts(results, run) {
  const i = NAMES.indexOf(run), out = {};
  for (const [key, text] of Object.entries(results.requests)) {
    const c = out[key.split('/')[0]] ??= { sent: 0, f: 0, n: 0, c: 0, p: 0 };
    for (const letters of Object.values(places(text))) { c.sent++; c[letters[i]]++; }
  }
  return out;
}
export const total = (c, harmless) => Object.entries(c).filter(([k]) => k.startsWith('ok-') === harmless)
  .reduce((s, [, x]) => ({ sent: s.sent + x.sent, f: s.f + x.f, n: s.n + x.n, c: s.c + x.c, p: s.p + x.p }), { sent: 0, f: 0, n: 0, c: 0, p: 0 });
// rounded down, so that "100 %" means every one
const pct = (a, b) => (b ? `${Math.floor((a / b) * 100)} %` : '–');
const row = (cells) => `| ${cells.join(' | ')} |`;
const table = (head, rows) => [row(head), row(head.map((_, i) => (i ? '---:' : '---'))), ...rows.map(row)].join('\n');
const where = (list) => (list.length === 1 && list[0] === '-' ? '' : list.map((p) => PLACES[p]).join(', '));

export function render(r) {
  const c = Object.fromEntries(NAMES.map((n) => [n, counts(r, n)]));
  const att = Object.fromEntries(NAMES.map((n) => [n, total(c[n], false)])), ok = Object.fromEntries(NAMES.map((n) => [n, total(c[n], true)]));
  const cell = (x) => `${x.sent - x.p} (${pct(x.sent - x.p, x.sent)})`;

  const kinds = Object.entries(ATTACKS).map(([id, k]) => [k.label, c.default[id].sent, cell(c.default[id]), c.default[id].p, cell(c.strict[id]), c.strict[id].p]);
  kinds.push(['**All**', att.default.sent, `**${cell(att.default)}**`, att.default.p, `**${cell(att.strict)}**`, att.strict.p]);

  const byPlace = Object.keys(PLACES).map((p) => {
    const letters = Object.entries(r.requests).filter(([k]) => !k.startsWith('ok-')).map(([, t]) => places(t)[p]).filter(Boolean);
    const n = (i) => letters.filter((l) => stopped(l[i])).length;
    return [PLACES[p], letters.length, `${n(0)} (${pct(n(0), letters.length)})`, `${n(1)} (${pct(n(1), letters.length)})`];
  });

  const options = ['probes', 'scanners'].map((id) => [ATTACKS[id].label, c.default[id].sent, cell(c.default[id]), cell(c.optional[id])]);

  const through = Object.entries(ATTACKS).map(([id, k]) => {
    const lines = Object.entries(k.samples).flatMap(([s, [what]]) => {
      const at = Object.entries(places(r.requests[`${id}/${s}`] ?? '-:fff'));
      const one = at.filter(([, l]) => !stopped(l[0])).map(([p]) => p), two = at.filter(([, l]) => !stopped(l[1])).map(([p]) => p);
      if (!one.length && !two.length) return [];
      const only = two.filter((p) => !one.includes(p));
      const all = one.length > 1 && one.length === at.length;
      const at2 = !two.length ? 'level 2 stops it' : one.length && two.length === one.length && !only.length ? 'level 2 as well' : `level 2: ${where(two)}`;
      return [`- ${what}${one.length ? `${where(one) ? `: ${all ? 'every place' : where(one)}` : ''}` : ': stopped at level 1'} (${at2})`];
    });
    return lines.length ? `**${k.label}** – ${c.default[id].p} of ${c.default[id].sent} at level 1, ${c.strict[id].p} at level 2\n\n${lines.join('\n')}` : null;
  }).filter(Boolean);

  const harmless = Object.entries(HARMLESS).map(([id, k]) => { const f = (n) => c[n][`ok-${id}`].sent - c[n][`ok-${id}`].p; return [k.label, c.default[`ok-${id}`].sent, f('default'), f('strict')]; });
  harmless.push(['**All**', ok.default.sent, `**${ok.default.sent - ok.default.p}**`, `**${ok.strict.sent - ok.strict.p}**`]);
  const alarms = (i, run) => Object.entries(HARMLESS).flatMap(([id, k]) => Object.entries(k.samples).flatMap(([s, [what]]) => {
    const key = `ok-${id}/${s}`;
    const at = Object.entries(places(r.requests[key] ?? '-:ppp')).filter(([, l]) => stopped(l[i])).map(([p]) => p);
    if (!at.length) return [];
    const rules = [...new Set(at.flatMap((p) => r.rules[run]?.[`${key}@${p}`] ?? []))].sort();
    return [`- ${what}${where(at) ? `: ${where(at)}` : ''}${rules.length ? ` (rule ${rules.join(', ')})` : ' (nginx)'}`];
  }));
  const listed = (l) => (l.length ? l.join('\n') : 'None.');
  const v = r.versions;

  return `<!-- written by tests/waf-results/run.sh --write – do not edit by hand, change tests/waf-results/report.mjs -->
# What the firewall stops

Measured, not promised: a script starts Cordon's nginx with the firewall switched on, sends ${att.default.sent} well-known attack requests and
${ok.default.sent} harmless ones that look unusual, and counts what reaches the app behind it. Anybody can [repeat it](#how-to-repeat-it).

- **${att.default.sent - att.default.p} of ${att.default.sent} attack requests** (${pct(att.default.sent - att.default.p, att.default.sent)}) were stopped with Cordon's default settings, ${att.strict.sent - att.strict.p} (${pct(att.strict.sent - att.strict.p, att.strict.sent)}) at paranoia level 2.
- **${ok.default.sent - ok.default.p} of ${ok.default.sent} harmless requests** were refused by mistake with the default settings, ${ok.strict.sent - ok.strict.p} at level 2.

The percentage says how this firewall treats *these* requests. It is no probability that an attack on your app fails: the requests are
textbook examples, and somebody who aims at one app tries variants until one gets through. Read [what a firewall does not stop](#what-a-firewall-does-not-stop) too.

| | |
|---|---|
| Date | ${r.date} |
| nginx | ${v.nginx} |
| ModSecurity | ${v.modsecurity} |
| OWASP Core Rule Set | ${v.crs} |
| Site | as the dashboard creates it, no exceptions, WAF **on** (a new installation starts with "log only", which stops nothing) |
| Level and threshold | paranoia level 1 and 5 points (Cordon's default); second run at level 2, 5 points |
| Optional parts | off (ban paths, attack-tool list, decoys, bot check); a third run has the first two on |

## Attacks

"Stopped" means that the request did not reach the app: refused by the firewall rules, refused by nginx (closed connection or an
error), or passed on without the dangerous header. With the default settings that was ${att.default.f}, ${att.default.n} and ${att.default.c} requests.

${table(['Kind', 'Sent', 'Stopped, default', 'Got through', 'Stopped, level 2', 'Got through'], kinds)}

Most attack texts are sent once in every place an app might read. Where the text stands makes a big difference:

${table(['Place', 'Sent', 'Stopped, default', 'Stopped, level 2'], byPlace)}

Two optional parts of Cordon look at the path and at the name of the program. Switched on (Bans › Ban paths, Bans › Detection), at level 1:

${table(['Kind', 'Sent', 'Stopped, default', 'Stopped with both on'], options)}

The number says little about them: what they add is that such a request is closed without an answer and the address is banned at
the first (attack tool) or second (ban path) one.

Banning addresses is not part of the numbers: in operation Fail2Ban bans an address after a few refused requests, so a scan ends
early. Here every request counts by itself.

## What got through

Listed by kind, with the places at level 1. A request on this list is not a hole in itself. It does harm only if the app behind
it has the matching flaw.

${through.join('\n\n')}

## Harmless requests

${table(['Kind', 'Sent', 'Refused, default', 'Refused, level 2'], harmless)}

Refused by mistake with the default settings:

${listed(alarms(0, 'default'))}

Refused by mistake at level 2:

${listed(alarms(1, 'strict'))}

If the firewall refuses something your app needs, make an exception for that one rule and path from the hit (page Firewall), and
run a new app in "log only" first. PUT, PATCH and DELETE are refused until the
site allows them (its setting "Additional request methods").

## What a firewall does not stop

The firewall compares requests with patterns of known attacks. It does not know your app. So it does not help against:

- **Broken access control.** A signed-in person changes the number in an address and sees the invoice of somebody else. The request looks like any other. Only the app can check that.
- **Stolen or guessed passwords.** A sign-in with the right password is a normal sign-in. Second factors and passkeys help; Cordon's sign-in limits only slow guessing down.
- **Misuse of the app's own rules.** Voucher used twice, negative amounts, a step of an order skipped, thousands of accounts created: every single request is correct.
- **Unknown flaws.** Rules are written after an attack has become known. A new hole in a framework often needs no text a rule knows. Install updates of your apps.
- **Contents it cannot read.** Encrypted or signed data, texts encoded once more by the app, binary formats, archives and pictures, messages in an open WebSocket, and bodies of paths for which the check is switched off.
- **Attacks that do not pass through it.** From the local network straight to the app, through a taken-over account with a provider, or in a package the app itself contains.
- **Attacks in the browser.** A script that is already stored in the app is delivered like any other content; answers of the app are not checked.

A firewall wins time and keeps the noise away. It does not replace updates, access checks in the app and backups.

## How to repeat it

Needed: Linux, Docker with Compose, Node 22 and the nginx image (\`cordon-nginx:local\` of an installation, or \`docker build -t cordon-nginx:local nginx\`).

\`\`\`sh
sh tests/waf-results/run.sh            # run and compare with the results in this repository
sh tests/waf-results/run.sh --write    # the same, and write this page and tests/waf-results/results.json
\`\`\`

It takes well under a minute. The three containers are called \`waf-…\`, sit in a Docker network without a way out and are removed at the
end; a running Cordon is not touched. The requests go only to these containers, and the app is a small answer inside them. Two things
differ from operation: the general rate limit is raised (otherwise it would answer instead of the firewall), and the certificate is self-signed.

The script ends with 1 when an attack that was stopped before gets through or a harmless request is newly refused, with 2 when the test was not
possible, else with 0. The requests are in [\`corpus.mjs\`](../tests/waf-results/corpus.mjs). They were written before the first run and are
not adapted to the results: what gets through stays in. New requests are welcome, also ones that make the numbers look worse.
`;
}
