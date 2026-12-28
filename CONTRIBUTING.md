# Contributing

Thanks for helping. Bug reports, translations and pull requests are welcome. For a larger change, open an issue first
so we can agree on the approach.

## Development setup

You need Node 22.23.4 or newer. Docker is only needed to run the full stack.

```sh
git clone https://github.com/arturfromtheblock/cordon.git && cd cordon/monitor/app
npm install
npm run demo        # the dashboard with invented data on http://127.0.0.1:3000
```

Sign in as `demo@example.com` with `cordon-demo`. The demo never contacts a control agent and refuses every
change. See [monitor/README.md](monitor/README.md) for the code structure and the agent API.

## Tests that must pass

In `monitor/app`:

```sh
npm run typecheck
npm test
npm run build
npm audit --omit=dev
node --test '../control/test/*.test.mjs'
```

GitHub runs the same checks, `shellcheck` and the image builds for every pull request (`.github/workflows/test.yml`).

For UI changes, also check the page at 1440 px and 390 px wide (no horizontal scrolling, widgets in a row equally
high) in light and dark mode and in both languages. For changes to nginx, ModSecurity or Fail2Ban, run `nginx -t` with
the rendered configuration and test the filters with sample log lines.

Tests use dummy data only: `example.com` names and documentation address ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24, 2001:db8::/32).

## Translations

All text lives in `monitor/app/lib/i18n/` (`en.ts` and `de.ts`, with parts in `parts/`). Add a new key to every
language; the typecheck fails when a key is missing, and `test/i18n.test.ts` compares keys and `{placeholders}`. Keep
the wording plain and short. To add a language, see "Languages" in the [README](README.md#languages).

## Commits and pull requests

- Commit messages in English, starting with the version: `v1.0.1: fix the ban count on the IP page`.
- Features raise the middle number, fixes the last one.
- Code, comments, UI text and docs in the repository are in English (German only in the German dictionary).

## No secrets or internal data

Do not put tokens, passwords, keys, certificates, real logs, real IP addresses or internal host names into issues,
pull requests, tests or screenshots. Screenshots for the README come from the demo
(`node scripts/screenshots.mjs`). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
