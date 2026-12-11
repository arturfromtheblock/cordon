# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose **Report a
vulnerability** (GitHub Security Advisories). Please do not open a public issue, pull request or discussion for it.

Include the version (footer of the dashboard, or `sudo ./deploy.sh --status`), what an attacker needs (internet
access, a LAN address, a signed-in account with which role), the steps to reproduce, and what happens. Use
`example.com` and documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) in examples,
and leave out real logs, tokens, certificates and addresses.

You will get an answer as soon as possible. Fixes are released as a new patch or minor version, and the advisory is published
once the fix is out. Tell us if you would like to be credited.

## Supported versions

Only the latest minor version gets security fixes (currently 0.8.x). Update with `sudo ./deploy.sh`.

## Scope

In scope:

- the proxy configuration: nginx templates and includes, ModSecurity exclusions, Fail2Ban filters and jails, the scripts
  (`setup.sh`, `deploy.sh`, `migrate.sh`, `cert.sh`, `cordon.sh`) and the entrypoint of the nginx image
- the dashboard (`monitor/app`): authentication, roles, step-up password, sessions, passkeys, invitations, API routes
- the control agent (`monitor/control`): its API, file writes and Docker calls
- the API ingest host (client certificates, allowed addresses, paths)

By design, every signed-in person, whatever their role, can read site targets, ingest host names and the allowlist
(changing them needs the matching permission and the password). Reading them is not a vulnerability; a way to change
them without that permission is.

Out of scope:

- vulnerabilities in nginx, ModSecurity, the Core Rule Set, Fail2Ban, acme.sh, Next.js or other upstream projects
  (report those to the project itself; tell us if Cordon's configuration makes one worse)
- attacks that need root on the host or write access to `.env` or `data/`
- a WAF bypass that the Core Rule Set at the configured paranoia level is not meant to stop
- the demo mode, as long as the issue cannot affect a real install

## What not to do

- Do not test against installations that are not yours.
- No denial-of-service tests, spam or social engineering.
- Do not access, change or keep other people's data. Stop and report as soon as you can show the problem.
