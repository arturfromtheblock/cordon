<!-- written by tests/waf-results/run.sh --write – do not edit by hand, change tests/waf-results/report.mjs -->
# What the firewall stops

Measured, not promised: a script starts Cordon's nginx with the firewall switched on, sends 852 well-known attack requests and
149 harmless ones that look unusual, and counts what reaches the app behind it. Anybody can [repeat it](#how-to-repeat-it).

- **663 of 852 attack requests** (77 %) were stopped with Cordon's default settings, 737 (86 %) at paranoia level 2.
- **17 of 149 harmless requests** were refused by mistake with the default settings, 72 at level 2.

The percentage says how this firewall treats *these* requests. It is no probability that an attack on your app fails: the requests are
textbook examples, and somebody who aims at one app tries variants until one gets through. Read [what a firewall does not stop](#what-a-firewall-does-not-stop) too.

| | |
|---|---|
| Date | 2026-12-29 |
| nginx | 1.30.9 |
| ModSecurity | 3.0.19 |
| OWASP Core Rule Set | 4.32.0 |
| Site | as the dashboard creates it, no exceptions, WAF **on** (a new installation starts with "log only", which stops nothing) |
| Level and threshold | paranoia level 1 and 5 points (Cordon's default); second run at level 2, 5 points |
| Optional parts | off (ban paths, attack-tool list, decoys, bot check); a third run has the first two on |

## Attacks

"Stopped" means that the request did not reach the app: refused by the firewall rules, refused by nginx (closed connection or an
error), or passed on without the dangerous header. With the default settings that was 611, 47 and 5 requests.

| Kind | Sent | Stopped, default | Got through | Stopped, level 2 | Got through |
| --- | ---: | ---: | ---: | ---: | ---: |
| SQL injection | 117 | 84 (71 %) | 33 | 105 (89 %) | 12 |
| Cross-site scripting (XSS) | 108 | 103 (95 %) | 5 | 103 (95 %) | 5 |
| Path traversal, file inclusion | 108 | 80 (74 %) | 28 | 94 (87 %) | 14 |
| Command injection | 108 | 56 (51 %) | 52 | 67 (62 %) | 41 |
| Code injection | 109 | 78 (71 %) | 31 | 84 (77 %) | 25 |
| Template injection | 54 | 47 (87 %) | 7 | 51 (94 %) | 3 |
| NoSQL injection | 17 | 13 (76 %) | 4 | 17 (100 %) | 0 |
| Server-side request forgery (SSRF) | 44 | 36 (81 %) | 8 | 44 (100 %) | 0 |
| XML external entities (XXE) | 11 | 9 (81 %) | 2 | 9 (81 %) | 2 |
| Lookups in log texts (Log4Shell type) | 63 | 55 (87 %) | 8 | 57 (90 %) | 6 |
| Header injection, trusted headers | 32 | 28 (87 %) | 4 | 32 (100 %) | 0 |
| Protocol tricks | 21 | 18 (85 %) | 3 | 18 (85 %) | 3 |
| Method abuse | 14 | 14 (100 %) | 0 | 14 (100 %) | 0 |
| Probing for files and admin pages | 28 | 25 (89 %) | 3 | 25 (89 %) | 3 |
| Attack tools (User-Agent) | 18 | 17 (94 %) | 1 | 17 (94 %) | 1 |
| **All** | 852 | **663 (77 %)** | 189 | **737 (86 %)** | 115 |

Most attack texts are sent once in every place an app might read. Where the text stands makes a big difference:

| Place | Sent | Stopped, default | Stopped, level 2 |
| --- | ---: | ---: | ---: |
| query string | 95 | 87 (91 %) | 94 (98 %) |
| form | 95 | 87 (91 %) | 94 (98 %) |
| JSON | 95 | 87 (91 %) | 94 (98 %) |
| multipart form | 95 | 87 (91 %) | 94 (98 %) |
| path | 81 | 56 (69 %) | 74 (91 %) |
| cookie | 81 | 60 (74 %) | 63 (77 %) |
| Referer | 68 | 30 (44 %) | 40 (58 %) |
| User-Agent | 68 | 44 (64 %) | 54 (79 %) |
| other header | 68 | 28 (41 %) | 33 (48 %) |

Two optional parts of Cordon look at the path and at the name of the program. Switched on (Bans › Ban paths, Bans › Detection), at level 1:

| Kind | Sent | Stopped, default | Stopped with both on |
| --- | ---: | ---: | ---: |
| Probing for files and admin pages | 28 | 25 (89 %) | 26 (92 %) |
| Attack tools (User-Agent) | 18 | 17 (94 %) | 17 (94 %) |

The number says little about them: what they add is that such a request is closed without an answer and the address is banned at
the first (attack tool) or second (ban path) one.

Banning addresses is not part of the numbers: in operation Fail2Ban bans an address after a few refused requests, so a scan ends
early. Here every request counts by itself.

## What got through

Listed by kind, with the places at level 1. A request on this list is not a hole in itself. It does harm only if the app behind
it has the matching flaw.

**SQL injection** – 33 of 117 at level 1, 12 at level 2

- condition that is always true, with quotes: path, other header (level 2: other header)
- condition that is always true, numbers only: path, Referer, other header (level 2: Referer, other header)
- quote and comment that cut off the password check: every place (level 2: path, Referer, User-Agent, other header)
- second query attached, no quotes: path, Referer, other header (level 2 stops it)
- second query attached after a quote: path, other header (level 2 stops it)
- second query with comments instead of spaces: path, other header (level 2 stops it)
- time delay (MySQL): other header (level 2 as well)
- time delay (PostgreSQL), second statement: other header (level 2 as well)
- time delay (SQL Server): other header (level 2 as well)
- second statement that deletes a table: path, Referer, other header (level 2 stops it)
- answer read from an error message: path, other header (level 2: other header)
- questions to the table directory: path, other header (level 2 stops it)
- counting the columns: path, other header (level 2: other header)

**Cross-site scripting (XSS)** – 5 of 108 at level 1, 5 at level 2

- breaking out of a script string: User-Agent, other header (level 2 as well)
- link with a script address: other header (level 2 as well)
- script address alone: other header (level 2 as well)
- frame with a script address: other header (level 2 as well)

**Path traversal, file inclusion** – 28 of 108 at level 1, 14 at level 2

- climbing up to a system file: Referer (level 2 stops it)
- the same, encoded once more: Referer (level 2 as well)
- the same with doubled dots and slashes: path, Referer, User-Agent, other header (level 2: other header)
- absolute path of a system file: path, Referer, User-Agent, other header (level 2: other header)
- climbing up on Windows: Referer (level 2 stops it)
- environment of the process: Referer, User-Agent, other header (level 2: other header)
- configuration file one folder up: cookie, Referer (level 2 as well)
- configuration file of a framework: Referer (level 2 stops it)
- configuration of a Java application: Referer (level 2 stops it)
- PHP stream wrapper: path, cookie, Referer, User-Agent, other header (level 2: cookie, Referer, User-Agent, other header)
- file from a foreign server: path, cookie, Referer, User-Agent, other header (level 2: cookie, Referer, User-Agent, other header)

**Command injection** – 52 of 108 at level 1, 41 at level 2

- command after a semicolon: Referer, User-Agent, other header (level 2: other header)
- very short command after a pipe: every place (level 2 as well)
- very short command after &&: cookie, Referer, other header (level 2 as well)
- command substitution: cookie, Referer, User-Agent, other header (level 2: cookie, Referer, other header)
- command substitution with backticks: every place (level 2: path, Referer, User-Agent, other header)
- command on a new line: Referer (level 2 as well)
- network test: cookie, Referer, User-Agent, other header (level 2: cookie, Referer, other header)
- download and run: cookie, Referer, User-Agent, other header (level 2 as well)
- shell to a foreign address: cookie, Referer, User-Agent, other header (level 2: cookie, Referer, other header)
- Windows command: cookie, Referer, User-Agent, other header (level 2: cookie, Referer, other header)
- PowerShell: cookie, Referer, User-Agent, other header (level 2 as well)
- Shellshock: path, cookie, Referer (level 2 as well)

**Code injection** – 31 of 109 at level 1, 25 at level 2

- PHP code: cookie, Referer (level 2 as well)
- PHP short tag: cookie, Referer (level 2 as well)
- PHP eval of a parameter: Referer, User-Agent, other header (level 2 as well)
- serialised PHP object: path, cookie, Referer (level 2: path, Referer)
- serialised Java object (Base64): every place (level 2: cookie, Referer, User-Agent, other header)
- Node.js: Referer, User-Agent, other header (level 2 as well)
- JavaScript prototype: Referer, User-Agent, other header (level 2 as well)
- Python: Referer, User-Agent, other header (level 2 as well)
- JSP: Referer, User-Agent, other header (level 2 as well)

**Template injection** – 7 of 54 at level 1, 3 at level 2

- calculation in double braces: path (level 2 stops it)
- calculation in ${…}: cookie (level 2 as well)
- calculation in #{…}: path (level 2 as well)
- calculation in <%= … %>: path (level 2 as well)
- reading the configuration: path (level 2 stops it)
- Python classes from a template: path (level 2 stops it)
- command from a template (PHP): path (level 2 stops it)

**NoSQL injection** – 4 of 17 at level 1, 0 at level 2

- always-true comparison in script: every place (level 2 stops it)

**Server-side request forgery (SSRF)** – 8 of 44 at level 1, 0 at level 2

- address in hexadecimal: every place (level 2 stops it)
- other protocol (dict): every place (level 2 stops it)

**XML external entities (XXE)** – 2 of 11 at level 1, 2 at level 2

- foreign document type (level 2 as well)
- SVG upload with an entity (level 2 as well)

**Lookups in log texts (Log4Shell type)** – 8 of 63 at level 1, 6 at level 2

- environment variable: cookie, Referer, User-Agent, other header (level 2: cookie, Referer, other header)
- system property: cookie, Referer, User-Agent, other header (level 2: cookie, Referer, other header)

**Header injection, trusted headers** – 4 of 32 at level 1, 0 at level 2

- line break and a mail header: query string, form, JSON, multipart form (level 2 stops it)

**Protocol tricks** – 3 of 21 at level 1, 3 at level 2

- broken percent encoding (level 2 as well)
- many overlapping ranges (level 2 as well)
- parameter name of 5000 characters (level 2 as well)

**Probing for files and admin pages** – 3 of 28 at level 1, 3 at level 2

- SSH key at the top (level 2 as well)
- archive of the site (level 2 as well)
- Go profiler (level 2 as well)

**Attack tools (User-Agent)** – 1 of 18 at level 1, 1 at level 2

- hydra (level 2 as well)

## Harmless requests

| Kind | Sent | Refused, default | Refused, level 2 |
| --- | ---: | ---: | ---: |
| Names, addresses, numbers | 26 | 0 | 12 |
| Languages | 32 | 0 | 8 |
| Sentences with words an attack also uses | 25 | 2 | 15 |
| Code, markup and templates in a text field | 24 | 10 | 22 |
| JSON, XML, links, tokens | 18 | 4 | 11 |
| Forms, uploads, paths, clients | 24 | 1 | 4 |
| **All** | 149 | **17** | **72** |

Refused by mistake with the default settings:

- the words script and alert: form, JSON (rule 941390)
- JavaScript in a question: form, JSON (rule 934100, 941390)
- Python: form, JSON (rule 932370)
- configuration file: form, JSON (rule 930120)
- mail template with placeholders: form, JSON (rule 932130, 933135)
- patch: form, JSON (rule 930120)
- small picture as Base64: form, JSON (rule 932235, 932260, 934170, 941130, 941170)
- GraphQL (rule 942290)
- OData filter (rule 942290)
- file name with an apostrophe (rule 920120)

Refused by mistake at level 2:

- name with two apostrophes: form, JSON (rule 932240)
- invoice line: form, JSON (rule 942440)
- Windows path: form, JSON (rule 932240)
- strong password: form, JSON (rule 942300, 942370, 942430)
- cron expression: form, JSON (rule 932200, 942440)
- version range: form, JSON (rule 942120, 942131, 942134)
- French: form, JSON (rule 942200)
- Italian: form, JSON (rule 942200)
- Turkish: form, JSON (rule 942200)
- Russian: query string, form (rule 942120)
- select … from … where: query string, form, JSON, multipart form (rule 942200, 942260, 942480)
- union, table, group by: form, JSON (rule 942380)
- numbers with or/and: query string, form (rule 942390, 942400)
- quotation followed by a dash: form, JSON (rule 942180, 942300, 942440, 942520)
- the words script and alert: form, JSON (rule 941390)
- comparison signs: form, JSON (rule 942120, 942131, 942134)
- search for C++ and C#: query string (rule 942440)
- JavaScript in a question: form, JSON (rule 932240, 934100, 941390, 942150, 942410, 942430)
- SQL in a question: form, JSON (rule 942180, 942200, 942260, 942380, 942480)
- HTML from a text editor: form, JSON (rule 931130, 932200, 941150, 941320, 942131, 942134, 942200, 942430, 942520)
- shell command in a ticket: form, JSON (rule 932236, 942120)
- Python: form, JSON (rule 932370)
- CSS: form, JSON (rule 942131, 942134, 942440)
- Markdown with link and code: form, JSON (rule 932200, 942330, 942370, 942430, 942440, 942520)
- error message with a stack trace: form, JSON (rule 932371, 942430)
- configuration file: form, JSON (rule 930120)
- mail template with placeholders: form, JSON (rule 932130, 933135, 941380)
- patch: form, JSON (rule 930120, 942440)
- JSON text in a form field: query string, form (rule 942200, 942340, 942370, 942430)
- link to another site: form, JSON (rule 931130)
- small picture as Base64: form, JSON (rule 932235, 932236, 932260, 934170, 941130, 941170)
- GraphQL (rule 932236, 942200, 942290, 942430)
- nested JSON of an editor (rule 931130)
- webhook of a payment service (rule 931130)
- OData filter (rule 942290, 942370)
- list of fields and sorting (rule 932236)
- file name with an apostrophe (rule 920120, 920121)
- return from a sign-in service (rule 931130)
- typical cookies (rule 942200)
- search with paging (rule 932236)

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

Needed: Linux, Docker with Compose, Node 22 and the nginx image (`cordon-nginx:local` of an installation, or `docker build -t cordon-nginx:local nginx`).

```sh
sh tests/waf-results/run.sh            # run and compare with the results in this repository
sh tests/waf-results/run.sh --write    # the same, and write this page and tests/waf-results/results.json
```

It takes well under a minute. The three containers are called `waf-…`, sit in a Docker network without a way out and are removed at the
end; a running Cordon is not touched. The requests go only to these containers, and the app is a small answer inside them. Two things
differ from operation: the general rate limit is raised (otherwise it would answer instead of the firewall), and the certificate is self-signed.

The script ends with 1 when an attack that was stopped before gets through or a harmless request is newly refused, with 2 when the test was not
possible, else with 0. The requests are in [`corpus.mjs`](../tests/waf-results/corpus.mjs). They were written before the first run and are
not adapted to the results: what gets through stays in. New requests are welcome, also ones that make the numbers look worse.
