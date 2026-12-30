// Secrets in WAF hits: when a rule fires on a cookie, a sign-in header or a password-like field, ModSecurity quotes the
// value in its log entry. The dashboard keeps what helps to judge a hit (rule, variable, the pattern that was found) and
// drops the value. In doubt it is hidden: a value too many costs a little context, one too few is somebody's password.
// Pure, used by the parser and once for stored hits (schema step 10). Tested in test/waf-redact.test.ts.
export const HIDDEN = '[hidden]';

/** longest matched pattern that is still shown for a secret variable */
const MAX_PATTERN = 40;
/** a variable name longer than this is not judged but treated as a secret */
const MAX_NAME = 300;

const SECRET_HEADER = /auth|cookie|session|jwt|credential|api[-_]?key|access[-_]?key|token|secret|passw|signature|csrf/i;
// Field names, split into words without digits: "json.user.newPassword2" → json, user, new, password.
// WHOLE: the word is exactly this · END: it ends like this ("userpass", "csrftokens") · PART: this is anywhere in it
const WHOLE = new Set(['pw', 'jwt', 'bearer', 'authorization', 'auth', 'otp', 'totp', 'mfa', 'pin', 'cvv', 'cvc', 'sid', 'mdp', 'senha']);
const END = /(?:token|pwd|pass)s?$/;
const PART = /password|passwd|passwort|kennwort|passphrase|passcode|motdepasse|contrasena|wachtwoord|secret|credential|apikey|privatekey|accesskey|sessionid|creditcard|cardnumber/;
const PAIRS = new Set(['api key', 'access key', 'private key', 'session id', 'card number', 'cc number', 'pass word', 'pass phrase']);

/** is a field with this name likely to hold a password, key or token? Also used for addresses in the abuse report */
export function secretField(name: string): boolean {
  const words = name.normalize('NFD').replace(/\p{M}/gu, '').replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z]+/).filter(Boolean);
  return words.some((w, i) => WHOLE.has(w) || END.test(w) || PART.test(w) || PAIRS.has(`${w} ${words[i + 1] ?? ''}`));
}

/** does this ModSecurity variable ("REQUEST_COOKIES:session", "ARGS:password") hold something nobody should read in a log.
 *  Chained rules put MATCHED_VARS in front of the name ("MATCHED_VARS:ARGS:password"). */
export function isSecretVar(v: string): boolean {
  if (v.length > MAX_NAME) return true;
  const i = v.indexOf(':');
  const kind = (i < 0 ? v : v.slice(0, i)).toUpperCase(), name = i < 0 ? '' : v.slice(i + 1);
  switch (kind) {
    case 'REQUEST_COOKIES': case 'REQUEST_BODY': case 'FULL_REQUEST': case 'RESPONSE_BODY': case 'XML': return true;
    case 'REQUEST_HEADERS': case 'RESPONSE_HEADERS': return name === '' || SECRET_HEADER.test(name);
    case 'ARGS': case 'ARGS_GET': case 'ARGS_POST': return secretField(name);
    case 'MATCHED_VAR': case 'MATCHED_VARS': return name !== '' && isSecretVar(name);
    default: return false;
  }
}

/** The first secret variable that follows `before` in the text; its name ends at `end` (a field name may contain spaces and
 *  colons) or with the text. The value may contain the same words, so every place counts, not only the first.
 *  `at`: where `before` starts · `value`: where the value starts, null = the text ends with the name */
function firstSecret(text: string, before: string, end: string): { at: number; name: string; value: number | null } | null {
  let stop = -1; // the next `end`, looked up once and not for every place (long hostile texts)
  for (let at = text.indexOf(before); at >= 0; at = text.indexOf(before, at + 1)) {
    const from = at + before.length;
    if (stop !== Infinity && stop < from) { const n = text.indexOf(end, from); stop = n < 0 ? Infinity : n; }
    const name = text.slice(from, Math.min(stop, from + MAX_NAME + 1, text.length)).trimEnd();
    if (/^[A-Z_]+(?::|$)/.test(name) && isSecretVar(name)) return { at, name, value: stop === Infinity ? null : stop + end.length };
  }
  return null;
}

const PREFIX = 'Matched Data: ', FOUND = 'found within ', AGAINST = 'against variable `', VALUE = "' (Value: ";

/** Texts of one hit (`details.data` and `details.match`) without the values of secret variables */
export function hideSecretValues(data: string | null, matched: string | null): { data: string | null; matched: string | null } {
  const inData = data ? firstSecret(data, FOUND, ': ') : null;
  const inMatch = matched ? firstSecret(matched, AGAINST, VALUE) : null;
  if (!inData && !inMatch) return { data, matched };
  // where the match quotes a value – of the secret variable, or of another one that holds the same text (TX:1)
  const quoted = matched ? inMatch?.value ?? (matched.includes(VALUE) ? matched.indexOf(VALUE) + VALUE.length : null) : null;

  let d = data;
  if (data && inData) {
    const value = inData.value !== null ? data.slice(inData.value) : quoted !== null ? matched!.slice(quoted).replace(/^`|' ?\)$/g, '') : null;
    let head = data.slice(0, inData.at);
    if (head.startsWith(PREFIX) && partOfSecret(head.slice(PREFIX.length).trimEnd(), value)) head = `${PREFIX}${HIDDEN} `;
    d = `${head}${FOUND}${inData.name}${inData.value !== null ? `: ${HIDDEN}` : ''}`;
  } else if (data && inMatch) {
    d = data.startsWith(`${inMatch.name}=`) ? `${inMatch.name}=${HIDDEN}` : HIDDEN;
  }
  return { data: d, matched: matched && quoted !== null ? `${matched.slice(0, quoted)}${HIDDEN})` : matched };
}

/** a short piece of a longer value says what the rule found; most of the value, or a long piece, is the secret itself.
 *  Text that is not part of the value (libinjection's fingerprint "s&sos") is always kept; `value` null = unknown. */
function partOfSecret(pattern: string, value: string | null): boolean {
  if (pattern === HIDDEN || pattern === '') return false;
  if (pattern.length > MAX_PATTERN || value === null) return true;
  return value.toLowerCase().includes(pattern.toLowerCase()) && pattern.length * 2 > value.length;
}
