# Gate of the jail "cordon-recidive" (ignorecommand in jail.d/cordon.local), run by Fail2Ban for every ban the jail's
# filter counts:  python3 /data/action.d/cordon-recidive-gate.py <ip> <jail of the ban> <findtime of cordon-recidive>
# Exit 1: the ban counts towards a permanent ban – Fail2Ban's database holds a ban of the same address by a different
#         one of the jails below within the window (two kinds of trigger).
# Exit 0: the ban is not counted (Fail2Ban treats the address as ignored for this one line). Also on any error, so a
#         broken gate never makes a ban permanent. Bans of the jails *-xs and "cordon-decoy-br" are never read (requests
#         a browser sent: they must not lead to a permanent ban).
# Read only, parameters bound – nothing from the log line reaches the query as SQL.
import re
import sqlite3
import sys
import time

DB = '/data/db/fail2ban.sqlite3'
JAILS = ('cordon-probe', 'cordon-notfound', 'cordon-limit', 'cordon-auth', 'cordon-modsec', 'cordon-trap', 'cordon-decoy')
UNIT = {'': 1, 's': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}


def window(text):
    """Fail2Ban time as the policy writes it ("7d", "10080m", "604800"); 7 days for anything else"""
    m = re.fullmatch(r'\s*(\d{1,7})\s*([smhdw]?)\s*', text or '')
    return int(m.group(1)) * UNIT[m.group(2)] if m else 7 * 86400


def main(argv):
    if len(argv) < 3 or argv[2] not in JAILS:
        return 0
    ip, jail = argv[1], argv[2]
    since = time.time() - window(argv[3] if len(argv) > 3 else '')
    con = sqlite3.connect('file:%s?mode=ro' % DB, uri=True, timeout=10)
    try:
        q = 'SELECT 1 FROM bans WHERE ip = ? AND jail <> ? AND jail IN (%s) AND timeofban > ? LIMIT 1' % ','.join('?' * len(JAILS))
        row = con.execute(q, (ip, jail) + JAILS + (since,)).fetchone()
    finally:
        con.close()
    return 1 if row else 0


if __name__ == '__main__':
    try:
        code = main(sys.argv)
    except Exception as e:  # never a permanent ban because of an error
        sys.stderr.write('cordon-recidive-gate: %s\n' % type(e).__name__)
        code = 0
    sys.exit(code)
