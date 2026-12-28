# Copy of Fail2Ban's ban database for the backup (bans that still run, and how often an address was banned before).
# backup.sh pipes this file into the running container:  docker exec -i cordon-fail2ban python3 - < fail2ban/db-export.py
import hashlib
import os
import sqlite3
import sys

src = sqlite3.connect('file:%s?mode=ro' % os.environ.get('F2B_DB', '/data/db/fail2ban.sqlite3'), uri=True, timeout=10)
copy = sqlite3.connect(':memory:')
src.backup(copy)
if copy.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
    sys.exit('the ban database is damaged')
data = copy.serialize()
sys.stdout.buffer.write(data)
sys.stdout.buffer.flush()
print('ok', hashlib.sha256(data).hexdigest(), len(data), file=sys.stderr)
