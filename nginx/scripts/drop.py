#!/usr/bin/env python3
# Early drop (Cordon → Bans → Attack protection): keeps banned addresses away from nginx altogether. nginx closes a banned
# address only after the TLS handshake, which costs far more than the request itself; here every banned address gets a
# "blackhole" route in the network namespace of the nginx container, so its first packet (SYN) is thrown away by the kernel.
# Plain routes work on every kernel (also on old kernels without nftables or ipset) and touch nothing outside that container.
#
# An address that holds more than MAX_CONN connections at once is dropped the same way for BUSY_S seconds: nginx can only count
# connections that have sent a complete request, so idle ones could otherwise use up all it has.
#
# Runs in the container "cordon-drop", which the control agent creates and removes (server.mjs): image of Fail2Ban, network of
# nginx, no capability but NET_ADMIN, read-only. Reads:
#   control/drop.txt        first line "on" while addresses are to be dropped; the agent touches the file every minute. Missing,
#                           "off" or older than STALE_S: every route is removed (an agent that is gone never leaves a lock behind)
#   blocklist/*.conf        the block lists nginx reads
#   control/allowlist.conf  addresses with the flag "b" are never dropped
#   control/drop-keep.txt   addresses nginx itself has to reach (targets of the sites, DNS) and the networks of a protection
#                           service in front, written by the agent
# Never dropped: anything that is not a public address, and the name servers of the container.
import ipaddress
import os
import re
import signal
import socket
import struct
import sys
import time

CONTROL = os.environ.get('CONTROL_DIR', '/etc/nginx/control')
BLOCK = os.environ.get('BLOCKLIST_DIR', '/etc/nginx/blocklist')
LISTS = ('fail2ban.conf', 'fail2ban-permanent.conf', 'manual.conf', 'threat.conf')
STALE_S = 600
EVERY_S = 2
MAX_ROUTES = 200000
MAX_CONN = 300  # a large office behind one address stays far below: a browser needs one to six per site
BUSY_S = 600
BUSY_MAX = 5000
PORTS = ('0050', '01BB')  # nginx's own, 80 and 443, as /proc/net/tcp writes them
MAX_BYTES = 32 * 1024 * 1024
PROTO = 186  # marks our routes ("ip route" shows "proto 186"): only these are ever removed

RTM_NEWROUTE, RTM_DELROUTE, RTM_GETROUTE = 24, 25, 26
NLM_REQUEST, NLM_ACK, NLM_DUMP, NLM_REPLACE, NLM_CREATE = 1, 4, 0x300, 0x100, 0x400
RT_TABLE_MAIN, RTN_BLACKHOLE = 254, 6
ENOENT, ESRCH = 2, 3


def log(*a):
    print('[cordon-drop]', *a, flush=True)


def read(path, links=False):
    """text of a regular file; '' when it is missing. Links are not followed unless `links`."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | (0 if links else os.O_NOFOLLOW))
    except FileNotFoundError:
        return ''
    with os.fdopen(fd, encoding='utf-8', errors='replace') as f:
        return f.read(MAX_BYTES)


def net(text):
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def listed(text):
    """networks of an nginx geo list ("<cidr> <value>;"); an entry of value 0 lists nothing"""
    out = set()
    for m in re.finditer(r'^[ \t]*([0-9A-Fa-f:./]+)[ \t]+"?([^";\s]*)"?;', text, re.M):
        n = net(m[1])
        if n is not None and m[2] != '0':
            out.add(n)
    return out


def allowed(text):
    return {n for m in re.finditer(r'^[ \t]*([0-9A-Fa-f:./]+)[ \t]+"([a-z]*)";', text, re.M) if 'b' in m[2] and (n := net(m[1]))}


def public(n):
    """a network whose addresses may be dropped: public, and no broader than an entry of a list has reason to be"""
    if n.prefixlen < (8 if n.version == 4 else 16) or n.network_address.is_multicast or not n.network_address.is_global or not n.broadcast_address.is_global:
        return False
    return n.version == 4 or not n.network_address.ipv4_mapped


def plan(lists, keep):
    """what to drop: the networks of the lists (sets of public ones) without those that overlap an address to keep"""
    out = set().union(*lists)
    for k in keep:
        if k is None:
            continue
        for p in range(k.prefixlen + 1):
            out.discard(k.supernet(new_prefix=p))
        if k.prefixlen < k.max_prefixlen:
            out = {n for n in out if n.version != k.version or not n.subnet_of(k)}
    return out


def peers(text, v6):
    """remote addresses of the visitors' connections in /proc/net/tcp, counted. Only established ones: a half-open one does not
    prove that the address is real, anybody could have another address dropped. Only those to nginx's own ports: its
    connections to the applications are not visitors"""
    out = {}
    for line in text.split('\n')[1:]:
        f = line.split()
        if len(f) < 4 or f[3] != '01' or f[1].rsplit(':', 1)[-1] not in PORTS:
            continue
        h = f[2].split(':')[0]
        out[h] = out.get(h, 0) + 1
    res = {}
    for h, n in out.items():
        # the kernel prints 32-bit words in the byte order of the machine
        raw = b''.join(struct.pack('=I', int(h[i:i + 8], 16)) for i in range(0, len(h), 8))
        ip = ipaddress.ip_address(raw)
        if v6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        res[ip] = res.get(ip, 0) + n
    return res


class Routes:
    def __init__(self):
        self.s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        self.s.settimeout(10)
        self.s.bind((0, 0))
        self.seq = 0

    def message(self, kind, flags, n):
        self.seq += 1
        fam = socket.AF_INET if n.version == 4 else socket.AF_INET6
        dst = n.network_address.packed
        body = struct.pack('=BBBBBBBBI', fam, n.prefixlen, 0, 0, RT_TABLE_MAIN, PROTO, 0, RTN_BLACKHOLE, 0)
        body += struct.pack('=HH', 4 + len(dst), 1) + dst
        return struct.pack('=IHHII', 16 + len(body), kind, NLM_REQUEST | NLM_ACK | flags, self.seq, 0) + body

    def send(self, kind, flags, nets, ignore=()):
        """one message per network, answers read in small batches; returns the networks the kernel refused"""
        bad = set()
        nets = list(nets)
        for i in range(0, len(nets), 100):
            part = nets[i:i + 100]
            first = self.seq + 1
            self.s.send(b''.join(self.message(kind, flags, n) for n in part))
            left = len(part)
            while left:
                data = self.s.recv(1 << 18)
                while len(data) >= 16:
                    size, typ, _, seq = struct.unpack_from('=IHHI', data)
                    if typ == 2 and seq >= first:
                        left -= 1
                        code = -struct.unpack_from('=i', data, 16)[0]
                        if code and code not in ignore:
                            bad.add(part[seq - first])
                    data = data[(size + 3) & ~3:]
        return bad

    def add(self, nets):
        return self.send(RTM_NEWROUTE, NLM_CREATE | NLM_REPLACE, nets)

    def remove(self, nets):
        return self.send(RTM_DELROUTE, 0, nets, (ENOENT, ESRCH))

    def ours(self):
        """our routes in the kernel (left by an earlier run)"""
        out = set()
        for fam, size in ((socket.AF_INET, 4), (socket.AF_INET6, 16)):
            self.seq += 1
            self.s.send(struct.pack('=IHHII', 28, RTM_GETROUTE, NLM_REQUEST | NLM_DUMP, self.seq, 0) + struct.pack('=BBBBBBBBI', fam, 0, 0, 0, 0, 0, 0, 0, 0))
            done = False
            while not done:
                data = self.s.recv(1 << 18)
                while len(data) >= 16:
                    n, typ = struct.unpack_from('=IH', data)
                    if typ in (2, 3):
                        done = True
                        break
                    f, plen, _, _, _, proto, _, kind = struct.unpack_from('=BBBBBBBB', data, 16)
                    if typ == RTM_NEWROUTE and f == fam and proto == PROTO and kind == RTN_BLACKHOLE:
                        at = 28
                        while at + 4 <= n:
                            l, t = struct.unpack_from('=HH', data, at)
                            if l < 4:
                                break
                            if t == 1:
                                out.add(ipaddress.ip_network((data[at + 4:at + 4 + size], plen)))
                            at += (l + 3) & ~3
                    data = data[(n + 3) & ~3:]
        return out


def active(now):
    p = os.path.join(CONTROL, 'drop.txt')
    try:
        return read(p).split('\n')[0].strip() == 'on' and abs(now - os.stat(p).st_mtime) < STALE_S
    except OSError:
        return False


def stamp(path):
    try:
        st = os.lstat(path)
        return st.st_ino, st.st_size, st.st_mtime_ns
    except OSError:
        return None


class Lists:
    """the lists, parsed again only when a file has changed (threat lists have tens of thousands of lines)"""

    def __init__(self):
        self.files = {}
        self.sets = {}
        self.last = None
        self.keep = set()
        self.out = set()

    def wanted(self):
        paths = [os.path.join(BLOCK, f) for f in LISTS]
        others = [os.path.join(CONTROL, 'allowlist.conf'), os.path.join(CONTROL, 'drop-keep.txt'), '/etc/resolv.conf']
        now = [stamp(p) for p in paths + others]
        if now == self.last:
            return self.out
        for p, st in zip(paths, now):
            if p not in self.files or self.files[p] != st:
                self.sets[p] = {n for n in listed(read(p)) if public(n)}
                self.files[p] = st
        self.keep = allowed(read(others[0]))
        self.keep |= {net(x) for x in read(others[1]).split()}
        # Docker's own resolver asks the real name servers from this network; it names them in a comment
        self.keep |= {net(x) for x in re.findall(r'[0-9A-Fa-f.:]{3,}', read(others[2], links=True))}  # a link on many systems
        self.keep.discard(None)
        out = plan(self.sets.values(), self.keep)
        if len(out) > MAX_ROUTES:
            log(f'{len(out)} networks listed – only {MAX_ROUTES} are dropped early, nginx closes the rest')
            out = set(sorted(out, key=lambda n: (n.version, n.network_address, n.prefixlen))[:MAX_ROUTES])
        self.last, self.out = now, out
        return out


def busy(now, until, keep):
    """addresses with too many connections: {network: dropped until}"""
    until = {n: t for n, t in until.items() if t > now}
    for f in ('tcp', 'tcp6'):
        for ip, count in peers(read(f'/proc/net/{f}'), f == 'tcp6').items():
            n = ipaddress.ip_network(ip)
            if count > MAX_CONN and n not in until and len(until) < BUSY_MAX and public(n) and not any(k.version == n.version and n.subnet_of(k) for k in keep):
                log(f'{ip} holds {count} connections – dropped for {BUSY_S // 60} minutes')
                until[n] = now + BUSY_S
    return until


def main():
    routes = Routes()
    lists = Lists()
    have = routes.ours()
    many = {}
    stop = []
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: stop.append(1))
    said, refused = None, set()
    while not stop:
        try:
            now = time.time()
            want = set()
            if active(now):
                want = set(lists.wanted())
                many = busy(now, many, lists.keep)
                want |= many.keys()
            else:
                many = {}
            gone, new = have - want, want - have
            if gone or new:
                routes.remove(gone)
                refused = (refused & want) | routes.add(new)
                have = want
            # read by the agent (protect.mjs, dropFigures)
            text = f'state: {len(have) - len(many)} networks, {len(many)} busy addresses, {len(refused)} refused'
            if text != said:
                log(text)
                said = text
        except OSError as e:
            if str(e) != said:
                log('ERROR:', e)
                said = str(e)
            # an answer may still be on its way: start over with a socket of its own and what the kernel really has
            routes = Routes()
            have = routes.ours()
        for _ in range(EVERY_S * 5):
            if stop:
                break
            time.sleep(0.2)
    routes.remove(have)
    log('stopped – no address is dropped early any more')


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'plan':  # test: print what would be dropped
        print('\n'.join(sorted(map(str, Lists().wanted()))))
    else:
        main()
