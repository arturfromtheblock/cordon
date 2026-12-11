// Own, reserved and local addresses – shown as LAN/VPN and never sent to outside lookups (RDAP). Covers the other
// spellings of the same address too: IPv4-mapped IPv6 (::ffff:10.0.0.1, ::ffff:a00:1), zone suffixes (fe80::1%eth0),
// upper case and the long form (0:0:0:0:0:0:0:1). Pure, tested in test/ip-private.test.ts.
import net from 'node:net';

const list = new net.BlockList();
for (const [a, p] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.168.0.0', 16]] as const) list.addSubnet(a, p, 'ipv4');
for (const [a, p] of [['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10]] as const) list.addSubnet(a, p, 'ipv6');

export function isPrivate(ip: string): boolean {
  let s = (ip || '').trim();
  const zone = s.indexOf('%');
  if (zone >= 0) s = s.slice(0, zone);
  if (net.isIPv4(s)) return list.check(s, 'ipv4');
  if (net.isIPv6(s)) return list.check(s, 'ipv6'); // also checks IPv4-mapped addresses against the IPv4 rules
  return false;
}
