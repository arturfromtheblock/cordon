import Link from 'next/link';
import { countryName, flagEmoji } from '@/lib/country';
import { getT } from '@/lib/i18n/server';

/** IP as link to the IP profile, with the country's flag in front (server component: the name follows the person's language).
 *  The flag says the country – no code after the address (Artur, 03.11.); screen readers get the country name. */
export async function Ip({ ip, cc }: { ip: string; cc?: string | null }) {
  const { locale } = await getT();
  const flag = flagEmoji(cc);
  return (
    <span className="nowrap">
      {flag ? <span className="flag" title={countryName(cc, locale)} role="img" aria-label={countryName(cc, locale)}>{flag} </span> : null}
      <Link href={`/ip/${encodeURIComponent(ip)}`} className="ipl">{ip}</Link>
    </span>
  );
}
