// The address of a site's edit view: /sites?site=<id>, with &tab=<section> unless it is the overview.
import type { SectionKey } from './site-sections.ts';

export const siteHref = (id: string, section: SectionKey = 'overview'): string =>
  `/sites?${new URLSearchParams({ site: id, ...(section === 'overview' ? {} : { tab: section }) })}`;
