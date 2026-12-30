import type { IconName } from '@/lib/nav';

// Own icon set for the navigation: 24 grid, 1.8 stroke, round ends; the filled "signal dot" echoes the logo.
const P: Record<IconName, React.ReactNode> = {
  radar: <><circle cx="12" cy="12" r="8.5" /><circle cx="12" cy="12" r="4.5" /><path d="M12 12 18 6" /><circle cx="16.6" cy="9.2" r="1.3" className="f" /></>,
  traffic: <><path d="M3 7h12" /><path d="M3 12h18" /><path d="M3 17h9" /><circle cx="18.5" cy="7" r="1.6" className="f" /><circle cx="15" cy="17" r="1.6" className="f" /></>,
  shield: <><path d="M12 3 5 6v5.5c0 4.3 3 7.8 7 9.5 4-1.7 7-5.2 7-9.5V6Z" /><path d="M9 12h6" /></>,
  control: <><rect x="3" y="6" width="18" height="12" rx="6" /><circle cx="15" cy="12" r="3" className="f" /></>,
  bans: <><circle cx="12" cy="12" r="8.5" /><path d="m6 18 12-12" /></>,
  more: <><rect x="4" y="4" width="6.5" height="6.5" rx="2" /><rect x="13.5" y="4" width="6.5" height="6.5" rx="2" /><rect x="4" y="13.5" width="6.5" height="6.5" rx="2" /><rect x="13.5" y="13.5" width="6.5" height="6.5" rx="2" /></>,
  search: <><circle cx="11" cy="11" r="6.5" /><path d="m16 16 4.5 4.5" /></>,
  globe: <><circle cx="12" cy="12" r="8.5" /><path d="M3.5 12h17" /><path d="M12 3.5c2.5 2.6 3.5 5.4 3.5 8.5s-1 5.9-3.5 8.5c-2.5-2.6-3.5-5.4-3.5-8.5s1-5.9 3.5-8.5Z" /></>,
  alert: <><path d="M12 4 21 19.5H3Z" /><path d="M12 10v4.5" /><circle cx="12" cy="17" r=".9" className="f" /></>,
  list: <><path d="M9 7h11" /><path d="M9 12h11" /><path d="M9 17h11" /><circle cx="5" cy="7" r="1.2" className="f" /><circle cx="5" cy="12" r="1.2" className="f" /><circle cx="5" cy="17" r="1.2" className="f" /></>,
  gear: <><circle cx="12" cy="12" r="3" /><path d="M12 3v2.5M12 18.5V21M3 12h2.5M18.5 12H21M5.6 5.6l1.8 1.8M16.6 16.6l1.8 1.8M5.6 18.4l1.8-1.8M16.6 7.4l1.8-1.8" /></>,
  fw: <><path d="M12 3 5 6v5.5c0 4.3 3 7.8 7 9.5 4-1.7 7-5.2 7-9.5V6Z" /><path d="m12 8-2 4h4l-2 4" /></>,
  lock: <><rect x="5" y="10.5" width="14" height="10" rx="2.5" /><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5" /></>,
  unlock: <><rect x="5" y="10.5" width="14" height="10" rx="2.5" /><path d="M8 10.5V8a4 4 0 0 1 7.6-1.7" /></>,
  wrench: <path d="M14.5 4.5a4.5 4.5 0 0 0-4.3 5.9L4 16.6 7.4 20l6.2-6.2a4.5 4.5 0 0 0 5.9-4.3l-2.7 2.7-3-.6-.6-3Z" />,
  restart: <><path d="M20 12a8 8 0 1 1-2.3-5.7" /><path d="M20 4v4.5h-4.5" /></>,
  sites: <><rect x="3.5" y="4" width="17" height="6.5" rx="2" /><rect x="3.5" y="13.5" width="17" height="6.5" rx="2" /><circle cx="7.5" cy="7.25" r="1.2" className="f" /><circle cx="7.5" cy="16.75" r="1.2" className="f" /><path d="M11 7.25h6M11 16.75h6" /></>,
  x: <path d="m6 6 12 12M18 6 6 18" />,
  info: <><circle cx="12" cy="12" r="8.5" /><path d="M12 11v5.5" /><circle cx="12" cy="7.8" r="1.1" className="f" /></>,
  chevron: <path d="m6 9 6 6 6-6" />,
  check: <path d="m5 12.5 4.5 4.5L19 7.5" />,
};

export function NavIcon({ name, size = 24 }: { name: IconName; size?: number }) {
  return <svg className="nav-ic" width={size} height={size} viewBox="0 0 24 24" aria-hidden="true" focusable="false">{P[name]}</svg>;
}
