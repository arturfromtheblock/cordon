// Suggested threat lists (Threat lists › Add). Pure – also read by the schema step that turns the Tor list on by default.
/** hours between two downloads of a list */
export const INTERVALS = [1, 2, 4, 6, 12, 24, 48, 168];
export type PresetId = 'firehol' | 'ipsum' | 'spamhaus' | 'blocklistde' | 'cins' | 'tor';
/** suggested lists; the description of each is the dictionary text `tla.preset.<id>` */
export const PRESETS: { id: PresetId; name: string; url: string; interval_h: number }[] = [
  { id: 'firehol', name: 'FireHOL level 1', url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset', interval_h: 24 },
  { id: 'ipsum', name: 'IPsum level 3', url: 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt', interval_h: 24 },
  { id: 'spamhaus', name: 'Spamhaus DROP', url: 'https://www.spamhaus.org/drop/drop.txt', interval_h: 12 },
  { id: 'blocklistde', name: 'blocklist.de (all)', url: 'https://lists.blocklist.de/lists/all.txt', interval_h: 6 },
  { id: 'cins', name: 'CINS Army', url: 'https://cinsscore.com/list/ci-badguys.txt', interval_h: 6 },
  { id: 'tor', name: 'Tor exit nodes', url: 'https://check.torproject.org/torbulkexitlist', interval_h: 1 },
];
