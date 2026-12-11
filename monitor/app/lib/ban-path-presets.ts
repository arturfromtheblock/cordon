// Suggestions for ban paths (Bans › Ban paths): groups of paths scanners probe for, added with one click. The first two
// groups are in force on a new installation (the agent's DEFAULT_BAN_PATHS – test/ban-paths.test.ts compares them).
// Every entry passes checkBanPath and no path appears twice. None of them is a path an application behind the edge
// needs (nginx/includes/block-probes.conf closes most of them already, without banning). Pure.
import type { TKey } from './i18n/index.ts';

export interface BanPathPreset {
  id: 'vcs' | 'secrets' | 'wordpress' | 'php' | 'consoles' | 'backups';
  labelKey: TKey;
  paths: readonly string[];
}

export const BP_PRESETS: readonly BanPathPreset[] = [
  { id: 'vcs', labelKey: 'bp.preset.vcs', paths: ['**/.git/', '**/.svn/', '**/.hg/', '**/.bzr/'] },
  {
    id: 'secrets', labelKey: 'bp.preset.secrets',
    paths: ['**/.env', '**/.env.*', '**/.aws/', '**/.ssh/', '**/.docker/', '**/.npmrc', '**/.git-credentials', '**/.htpasswd', '**/id_rsa',
      '**/docker-compose.yml'],
  },
  {
    id: 'wordpress', labelKey: 'bp.preset.wordpress',
    paths: ['/wp-admin/', '/wp-login.php', '/xmlrpc.php', '**/wp-config.php*', '/wp-content/', '/wp-includes/', '/wordpress/'],
  },
  {
    id: 'php', labelKey: 'bp.preset.php',
    paths: ['/phpmyadmin/', '/pma/', '/myadmin/', '**/adminer*.php', '**/phpinfo.php', '/info.php', '**/vendor/phpunit/', '**/eval-stdin.php',
      '/_ignition/'],
  },
  {
    id: 'consoles', labelKey: 'bp.preset.consoles',
    paths: ['/server-status', '/actuator/', '/cgi-bin/', '/manager/html', '/hnap1', '/boaform/', '/solr/', '/owa/', '/ecp/', '/+CSCOE+/',
      '/remote/fgt_lang'],
  },
  { id: 'backups', labelKey: 'bp.preset.backups', paths: ['/*.sql', '/*.sql.gz', '/backup.*', '/dump.*', '/*.bak'] },
];

/** note stored with a rule that came from a suggestion group (same as the agent's default set) */
export const BP_PRESET_NOTE = 'preset';

export const bpPresetById = (id: unknown): BanPathPreset | null => BP_PRESETS.find((p) => p.id === id) ?? null;

/** the paths of a group that are not rules yet (without regard to case) */
export function bpPresetMissing(p: BanPathPreset, have: readonly { path: string }[]): string[] {
  const seen = new Set(have.map((r) => r.path.toLowerCase()));
  return p.paths.filter((x) => !seen.has(x.toLowerCase()));
}
