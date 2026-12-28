// Suggestions for ban paths (Bans › Ban paths): groups of paths scanners probe for, added with one click. The first two
// groups are in force on a new installation (the agent's DEFAULT_BAN_PATHS – test/ban-paths.test.ts compares them).
// Every entry passes checkBanPath, no path appears twice and all groups together leave room for own rules (MAX_BAN_PATHS).
// The groups up to 'ai' hold no path an application behind the edge needs (nginx/includes/block-probes.conf closes many of
// them already, without banning); 'apis' is for installations whose applications offer none of these interfaces.
// Left out on purpose: /autodiscover/ (Outlook asks every mail domain for it), /ads.txt, /security.txt and /.well-known/
// (ordinary crawlers), "*.zip" in general (exports). Pure.
import type { TKey } from './i18n/index.ts';

export interface BanPathPreset {
  id: 'vcs' | 'secrets' | 'wordpress' | 'php' | 'consoles' | 'backups' | 'scripts' | 'credentials' | 'archives' | 'products' | 'ai' | 'apis';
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
  {
    id: 'scripts', labelKey: 'bp.preset.scripts',
    paths: [
      '**/*.php', '**/*.php5', '**/*.php7', '**/*.phtml', '**/*.asp', '**/*.aspx', '**/*.ashx', '**/*.asmx', '**/*.jsp',
      '**/*.cgi', '**/*.cfm', '**/config.php*',
    ],
  },
  {
    id: 'credentials', labelKey: 'bp.preset.credentials',
    paths: [
      '**/*.env', '**/.envs/', '**/.azure/', '**/.config/', '**/.kube/', '**/.terraform/', '**/.serverless/', '**/.vscode/',
      '**/.idea/', '**/.DS_Store', '**/.netrc', '**/.pgpass', '**/.my.cnf', '**/.pypirc', '**/.s3cfg', '**/.dockercfg',
      '**/.bash_history', '**/.htaccess', '**/.gitmodules', '**/.gitlab-ci.yml', '**/id_ed25519', '**/rootkey.csv',
      '**/credentials.json', '**/client_secrets.json', '**/secrets.json', '**/secrets.yml', '**/service-account*.json',
      '**/service_account*.json', '**/serviceaccount*.json', '**/gcp*.json', '**/firebase*.json', '**/google-*.json',
      '**/sa-key.json', '**/appsettings*.json', '**/aws-exports.js', '**/serverless.yml', '**/terraform.tfstate',
      '**/terraform.tfvars', '**/docker-compose*.yml', '**/config/parameters.yml', '**/config/database.yml', '**/web.config*',
      '**/laravel.log', '**/etc/passwd', '**/proc/self/', '/@fs/',
    ],
  },
  {
    id: 'archives', labelKey: 'bp.preset.archives',
    paths: [
      '**/*.sql', '**/*.bak', '**/*.swp', '/*.tar', '/*.tar.gz', '/*.tgz', '/*.rar', '/*.7z', '/*.war', '/backup/', '/backups/',
      '/backups.zip', '/www.zip', '/wwwroot.zip', '/web.zip', '/website.zip', '/html.zip', '/public_html.zip', '/htdocs.zip',
      '/data.zip', '/database.zip', '/db.zip', '/src.zip', '/source.zip', '/old.zip', '/site.zip',
    ],
  },
  {
    id: 'products', labelKey: 'bp.preset.products',
    paths: [
      '/sdk/', '/evox/', '/geoserver/', '/containers/json', '/_profiler/', '/telescope/', '/jenkins/', '/nacos/', '/druid/',
      '/jolokia/', '/nifi/', '/nifi-api/', '/confluence/', '/pandora_console/', '/officescan/', '/cfide/', '/administrator/',
      '/typo3/', '/magento_version', '/server-info', '/nginx_status', '/phpinfo', '/GponForm/', '/upnp/', '/webui/',
      '/webpages/', '/manage/account/login', '/dana-na/', '/dana-cached/', '/global-protect/',
      '/vpn/', '/remote/login', '/sslvpn/', '/_all_dbs', '/_cat/', '/v2/_catalog', '/wsman', '/aspnet_client/',
      '/config_dump',
    ],
  },
  {
    id: 'ai', labelKey: 'bp.preset.ai',
    paths: [
      '**/.claude/', '**/.cursor/', '**/.mcp/', '**/.mcp.json', '**/mcp.json', '**/mcp_config.json', '**/.windsurf/',
      '**/.codex/', '**/.openclaw/',
    ],
  },
  {
    id: 'apis', labelKey: 'bp.preset.apis',
    paths: [
      '/mcp', '/api/mcp', '/sse', '/v1/models', '/api/tags', '/swagger/', '**/swagger.json', '/graphql',
    ],
  },
];

/** note stored with a rule that came from a suggestion group (same as the agent's default set) */
export const BP_PRESET_NOTE = 'preset';

export const bpPresetById = (id: unknown): BanPathPreset | null => BP_PRESETS.find((p) => p.id === id) ?? null;

/** the paths of a group that are not rules yet (without regard to case) */
export function bpPresetMissing(p: BanPathPreset, have: readonly { path: string }[]): string[] {
  const seen = new Set(have.map((r) => r.path.toLowerCase()));
  return p.paths.filter((x) => !seen.has(x.toLowerCase()));
}
