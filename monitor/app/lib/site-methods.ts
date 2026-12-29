// Request methods a site can allow on top of GET, HEAD, POST and OPTIONS (lib/sites.ts checkMethods and the agent's
// monitor/control/sites.mjs, which renders them). Own file without imports, so the browser (site form) can use it too.
export type ExtraMethod = 'PUT' | 'PATCH' | 'DELETE';
export const EXTRA_METHODS: readonly ExtraMethod[] = ['PUT', 'PATCH', 'DELETE'];
