import { execFileSync } from 'node:child_process';
import { appendFileSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

export const services = ['auth-api', 'mail-api', 'secops-api', 'dataops-api', 'govops-api', 'aiops-api', 'finops-api', 'council-api', 'automations-api', 'operate-api', 'threatops-api', 'spyshield-api', 'spyshield-business-api'];
export const apps = ['auto', 'council', 'secops', 'deceng', 'atlas', 'mail', 'spyshield', 'operate', 'labs', 'godseye'];
const activeApis = ['secops-api', 'council-api', 'automations-api', 'mail-api', 'operate-api'];
const pages = {
  auto: /^app\/automation\.html$/,
  council: /^app\/council\.html$/,
  secops: /^app\/(?:(?:monitor|secops-search|marketplace|connectors)\.html|basyrix-hub\.mjs)$/,
  deceng: /^app\/fabric\.html$/,
  mail: /^app\/(?:mail(?:-admin)?\.html|secure\.html|mail-crypto\.js)$/,
  spyshield: /^app\/(?:spyshield[^/]*|spyshield-web\/.*|downloads\/.*)$/,
  operate: /^app\/operate\.html$/,
  labs: /^app\/labs\.html$/,
};
const pageSuites = {
  'app-menu': /^(?:app\/(?:automation|connectors|council|fabric|labs|mail(?:-admin)?|marketplace|monitor|operate|spyshield(?:-godseye)?)\.html|design\/app-menu\/)/,
  automation: /^app\/automation\.html$/,
  'connector-settings': /^(?:frontends\/(?:secops\/src|shared)\/|services\/shared\/auth\/permissions\.ts$)/,
  council: /^app\/council\.html$/,
  fabric: /^app\/(?:fabric|index)\.html$/,
  hub: /^app\/(?:connectors\.html|marketplace\.html|secops-search\.html|basyrix-hub\.mjs)$/,
  index: /^app\/(?:automation|fabric|index)\.html$/,
  'labs-console': /^(?:app\/labs\.html|frontends\/labs\/src\/console)/,
  labs: /^app\/labs\.html$/,
  login: /^app\/login\.html$/,
  mail: /^app\/(?:mail\.html|secure\.html|mail-crypto\.js)$/,
  'mail-admin': /^app\/mail-admin\.html$/,
  monitor: /^app\/(?:monitor\.html|basemap\/)/,
  'monitor-cspm': /^app\/monitor\.html$/,
  'settings-delete': /^(?:frontends\/(?:secops\/src|shared)\/|services\/shared\/auth\/permissions\.ts$)/,
  spyshield: /^app\/spyshield\.html$/,
  'spyshield-protection': /^app\/(?:spyshield-protection\.html|spyshield\.html)$/,
  'spyshield-godseye': /^app\/(?:spyshield-godseye\.html|spyshield-web\/|basemap\/)/,
  walk: /^app\/walk\.html$/,
};

function selectPageSpecs(paths, full) {
  if (full) return null;
  const selected = new Set();
  for (const path of paths) {
    const direct = /^app\/test\/([\w-]+)\.spec\.ts$/.exec(path);
    if (direct) {
      if (direct[1] !== 'mail-pqc') selected.add(direct[1]);
      continue;
    }
    let matched = false;
    for (const [suite, pattern] of Object.entries(pageSuites)) {
      if (pattern.test(path)) { selected.add(suite); matched = true; }
    }
    if (path === 'app/playwright.mail-pqc.config.ts' || path.startsWith('app/hub-evidence/')) continue;
    // Treat an unclassified app file or helper as shared so new coverage is picked up.
    if (path.startsWith('app/') && !matched) return null;
  }
  return [...selected].sort().map(name => name + '.spec.ts');
}

const checkNames = ['design', 'rust', 'portal', 'cspm', 'pages', 'mailPqc', 'android', 'marketing', 'atlas', 'labs', 'godseye', 'desktop', 'browser', 'search', 'workflows'];

// Keep deployment ownership here: parked TS services are tested but never newly deployed.
export function planChanges(paths, { all = false } = {}) {
  const has = pattern => all || paths.some(path => pattern.test(path));
  const checks = Object.fromEntries(checkNames.map(name => [name, false]));
  // Planner edits run the wiring checks and planner tests alongside the affected product suites.
  const ciAll = all || has(/^\.github\/workflows\/(?:ci|changes)\.yml$/);
  const patternTooling = has(/^integrations\/path-patterns\//);
  const shared = has(/^services\/shared\//);
  const sharedFrontend = has(/^frontends\/shared\//);
  const sharedWeb = shared || has(/^(?:frontends\/shared\/|app\/(?:login\.html|access-denied\.html|_headers|\.assetsignore|[^/]+\.(?:png|ico|svg))$)/);
  const selectedApps = apps.filter(app => sharedWeb || has(new RegExp(`^frontends/${app}/`)) || (pages[app] && has(pages[app])));
  // A new shared asset cannot be silently omitted. Test/config files do not deploy.
  const unknownAsset = paths.some(path => path.startsWith('app/') &&
    !/^app\/(?:test\/|package(?:-lock)?\.json$|playwright[^/]*$)/.test(path) &&
    !Object.values(pages).some(pattern => pattern.test(path)));
  if (unknownAsset) for (const app of apps) if (!selectedApps.includes(app)) selectedApps.push(app);
  if (has(/^soc-response-atlas\//) && !selectedApps.includes('atlas')) selectedApps.push('atlas');
  const cspm = has(/^services\/secops-portal\/(?:src\/cspm\/|test\/(?:.*cspm|seed-floci)|package(?:-lock)?\.json)/);
  if (cspm && !selectedApps.includes('labs')) selectedApps.push('labs');
  // These files are actual build inputs, as well as generated app assets.
  if (has(/^design\//) && !selectedApps.includes('atlas')) selectedApps.push('atlas');
  const selectedServices = services.filter(service => shared || patternTooling || has(new RegExp(`^services/${service}/`)) ||
    (service === 'spyshield-business-api' && has(/^services\/spyshield-api\//)) ||
    (service === 'mail-api' && has(/^scripts\/(?:build-mail-crypto|prove-mail-pqc)\.mjs$/)));
  const rustShared = has(/^rust\/(?:basyrix-(?:auth|http)\/|Cargo(?:\.toml|\.lock)$|rust-toolchain[^/]*$|\.cargo\/)/);
  const endpoint = rustShared || has(/^rust\/spyshield-api\//);
  const siemSchema = has(/^services\/secops-portal\/src\/siem-log-columns\.json$/);
  const secops = rustShared || siemSchema || has(/^(?:rust\/secops-data\/|integrations\/catalog\.json$)/);
  checks.design = sharedWeb || has(/^(?:app\/|frontends\/|marketing\/|design\/|soc-response-atlas\/|scripts\/(?:build-icons|build-app-menu|check-design-rules)\.mjs|scripts\/test\/frontend-gate\.test\.mjs)/);
  checks.rust = shared || siemSchema || has(/^(?:integrations\/catalog\.json$|rust\/|services\/(?:auth-api|automations-api|spyshield-api|spyshield-business-api|contract-tests)\/)/);
  checks.portal = shared || patternTooling || has(/^services\/secops-portal\//);
  checks.cspm = cspm || patternTooling;
  const browserInputs = has(/^(?:app\/(?:playwright\.config\.ts|package(?:-lock)?\.json)$|scripts\/test\/serve-app\.mjs$)/);
  const pageSpecs = selectPageSpecs(paths, ciAll || browserInputs);
  const fullMenu = pageSpecs === null || has(/^(?:design\/app-menu\/|app\/test\/app-menu\.spec\.ts$)/);
  const menuPages = fullMenu ? null : paths.filter(path => path.startsWith('app/') && pageSuites['app-menu'].test(path))
    .map(path => path.slice('app/'.length));
  checks.pages = pageSpecs === null || pageSpecs.length > 0;
  checks.mailPqc = ciAll || browserInputs || has(/^app\/(?:mail\.html|secure\.html|mail-crypto\.js|playwright\.mail-pqc\.config\.ts|test\/mail-pqc\.spec\.ts)$/);
  checks.android = has(/^mobile\/spyshield-android\//);
  checks.marketing = patternTooling || has(/^(?:marketing\/|integrations\/catalog\.json$)/);
  checks.atlas = sharedWeb || has(/^(?:soc-response-atlas\/|frontends\/atlas\/|design\/|scripts\/test\/atlas-report-store)/);
  checks.labs = shared || sharedFrontend || cspm || patternTooling || has(/^frontends\/labs\//);
  checks.godseye = shared || sharedFrontend || patternTooling || has(/^frontends\/godseye\//);
  checks.desktop = has(/^(?:agents\/shield-desktop\/|rust\/spyshield-api\/src\/endpoint\.rs$|\.github\/workflows\/shield-endpoint\.yml$)/);
  checks.browser = sharedWeb || has(/^(?:extensions\/shield-browser\/|app\/spyshield-protection\.html$|frontends\/spyshield\/|rust\/spyshield-api\/src\/endpoint\.rs$|scripts\/test\/shield-protection|\.github\/workflows\/shield-endpoint\.yml$)/);
  checks.search = sharedWeb || has(/^(?:app\/secops-search\.html$|frontends\/secops\/|scripts\/test\/secops-search|\.github\/workflows\/secops-data\.yml$)/);
  checks.workflows = has(/^(?:\.github\/workflows\/|scripts\/ci\/|scripts\/test\/ci-plan\.test\.mjs$)/);
  if (ciAll) for (const key of checkNames) checks[key] = true;
  const frontendChecks = ciAll ? apps.filter(app => !['labs', 'godseye'].includes(app)) : selectedApps.filter(app => !['labs', 'godseye'].includes(app));
  const workflow = name => has(new RegExp(`^\\.github/workflows/${name}\\.yml$`));
  const deployAll = all || workflow('deploy-workers');
  const web = app => deployAll || selectedApps.includes(app);
  const shieldWorkflow = workflow('deploy-shield');
  const secopsWorkflow = workflow('deploy-secops-data');
  const provisioning = has(/^(?:scripts\/rotate-secops-ingest-key\.sh$|docs\/security\/production-mldsa-deployment\.json$)/);
  const deploy = {
    apis: activeApis.filter(api => deployAll || shared || has(new RegExp(`^services/${api}/`))),
    marketing: deployAll || patternTooling || has(/^(?:marketing\/|integrations\/catalog\.json$)/) || workflow('deploy-marketing'),
    portal: deployAll || shared || has(/^services\/secops-portal\//),
    auth: deployAll || shared || has(/^services\/auth-api\//),
    apps: apps.filter(app => !['spyshield', 'secops'].includes(app) && (web(app) || workflow('deploy-frontends'))),
    rust: deployAll || rustShared || has(/^rust\/automations-api\//) || workflow('deploy-rust'),
    shield: {
      api: deployAll || shared || has(/^services\/spyshield-api\//) || shieldWorkflow,
      biz: deployAll || shared || has(/^services\/(?:spyshield-api|spyshield-business-api)\//) || shieldWorkflow || provisioning,
      endpoint: deployAll || endpoint || workflow('deploy-shield-endpoint-preview') || provisioning,
      web: web('spyshield') || shieldWorkflow,
    },
    secops: { backend: deployAll || secops || secopsWorkflow || provisioning, web: web('secops') || secopsWorkflow },
  };
  // Auth is issued only after its matching verifiers; shared auth is bundled into these shells.
  if (shared) deploy.apps = apps.filter(app => !['spyshield', 'secops'].includes(app));
  return { checks, pageSpecs, menuPages, services: ciAll ? [...services] : selectedServices, frontends: frontendChecks, deploy };
}

const git = args => execFileSync('git', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
export function changedPaths(base, head, { pullRequest = false } = {}) {
  if (!/^[a-f0-9]{40}$/.test(base || '') || !/^[a-f0-9]{40}$/.test(head || '')) return null;
  try { git(['cat-file', '-e', `${base}^{commit}`]); } catch { return null; }
  const start = pullRequest ? git(['merge-base', base, head]) : base;
  return execFileSync('git', ['diff', '--name-only', '--no-renames', '-z', start, head], { encoding: 'utf8' }).split('\0').filter(Boolean);
}

// A single successful platform release is the deployment checkpoint. GitHub can replace a
// pending concurrency run, so diffing only event.before would silently lose an earlier push.
export function releaseRange(head, runs, isAncestor) {
  for (const run of runs) {
    if (run.conclusion !== 'success' || run.head_branch !== 'main' || run.event !== 'push') continue;
    if (run.head_commit?.message?.includes('[skip deploy]')) continue;
    if (!/^[a-f0-9]{40}$/.test(run.head_sha || '')) continue;
    if (isAncestor(head, run.head_sha)) return { stale: true, base: run.head_sha };
    if (isAncestor(run.head_sha, head)) return { stale: false, base: run.head_sha };
  }
  return { stale: false, base: null };
}

export function readReleaseRuns(repository, execute = execFileSync) {
  try {
    // Full run records include repository/link metadata and can exceed Node's buffer limit.
    // Project only checkpoint fields in gh, before capturing stdout.
    const fields = '{workflow_runs:[.workflow_runs[]|{conclusion,head_branch,event,head_sha,head_commit:{message:.head_commit.message}}]}';
    const data = JSON.parse(execute('gh', ['api', `repos/${repository}/actions/workflows/deploy-workers.yml/runs?branch=main&event=push&status=success&per_page=100`, '--jq', fields], { encoding: 'utf8', maxBuffer: 2 * 1024 * 1024 }));
    if (!Array.isArray(data.workflow_runs)) throw new Error('Invalid Actions response');
    return data.workflow_runs;
  } catch {
    throw new Error('Cannot read deployment checkpoint from Actions; release selection stopped.');
  }
}

export function run(env = process.env) {
  const event = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, 'utf8'));
  const deployment = env.PLAN_DEPLOY === 'true';
  let base = event.pull_request?.base.sha || event.before;
  let all = env.GITHUB_EVENT_NAME === 'workflow_dispatch';
  let stale = false;
  if (deployment && !all) {
    const range = releaseRange(env.GITHUB_SHA, readReleaseRuns(env.GITHUB_REPOSITORY), (ancestor, descendant) => {
      try { git(['merge-base', '--is-ancestor', ancestor, descendant]); return true; } catch { return false; }
    });
    base = range.base; stale = range.stale;
  }
  const paths = stale ? [] : changedPaths(base, env.GITHUB_SHA, { pullRequest: !!event.pull_request });
  all ||= paths === null;
  const plan = planChanges(paths || [], { all });
  if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, `plan=${JSON.stringify(plan)}\n`);
  if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, `## ${deployment ? 'Deployment' : 'Validation'} selection\n\nBase: ${base || 'full fallback'}\n\n${stale ? 'This revision was already superseded by a successful release.\n' : ''}\n\`\`\`json\n${JSON.stringify(plan, null, 2)}\n\`\`\`\n`);
  console.log(JSON.stringify(plan, null, 2));
  return plan;
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) run();
