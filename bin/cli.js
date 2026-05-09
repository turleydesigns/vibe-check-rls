#!/usr/bin/env node
'use strict';

const { runScan, pickTopFinding } = require('../lib/rls');

const args = process.argv.slice(2);
const flagJson = args.includes('--json');
const flagTop = args.includes('--top');
const flagPermission = args.includes('--i-have-permission') || args.includes('--yes') || args.includes('-y');
const flagVersion = args.includes('--version') || args.includes('-V');
const flagHelp = args.includes('--help') || args.includes('-h');

function getOpt(name) {
  const i = args.indexOf(name);
  if (i < 0) return null;
  const v = args[i + 1];
  return v && !v.startsWith('--') ? v : null;
}

const url = getOpt('--url') || process.env.SUPABASE_URL || args.find(a => a.startsWith('https://') && a.includes('supabase'));
const anonKey = getOpt('--anon-key') || process.env.SUPABASE_ANON_KEY;

if (flagVersion) {
  console.log(require('../package.json').version);
  process.exit(0);
}

if (flagHelp || !url || !anonKey) {
  console.log(`vibe-check-rls — read-only RLS audit for Supabase projects.

USAGE:
  npx vibe-check-rls --url <project-url> --anon-key <key>
  npx vibe-check-rls --url <project-url> --anon-key <key> --json
  npx vibe-check-rls --url <project-url> --anon-key <key> --top
  npx vibe-check-rls --version

OPTIONS:
  --url <url>                Supabase project URL (e.g. https://xyz.supabase.co)
  --anon-key <key>           Supabase anon key (the one shipped in your client bundle)
  --json                     Output full JSON
  --top                      Output only the highest-severity finding
  --i-have-permission        Skip the consent prompt (you've confirmed you own
                             the target). Aliases: --yes, -y.

ENV (alternatives to flags):
  SUPABASE_URL               Same as --url
  SUPABASE_ANON_KEY          Same as --anon-key

EXAMPLES:
  npx vibe-check-rls --url https://xyz.supabase.co --anon-key eyJ...
  SUPABASE_URL=https://xyz.supabase.co SUPABASE_ANON_KEY=eyJ... npx vibe-check-rls --top

WHAT IT DOES:
  - Fetches /rest/v1/ to list every table the anon role can see
  - For each table, sends a single GET ?select=*&limit=1 with the anon key
  - Scores findings: critical / high / medium / low / info
  - Pauses 250ms between probes — be a polite scanner.

WHAT IT DOES NOT DO:
  - Try to authenticate, bypass auth, guess credentials
  - Mutate any data (no INSERT/UPDATE/DELETE)
  - Touch the service-role key (which should never be public)
  - Test RPC functions

The anon key is publicly distributed by design (your frontend ships it on
every page load). Using it as anon to enumerate what unauthenticated users
can see is the same thing your frontend does — just systematically.

Use this on Supabase projects you own or have permission to test.

For a full audit (auth flow, payments, business logic, server env leakage),
see https://uxcontinuum.com/vibe-audit
`);
  process.exit(url && anonKey ? 0 : 1);
}

async function confirmAuthorization() {
  if (flagPermission) return true;
  if (process.env.VIBE_CHECK_RLS_AUTHORIZED === '1') return true;
  if (!process.stdin.isTTY) {
    console.error(`
vibe-check-rls refuses to run non-interactively without explicit authorization.

Re-run with --i-have-permission (or set VIBE_CHECK_RLS_AUTHORIZED=1) to
confirm you own the target Supabase project or have permission to test it.
`);
    process.exit(2);
  }
  return new Promise(resolve => {
    process.stdout.write(`
About to enumerate tables visible to the anon role on:
  ${url}

Sends one GET per table (?select=*&limit=1) with 250ms pauses between
probes. Read-only. No mutations. Uses ONLY the anon key you supplied.

Do you own this Supabase project or have permission to audit it? [y/N] `);
    process.stdin.resume();
    process.stdin.once('data', d => {
      process.stdin.pause();
      const a = d.toString().trim().toLowerCase();
      resolve(a === 'y' || a === 'yes');
    });
  });
}

(async () => {
  const ok = await confirmAuthorization();
  if (!ok) {
    console.log('\nAborted.\n');
    process.exit(0);
  }

  const result = await runScan({ url, anonKey });

  if (!result.ok) {
    console.error(`Error: ${result.error}`);
    if (result.error === 'invalid_anon_key') {
      console.error('The anon key was rejected. Double-check you copied the anon (public) key, not the service_role key.');
    }
    if (result.error === 'no_response') {
      console.error('Could not reach the project URL. Check the URL and your network.');
    }
    process.exit(1);
  }

  if (flagJson) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (flagTop) {
    const top = pickTopFinding(result.findings.filter(f => f.severity !== 'info'));
    console.log(JSON.stringify({
      ok: result.ok,
      url: result.url,
      tables_visible: result.tables_visible,
      top_finding: top,
      finding_count: result.findings.length,
    }, null, 2));
    return;
  }

  // Pretty
  const sevColor = { critical: '\x1b[1;31m', high: '\x1b[31m', medium: '\x1b[33m', low: '\x1b[2m', info: '\x1b[2;90m' };
  const reset = '\x1b[0m';

  console.log('');
  console.log(`vibe-check-rls — ${result.url}`);
  console.log('─'.repeat(72));
  console.log(`Hosted:           ${result.supabase_hosted ? 'supabase.co (verified)' : 'self-hosted (best-effort)'}`);
  console.log(`Tables visible:   ${result.tables_visible}`);
  console.log('');

  const real = result.findings.filter(f => f.severity !== 'info');
  const blocked = result.findings.filter(f => f.severity === 'info');

  if (!real.length) {
    console.log('  ✓ No anon-readable rows found. RLS appears to be doing its job.');
    if (blocked.length) console.log(`    (${blocked.length} table(s) confirmed blocked to anon — good.)`);
    console.log('');
    console.log('  Reminder: this is the obvious tier. RLS bugs that need a real session');
    console.log('  to trigger (broken UPDATE policies, RPC bypass, JWT replay) need a full');
    console.log('  audit: https://uxcontinuum.com/vibe-audit');
    console.log('');
    return;
  }

  console.log(`Findings (${real.length}):`);
  console.log('');
  real.sort((a, b) => (({ critical: 4, high: 3, medium: 2, low: 1, info: 0 })[b.severity] || 0) -
                       (({ critical: 4, high: 3, medium: 2, low: 1, info: 0 })[a.severity] || 0));
  for (const f of real) {
    const c = sevColor[f.severity] || '';
    console.log(`  ${c}[${f.severity.toUpperCase()}]${reset} ${f.title}`);
    if (f.detail) console.log(`         ${f.detail}`);
    if (f.remediation) console.log(`         fix: ${f.remediation}`);
    console.log('');
  }

  if (blocked.length) {
    console.log(`(${blocked.length} other table(s) confirmed blocked to anon — RLS working as intended.)`);
    console.log('');
  }

  console.log('─'.repeat(72));
  console.log('RLS bugs that this scan can\'t catch (UPDATE/DELETE policies, RPC bypass,');
  console.log('JWT issues) need a logged-in session + manual review:');
  console.log('https://uxcontinuum.com/vibe-audit');
  console.log('');
})().catch(e => {
  console.error('rls scan failed:', e.message);
  process.exit(1);
});
