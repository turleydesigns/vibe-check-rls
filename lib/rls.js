'use strict';
/**
 * vibe-check-rls — read-only Supabase RLS audit.
 *
 * Given a Supabase project URL + the anon key (both already public — the anon
 * key ships in the client bundle by design), enumerate which tables the anon
 * role can read and flag the dangerous ones. This is exactly what a curious
 * attacker sees on page load: nothing privileged, nothing exploited, just
 * "what does the public REST API actually return when nobody's logged in."
 *
 * Why it's defensible:
 * - The anon key is publicly distributed. Using it as anon is the documented
 *   intended use — your own frontend does this on every page load.
 * - We send GETs with `?select=*&limit=1` to enumerate. No mutations, no auth
 *   bypass attempts, no exploit payloads.
 * - We cap probes per table and pause between requests so we don't hammer
 *   the project's rate limits.
 *
 * What it finds:
 * - Tables that return rows to the anon role (RLS forgot to be enabled, or
 *   policies are too permissive)
 * - PII fields in those rows (email, phone, password_hash, stripe_customer_id,
 *   api_key, etc) → escalates severity
 * - Tables with names that imply sensitivity (users, payments, orders, ...)
 *   → escalates severity even if rows are empty (RLS working but schema
 *   exposure tells an attacker exactly what to target with stolen creds)
 *
 * What it does NOT do:
 * - Try to authenticate, bypass auth, or guess credentials
 * - Mutate any data (no INSERT/UPDATE/DELETE)
 * - Probe the service-role key (that key should never be public)
 * - Test RPC functions (out of scope for v0.1; v0.2 maybe)
 */

const https = require('https');
const http = require('http');

// Tables whose presence implies high-value data, regardless of column shape.
// If RLS leaks rows from any of these, severity escalates to critical.
const PII_TABLE_PATTERNS = [
  /^(users?|accounts?|profiles?|customers?|members?)$/i,
  /^(payments?|orders?|invoices?|subscriptions?|charges?)$/i,
  /^(api_keys?|secrets?|tokens?|sessions?|credentials?)$/i,
  /^(stripe_|paypal_|braintree_)/i,
  /^(messages?|conversations?|chats?|emails?|inbox)$/i,
  /^(addresses?|phone_numbers?|tax_ids?|ssn)$/i,
];

// Field names whose presence in a returned row signals PII even if the table
// name is generic. e.g. `app_logs` table that turns out to contain email
// + ip — bad row content even though the name is innocuous.
const PII_FIELD_PATTERNS = [
  /email/i, /phone/i,
  /password|pwd|hash/i, /salt/i,
  /api[_-]?key/i, /secret/i, /token/i, /access[_-]?token/i, /refresh[_-]?token/i,
  /stripe[_-]?(customer|account|subscription)/i,
  /credit[_-]?card|card[_-]?number|cvv|cvc/i,
  /ssn|social[_-]?security/i,
  /tax[_-]?id|ein|vat/i,
  /address|street|zip|postal/i,
  /(birth|dob)/i,
  /ip[_-]?address/i,
  /private[_-]?key/i,
];

// Per-host pause between probes (ms). Be a polite scanner.
const PROBE_DELAY_MS = 250;

const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

let fetchUrl = function (target, opts = {}) {
  return new Promise(resolve => {
    let parsed;
    try { parsed = new URL(target); } catch { return resolve(null); }
    const lib = parsed.protocol === 'http:' ? http : https;
    const req = lib.request({
      hostname: parsed.hostname,
      port:     parsed.port || (parsed.protocol === 'http:' ? 80 : 443),
      path:     (parsed.pathname || '/') + (parsed.search || ''),
      method:   opts.method || 'GET',
      headers:  {
        'User-Agent': 'vibe-check-rls/0.1 (passive-only)',
        'Accept':     'application/json',
        ...(opts.headers || {}),
      },
      timeout: opts.timeout || 8000,
    }, res => {
      let data = '';
      const limit = opts.maxBytes || 256 * 1024;
      res.on('data', chunk => {
        if (data.length >= limit) return;
        data += chunk.toString('utf8').slice(0, limit - data.length);
      });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on('error', () => resolve(null));
    req.on('timeout', () => { req.destroy(); resolve(null); });
    req.end();
  });
};

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

// Best-effort: validate the URL looks like a Supabase project endpoint.
// Real Supabase URLs are <project-ref>.supabase.co or self-hosted.
function looksLikeSupabaseUrl(url) {
  try {
    const u = new URL(url);
    if (/\.supabase\.(co|io|in)$/i.test(u.hostname)) return true;
    // Self-hosted — accept but flag in result so the human knows we couldn't verify.
    return false;
  } catch { return false; }
}

// Fetch the OpenAPI spec at /rest/v1/. Supabase returns a doc listing every
// table the anon role can SELECT from. Tables hidden from anon don't appear.
async function fetchTableList(supabaseUrl, anonKey) {
  const r = await fetchUrl(supabaseUrl.replace(/\/$/, '') + '/rest/v1/', {
    headers: { apikey: anonKey, Authorization: `Bearer ${anonKey}` },
    timeout: 10000,
    maxBytes: 1024 * 1024, // schema can be big
  });
  if (!r) return { ok: false, error: 'no_response', tables: [] };
  if (r.status === 401) return { ok: false, error: 'invalid_anon_key', tables: [] };
  if (r.status === 403) return { ok: false, error: 'forbidden', tables: [] };
  if (r.status !== 200) return { ok: false, error: `status_${r.status}`, tables: [] };

  let spec;
  try { spec = JSON.parse(r.body); } catch { return { ok: false, error: 'bad_json', tables: [] }; }
  if (!spec || !spec.definitions) return { ok: true, tables: [] };
  // OpenAPI 'definitions' = each top-level key is a table the anon can see.
  // Filter out the rpc.* function names — different surface, different audit.
  const tables = Object.keys(spec.definitions).filter(t => !t.startsWith('rpc.'));
  return { ok: true, tables };
}

// Probe one table: GET /rest/v1/<table>?select=*&limit=1. Capture row count
// and field set. NOT a row-dumper — limit=1 is enough to prove RLS is leaking.
async function probeTable(supabaseUrl, anonKey, table) {
  const url = `${supabaseUrl.replace(/\/$/, '')}/rest/v1/${encodeURIComponent(table)}?select=*&limit=1`;
  const r = await fetchUrl(url, {
    headers: { apikey: anonKey, Authorization: `Bearer ${anonKey}` },
    timeout: 8000,
    maxBytes: 32 * 1024,
  });
  if (!r) return { table, status: 0, error: 'no_response' };
  if (r.status === 401 || r.status === 403) {
    return { table, status: r.status, readable: false, rows: 0, fields: [] };
  }
  if (r.status !== 200) {
    return { table, status: r.status, readable: false, rows: 0, fields: [], error: `status_${r.status}` };
  }
  let rows;
  try { rows = JSON.parse(r.body); } catch { return { table, status: 200, readable: true, rows: 0, fields: [], parse_error: true }; }
  if (!Array.isArray(rows)) {
    // PostgREST returns {message,...} on RLS errors with 200 too.
    return { table, status: 200, readable: false, rows: 0, fields: [], note: 'non-array body' };
  }
  const fields = rows.length ? Object.keys(rows[0] || {}) : [];
  return { table, status: 200, readable: true, rows: rows.length, fields };
}

// Score one probe → finding. Severity logic:
// - 401/403: info (RLS doing its job)
// - 200 + 0 rows + PII-flavored table name: medium (schema exposure)
// - 200 + 0 rows + generic table: low
// - 200 + ≥1 row + no PII fields: high
// - 200 + ≥1 row + PII fields: critical
// - 200 + ≥1 row + PII table name: critical regardless of fields
function scoreProbe(probe) {
  if (!probe || probe.status === 0) {
    return { severity: 'info', category: 'rls', title: `${probe?.table || '?'}: probe failed`, detail: probe?.error || 'no response' };
  }
  if (probe.status === 401 || probe.status === 403) {
    return { severity: 'info', category: 'rls', title: `${probe.table}: RLS blocked anon (${probe.status})`, detail: 'Anon role correctly denied access. Working as intended.' };
  }
  if (!probe.readable) {
    return { severity: 'info', category: 'rls', title: `${probe.table}: anon can't read`, detail: probe.note || `status ${probe.status}` };
  }
  const isPiiTable = PII_TABLE_PATTERNS.some(re => re.test(probe.table));
  const piiFields = (probe.fields || []).filter(f => PII_FIELD_PATTERNS.some(re => re.test(f)));
  if (probe.rows > 0) {
    if (piiFields.length || isPiiTable) {
      return {
        severity: 'critical',
        category: 'rls',
        title: `${probe.table}: anon can read PII (${piiFields.length ? piiFields.join(', ') : 'sensitive table'})`,
        detail: `Returned ${probe.rows} row(s) to an anon GET with no auth. Fields seen: ${probe.fields.join(', ') || '(none)'}.`,
        remediation: `Enable RLS on "${probe.table}" and add a policy that requires auth.uid() = <owner column>. Or restrict the anon role's SELECT grants. See https://supabase.com/docs/guides/auth/row-level-security`,
        fields: probe.fields,
      };
    }
    return {
      severity: 'high',
      category: 'rls',
      title: `${probe.table}: anon can read rows`,
      detail: `Returned ${probe.rows} row(s) to an anon GET with no auth. Fields seen: ${probe.fields.join(', ') || '(none)'}. No obvious PII in this row, but worth verifying every column is meant to be public.`,
      remediation: `Enable RLS and add a SELECT policy. If the table really is public (e.g. blog posts), make that intentional with a clear policy.`,
      fields: probe.fields,
    };
  }
  // Empty array — RLS allows the query but no rows match the anon's policy
  // (or the table is empty). Schema exposure either way.
  if (isPiiTable) {
    return {
      severity: 'medium',
      category: 'rls',
      title: `${probe.table}: anon can query sensitive table (no rows returned)`,
      detail: `Anon GET returned [] (RLS may be filtering, or the table is empty right now). The schema is reachable, which tells an attacker exactly what to target with a stolen credential.`,
      remediation: `If the table should be invisible to anon entirely, restrict the anon role's SELECT grant or REVOKE on the schema.`,
    };
  }
  return {
    severity: 'low',
    category: 'rls',
    title: `${probe.table}: anon can query (no rows returned)`,
    detail: `Anon GET returned [] — RLS policies may be filtering, or the table is empty. Schema is reachable.`,
  };
}

async function runScan({ url, anonKey }) {
  if (!url || !anonKey) {
    return { ok: false, error: 'missing_url_or_key', findings: [] };
  }
  const isSupabaseHost = looksLikeSupabaseUrl(url);
  const list = await fetchTableList(url, anonKey);
  if (!list.ok) {
    return { ok: false, error: list.error, url, supabase_hosted: isSupabaseHost, findings: [] };
  }
  const probes = [];
  for (const t of list.tables) {
    const p = await probeTable(url, anonKey, t);
    probes.push(p);
    await sleep(PROBE_DELAY_MS);
  }
  const findings = probes.map(scoreProbe);
  return {
    ok: true,
    url,
    supabase_hosted: isSupabaseHost,
    scanned_at: new Date().toISOString(),
    tables_visible: list.tables.length,
    tables: list.tables,
    findings,
  };
}

function pickTopFinding(findings) {
  if (!findings || !findings.length) return null;
  return findings.slice().sort((a, b) =>
    (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0)
  )[0];
}

module.exports = {
  runScan,
  pickTopFinding,
  scoreProbe,
  // test hooks
  __setFetchUrlForTest: fn => { fetchUrl = fn; },
  __PII_TABLE_PATTERNS: PII_TABLE_PATTERNS,
  __PII_FIELD_PATTERNS: PII_FIELD_PATTERNS,
};
