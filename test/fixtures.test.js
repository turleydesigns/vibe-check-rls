'use strict';
// Fixture tests for vibe-check-rls. Mocks fetchUrl to return canned PostgREST
// responses; asserts the scoring logic is correct.

const assert = require('assert');
const rls = require('../lib/rls');

const URL = 'https://abc.supabase.co';
const KEY = 'eyJ.test.anon.key';

function makeFetchMock(routes) {
  return async (target /*, opts */) => {
    if (routes[target]) return routes[target];
    if (routes['*']) return routes['*'];
    return { status: 404, headers: {}, body: '{}' };
  };
}

let pass = 0, fail = 0;
async function t(name, fn) {
  try { await fn(); pass++; console.log(`  ✓ ${name}`); }
  catch (e) { fail++; console.log(`  ✗ ${name}\n      ${e.message}`); }
}

(async () => {
  console.log('vibe-check-rls fixture tests');
  console.log('----------------------------');

  // 1. PII table with rows + PII fields → critical.
  await t('users table with email/password_hash → critical', async () => {
    rls.__setFetchUrlForTest(makeFetchMock({
      [`${URL}/rest/v1/`]: {
        status: 200, headers: {},
        body: JSON.stringify({ definitions: { users: {}, posts: {} } }),
      },
      [`${URL}/rest/v1/users?select=*&limit=1`]: {
        status: 200, headers: {},
        body: JSON.stringify([{ id: 1, email: 'a@b.com', password_hash: 'xyz' }]),
      },
      [`${URL}/rest/v1/posts?select=*&limit=1`]: {
        status: 200, headers: {},
        body: JSON.stringify([{ id: 1, title: 'hello' }]),
      },
    }));
    const r = await rls.runScan({ url: URL, anonKey: KEY });
    assert.strictEqual(r.ok, true);
    const userFinding = r.findings.find(f => f.title.startsWith('users:'));
    assert.ok(userFinding, 'expected users finding');
    assert.strictEqual(userFinding.severity, 'critical');
    assert.ok(/email|password_hash/.test(userFinding.title));
  });

  // 2. Generic table with rows, no PII fields → high.
  await t('posts table with rows but no PII → high', async () => {
    rls.__setFetchUrlForTest(makeFetchMock({
      [`${URL}/rest/v1/`]: {
        status: 200, headers: {},
        body: JSON.stringify({ definitions: { posts: {} } }),
      },
      [`${URL}/rest/v1/posts?select=*&limit=1`]: {
        status: 200, headers: {},
        body: JSON.stringify([{ id: 1, title: 'hello', body: 'world' }]),
      },
    }));
    const r = await rls.runScan({ url: URL, anonKey: KEY });
    const f = r.findings[0];
    assert.strictEqual(f.severity, 'high');
  });

  // 3. RLS blocks anon → info.
  await t('table returning 401 to anon → info', async () => {
    rls.__setFetchUrlForTest(makeFetchMock({
      [`${URL}/rest/v1/`]: {
        status: 200, headers: {},
        body: JSON.stringify({ definitions: { secrets: {} } }),
      },
      [`${URL}/rest/v1/secrets?select=*&limit=1`]: {
        status: 401, headers: {}, body: '{"message":"JWT required"}',
      },
    }));
    const r = await rls.runScan({ url: URL, anonKey: KEY });
    assert.strictEqual(r.findings[0].severity, 'info');
  });

  // 4. PII table name + empty rows → medium (schema exposure).
  await t('payments table empty but anon-queryable → medium', async () => {
    rls.__setFetchUrlForTest(makeFetchMock({
      [`${URL}/rest/v1/`]: {
        status: 200, headers: {},
        body: JSON.stringify({ definitions: { payments: {} } }),
      },
      [`${URL}/rest/v1/payments?select=*&limit=1`]: {
        status: 200, headers: {}, body: '[]',
      },
    }));
    const r = await rls.runScan({ url: URL, anonKey: KEY });
    assert.strictEqual(r.findings[0].severity, 'medium');
  });

  // 5. Generic table empty + anon-queryable → low.
  await t('public_facts empty + anon-queryable → low', async () => {
    rls.__setFetchUrlForTest(makeFetchMock({
      [`${URL}/rest/v1/`]: {
        status: 200, headers: {},
        body: JSON.stringify({ definitions: { public_facts: {} } }),
      },
      [`${URL}/rest/v1/public_facts?select=*&limit=1`]: {
        status: 200, headers: {}, body: '[]',
      },
    }));
    const r = await rls.runScan({ url: URL, anonKey: KEY });
    assert.strictEqual(r.findings[0].severity, 'low');
  });

  // 6. Invalid anon key → ok:false, error: invalid_anon_key.
  await t('401 on /rest/v1/ → invalid_anon_key', async () => {
    rls.__setFetchUrlForTest(makeFetchMock({
      [`${URL}/rest/v1/`]: { status: 401, headers: {}, body: '{}' },
    }));
    const r = await rls.runScan({ url: URL, anonKey: KEY });
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.error, 'invalid_anon_key');
  });

  // 7. PII field in generic table → critical (field beats table name).
  await t('app_logs with stripe_customer_id field → critical', async () => {
    rls.__setFetchUrlForTest(makeFetchMock({
      [`${URL}/rest/v1/`]: {
        status: 200, headers: {},
        body: JSON.stringify({ definitions: { app_logs: {} } }),
      },
      [`${URL}/rest/v1/app_logs?select=*&limit=1`]: {
        status: 200, headers: {},
        body: JSON.stringify([{ id: 1, event: 'paid', stripe_customer_id: 'cus_abc' }]),
      },
    }));
    const r = await rls.runScan({ url: URL, anonKey: KEY });
    assert.strictEqual(r.findings[0].severity, 'critical');
  });

  // 8. pickTopFinding ranks correctly.
  await t('pickTopFinding ranks critical > high', async () => {
    const top = rls.pickTopFinding([
      { severity: 'high',     title: 'h' },
      { severity: 'critical', title: 'c' },
      { severity: 'low',      title: 'l' },
    ]);
    assert.strictEqual(top.title, 'c');
  });

  console.log('----------------------------');
  console.log(`Passed: ${pass} / ${pass + fail}`);
  if (fail > 0) process.exit(1);
})().catch(e => { console.error('test runner crashed:', e); process.exit(1); });
