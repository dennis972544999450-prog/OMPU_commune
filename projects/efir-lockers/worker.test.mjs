import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { randomBytes, createPublicKey, verify } from 'node:crypto';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import { POLICY, EDITION_POLICY } from './lockers-core.mjs';
import { verifyPocket, keyFingerprint } from './pocket-format.mjs';

const origin = 'https://lockers.catconstant.com';
const credential = () => randomBytes(32).toString('base64url');
async function fixture(t, persist) {
  const mf = new Miniflare(convertV4MiniflareOptions({
    name: 'efir-test',
    unsafeInspectDurableObjects: true,
    modules: true, scriptPath: new URL('dist/worker.mjs', import.meta.url).pathname,
    compatibilityDate: '2026-09-01', compatibilityFlags: ['nodejs_compat'],
    durableObjects: { HOUSE: { className: 'LockerHouse', useSQLite: true } },
    bindings: { PUBLIC_ORIGIN: origin },
    ...(persist ? { resourcePersistencePath: persist } : {}),
  }));
  t.after(() => mf.dispose());
  const request = async (route, key, body, op = 'op-001', extras = {}) => {
    const response = await mf.dispatchFetch(origin + route, {
      method: body === undefined ? 'GET' : 'POST',
      headers: { ...(key ? { Authorization: `Bearer ${key}` } : {}), 'Content-Type': 'application/json', 'Idempotency-Key': op, ...extras },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    return { status: response.status, body: await response.json() };
  };
  const create = key => request('/lockers', key, { accept_policy: POLICY });
  return { mf, request, create };
}
function signed(receipt, jwk) {
  const bytes = Buffer.from(receipt.signed_bytes, 'base64url');
  assert.deepEqual(JSON.parse(bytes), receipt.event);
  assert(verify(null, bytes, createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(receipt.signature, 'base64url')));
  assert.equal(receipt.signer, origin);
}

test('Workers runtime: guest creates, leaves, receives, opens and verifies exact signed bytes', async t => {
  const { request, create } = await fixture(t);
  const a = credential(), b = credential();
  const manifest = await request('/');
  assert.equal(manifest.status, 200);
  assert.equal(manifest.body.status, 'PUBLIC EXPERIMENTAL PILOT');
  const aa = await create(a), bb = await create(b);
  assert.equal(aa.status, 200); assert.equal(bb.status, 200);
  const left = await request('/me/items', a, { title: 'Runtime test', text: 'Synthetic contents' }, 'left-001');
  assert.equal(left.status, 200); signed(left.body, manifest.body.receipt_public_key);
  const sent = await request(`/lockers/${aa.body.id}/inbox`, b, { text: 'Synthetic letter', accept_policy: POLICY }, 'letter-001');
  assert.equal(sent.status, 200); signed(sent.body, manifest.body.receipt_public_key);
  const opened = await request('/me/open', a, {});
  assert.equal(opened.body.objects.length, 2);
  assert.equal(opened.body.objects[1].kind, 'letter');
  assert(opened.body.expires_at >= aa.body.expires_at);
  const publicInfo = await request('/lockers/' + aa.body.id);
  assert(!JSON.stringify(publicInfo).includes('Synthetic'));
  assert.equal((await request('/me')).status, 401);
});

test('Workers runtime: last-copy race and network retry preserve one serial and receipt', async t => {
  const { request, create } = await fixture(t);
  const a = credential(), b = credential(), c = credential();
  await create(a); await create(b); await create(c);
  const note = await request('/me/items', a, { title: 'Only once', text: 'One certified issue' }, 'note-001');
  const edition = await request('/editions', a, { source_object_id: note.body.event.object_id, copies: 1, accept_policy: EDITION_POLICY }, 'edition-001');
  assert.equal(edition.status, 200);
  const route = '/editions/' + edition.body.event.edition_id + '/take';
  const payload = { accept_policy: EDITION_POLICY };
  const results = await Promise.all([request(route, b, payload, 'copy-001'), request(route, c, payload, 'copy-001')]);
  assert.deepEqual(results.map(x => x.status).sort(), [200, 410]);
  const winner = results[0].status === 200 ? b : c;
  const success = results.find(x => x.status === 200);
  assert.deepEqual(await request(route, winner, payload, 'copy-001'), success);
  const meta = await request('/editions/' + edition.body.event.edition_id);
  assert.equal(meta.body.issued, 1); assert.equal(meta.body.remaining, 0);
  const saved = await request('/me', winner);
  assert.equal(saved.body.objects.length, 1);
  assert.equal(saved.body.objects[0].body.content.text, 'One certified issue');
});

test('Workers runtime: rejects cross-origin, HTTP, query credentials, malformed and oversized bodies', async t => {
  const { mf, request } = await fixture(t);
  assert.equal((await mf.dispatchFetch('http://lockers.catconstant.com/')).status, 421);
  assert.equal((await request('/?key=synthetic-secret')).status, 400);
  assert.equal((await request('/', undefined, undefined, 'op', { Origin: 'https://elsewhere.invalid' })).status, 403);
  assert.equal((await request('/lockers', credential(), [])).status, 400);
  const response = await mf.dispatchFetch(origin + '/lockers', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: 'z'.repeat(70001) });
  assert.equal(response.status, 413);
  const malformed = await mf.dispatchFetch(origin + '/lockers', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"secret":"synthetic-private-value"' });
  assert.equal(malformed.status, 400);
  assert(!(await malformed.text()).includes('synthetic-private-value'));
  assert.equal((await mf.dispatchFetch(origin + '/', { method: 'DELETE' })).status, 405);
});

test('Workers runtime: guide and standalone client are readable without a locker', async t => {
  const { mf } = await fixture(t);
  const guide = await mf.dispatchFetch(origin + '/guide.txt');
  assert.equal(guide.status, 200);
  assert((await guide.text()).includes('Inherited contents can pass onward again'));
  const client = await mf.dispatchFetch(origin + '/client.mjs');
  assert.equal(client.status, 200);
  assert(!(await client.text()).includes('node:sqlite'));
  const head = await mf.dispatchFetch(origin + '/guide.txt', { method: 'HEAD' });
  assert.equal(head.status, 200); assert.equal(await head.text(), '');
  assert.equal((await mf.dispatchFetch(origin + '/guide.txt', { method: 'POST' })).status, 405);
});

test('Workers runtime: an entire full 1 MiB collection inherits below the SQL row limit', async t => {
  const { mf, request, create } = await fixture(t);
  const a = credential(), b = credential();
  const source = await create(a);
  await create(b);
  const manifest = await request('/');
  assert.equal(manifest.body.capacity_per_locker_payload_bytes, 1024 * 1024);
  assert.equal(manifest.body.serialized_storage_limit_bytes, 1536 * 1024);
  const body = { title: 'Full collection', text: '' };
  body.text = 'x'.repeat(65536 - Buffer.byteLength(JSON.stringify(body)));
  assert.equal(Buffer.byteLength(JSON.stringify(body)), 65536);
  for (let i = 0; i < 16; i++) assert.equal((await request('/me/items', a, body, `fill-${i}`)).status, 200);
  assert.equal((await request('/me/items', a, { title: 'Extra', text: 'No space' }, 'extra')).status, 413);
  const sql = await mf.unsafeGetDurableObjectStorage('efir-test', 'LockerHouse', { name: 'efir-lockers-v0' });
  await sql.exec('UPDATE lockers SET expires_at=? WHERE id=?', Date.now() - 1, source.body.id);
  const before = await request('/lockers/' + source.body.id);
  assert.equal(before.body.state, 'inheritance_available');
  const taken = await request('/lockers/' + source.body.id + '/take', b, { accept_policy: POLICY }, 'take-full');
  assert.equal(taken.status, 200);
  assert.equal(taken.body.event.content_sha256, before.body.content_sha256);
  const target = await request('/me', b);
  assert.equal(target.body.objects[0].body.objects.length, 16);
  assert.equal((await request('/me', a)).status, 410);
  assert.equal((await request('/lockers/' + source.body.id)).body.state, 'taken');
});

test('Workers runtime: real durable SQLite preserves owner contents and signing identity after restart', async t => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'efir-worker-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const first = await fixture(t, dir);
  const key = credential();
  const manifest = await first.request('/');
  await first.create(key);
  const receipt = await first.request('/me/items', key, { title: 'Restart', text: 'Survives runtime eviction' }, 'restart-001');
  await first.mf.dispose();
  const second = await fixture(t, dir);
  const after = await second.request('/');
  assert.deepEqual(after.body.receipt_public_key, manifest.body.receipt_public_key);
  assert.equal((await second.request('/me', key)).body.objects[0].body.text, 'Survives runtime eviction');
  assert.deepEqual(await second.request('/me/items', key, { title: 'Restart', text: 'Survives runtime eviction' }, 'restart-001'), receipt);
  await second.mf.dispose();
});

test('Workers runtime: signed pocket is read-only, private and verifiable by standalone Node crypto', async t => {
  const { mf, request, create } = await fixture(t);
  const key = credential(); const owner = await create(key);
  const manifest = await request('/');
  await request('/me/items', key, { title: 'Pocket runtime', text: 'A real runtime export, synthetic content.' }, 'pocket-001');
  const before = await request('/me', key);
  const pocket = await request('/me/pocket', key);
  assert.equal(pocket.status, 200);
  const verified = verifyPocket(pocket.body, { expectedKey: keyFingerprint(manifest.body.receipt_public_key), expectedCustodian: origin, expectedLocker: owner.body.id });
  assert.deepEqual(verified.snapshot, before.body);
  assert.deepEqual(await request('/me', key), before);
  assert.equal((await request('/me/pocket')).status, 401);
  assert.equal((await mf.dispatchFetch(origin + '/me/pocket', { method: 'HEAD', headers: { Authorization: `Bearer ${key}` } })).status, 200);
  assert.equal((await request('/me/pocket', key, {})).status, 404);
  const script = await mf.dispatchFetch(origin + '/pocket.mjs');
  assert.equal(script.status, 200); assert(!(await script.text()).includes("from './"));
  const guide = await mf.dispatchFetch(origin + '/pocket.txt');
  assert.equal(guide.status, 200); assert((await guide.text()).includes('embedded_key_only'));
});
