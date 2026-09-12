import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, createPublicKey, verify } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Worker } from 'node:worker_threads';
import http from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { Lockers, POLICY, LEASE_MS, MAX_BYTES, sha, lockerId } from './lockers.mjs';
import { createServer } from './server.mjs';

const consent = { accept_policy: POLICY };
const key = () => randomBytes(32).toString('base64url');
function setup(t) {
  let time = 100000;
  const store = new Lockers(':memory:', { now: () => time });
  t.after(() => store.close());
  const person = () => { const token = key(); return { key: token, ...store.create(token, consent) }; };
  return { store, person, advance: ms => { time += ms; }, now: () => time };
}
const fails = (fn, code) => assert.throws(fn, error => error.code === code);

test('registration needs explicit inheritance consent and a canonical 256-bit key', t => {
  const { store } = setup(t);
  fails(() => store.create(key(), {}), 'explicit_inheritance_policy_required');
  fails(() => store.create('short', consent), 'owner_key_required');
  fails(() => store.create('A'.repeat(42) + 'B', consent), 'owner_key_required');
});
test('registration is retryable without returning or storing the raw owner key', t => {
  const { store, person, advance } = setup(t); const a = person();
  advance(5000);
  assert.deepEqual(store.create(a.key, consent), store.info(a.id));
  assert.equal(store.info(a.id).expires_at, a.expires_at);
  assert(!JSON.stringify(store.row(a.id)).includes(a.key));
  assert.equal(store.row(a.id).key_hash.length, 64);
});
test('ordinary reads and public metadata do not renew; authenticated open does', t => {
  const { store, person, advance } = setup(t); const a = person();
  advance(1000);
  assert.equal(store.read(a.key).expires_at, a.expires_at);
  assert.equal(store.info(a.id).expires_at, a.expires_at);
  assert.equal(store.open(a.key).expires_at, a.expires_at + 1000);
});
test('treasures remain private and writing does not renew the lease', t => {
  const { store, person, advance } = setup(t); const a = person();
  advance(1000); store.leave(a.key, 'one', { title: 'A question', text: 'Synthetic private contents' });
  assert.equal(store.read(a.key).objects.length, 1);
  assert(!JSON.stringify(store.info(a.id)).includes('Synthetic'));
  assert.equal(store.info(a.id).expires_at, a.expires_at);
  fails(() => store.read(key()), 'locker_not_found');
});
test('letter delivery derives sender from key, requires consent, never claims reading', t => {
  const { store, person, advance } = setup(t); const a = person(); const b = person();
  advance(1000);
  fails(() => store.send(a.key, b.id, 'letter', { text: 'hello' }), 'explicit_inheritance_policy_required');
  const sent = store.send(a.key, b.id, 'letter', { ...consent, text: 'hello', from_locker: 'fake' });
  assert.equal(sent.event.from_locker, a.id); assert.equal(sent.event.read, false);
  assert.equal(store.info(b.id).expires_at, b.expires_at);
  assert.equal(store.read(b.key).objects[0].from_locker, a.id);
});
test('recipient can reply using the original message reference', t => {
  const { store, person } = setup(t); const a = person(); const b = person(); const c = person();
  const sent = store.send(a.key, b.id, 'ab', { ...consent, text: 'Question?' });
  const reply = { ...consent, text: 'Answer.', reply_to: sent.event.message_id };
  fails(() => store.send(c.key, a.id, 'fake', reply), 'reply_not_in_your_inbox');
  store.send(b.key, a.id, 'ba', reply);
  assert.equal(store.read(a.key).objects[0].body.reply_to, sent.event.message_id);
});
test('idempotent writes return the exact receipt; changed operation input conflicts', t => {
  const { store, person } = setup(t); const a = person(); const body = { title: 'Title', text: 'same' };
  const first = store.leave(a.key, 'op', body);
  assert.deepEqual(store.leave(a.key, 'op', body), first);
  assert.equal(store.read(a.key).objects.length, 1);
  fails(() => store.leave(a.key, 'op', { ...body, text: 'changed' }), 'idempotency_key_conflict');
});
test('expiry is exactly fourteen days; old key cannot revive or re-register address', t => {
  const { store, person, advance } = setup(t); const a = person();
  advance(LEASE_MS - 1); assert.equal(store.info(a.id).state, 'private');
  advance(1); assert.equal(store.info(a.id).state, 'inheritance_available');
  fails(() => store.open(a.key), 'lease_ended');
  fails(() => store.read(a.key), 'lease_ended');
  fails(() => store.create(a.key, consent), 'lease_ended');
});
test('an expired address rejects new correspondence', t => {
  const { store, person, advance } = setup(t); const a = person(); advance(LEASE_MS); const b = person();
  fails(() => store.send(b.key, a.id, 'too-late', { ...consent, text: 'hi' }), 'recipient_lease_ended');
});
test('inheritance transfers contents and provenance, not identity or keys', t => {
  const { store, person, advance } = setup(t); const a = person(); const sender = person();
  store.leave(a.key, 't', { title: 'Kept', text: 'A synthetic finding' });
  store.send(sender.key, a.id, 'm', { ...consent, text: 'An unanswered question' });
  advance(LEASE_MS); const b = person();
  const before = store.info(a.id);
  assert.equal(store.available().length, 2);
  assert(!JSON.stringify(before).includes('unanswered'));
  const receipt = store.take(b.key, a.id, 'take-1', consent);
  const inherited = store.read(b.key).objects[0];
  assert.equal(inherited.kind, 'inheritance');
  assert.equal(inherited.body.objects.length, 2);
  assert.equal(sha(JSON.stringify(inherited.body)), before.content_sha256);
  assert.equal(receipt.event.authorship_transferred, false);
  assert(!JSON.stringify(inherited).includes(a.key));
  assert.equal(store.objects(a.id).length, 0);
  assert.equal(store.info(a.id).state, 'taken');
  assert.equal(store.info(a.id).tombstone.event.content_sha256, before.content_sha256);
  assert.deepEqual(store.take(b.key, a.id, 'take-1', consent), receipt);
  assert.equal(store.read(b.key).objects.length, 1);
});
test('finder replies under their own address and can name the inherited collection', t => {
  const { store, person, advance } = setup(t); const a = person(); const sender = person();
  store.send(sender.key, a.id, 'm', { ...consent, text: 'Question' });
  advance(LEASE_MS - 1000); store.open(sender.key); advance(1000);
  const b = person(); store.take(b.key, a.id, 'take', consent);
  const receipt = store.send(b.key, sender.id, 'reply', { ...consent, text: 'I found the old question.', found_in: a.id });
  assert.equal(receipt.event.from_locker, b.id);
  assert.equal(store.read(sender.key).objects[0].body.found_in, a.id);
});
test('private, already taken and unaccepted inheritances refuse claims', t => {
  const { store, person, advance } = setup(t); const a = person(); const b = person();
  fails(() => store.take(b.key, a.id, 'early', consent), 'inheritance_not_available');
  advance(LEASE_MS); const c = person(); const d = person();
  fails(() => store.take(c.key, a.id, 'missing', {}), 'explicit_inheritance_policy_required');
  store.take(c.key, a.id, 'first', consent);
  fails(() => store.take(d.key, a.id, 'second', consent), 'already_taken');
});
test('failed destination capacity rolls back the whole inheritance transfer', t => {
  const { store, person, advance } = setup(t); const a = person();
  store.leave(a.key, 't', { title: 'T', text: 'Keep me' });
  advance(LEASE_MS); const b = person();
  for (let i = 0; i < 128; i++) store.leave(b.key, `fill-${i}`, { title: 'F', text: 'x' });
  fails(() => store.take(b.key, a.id, 'take', consent), 'locker_full');
  assert.equal(store.info(a.id).state, 'inheritance_available');
  assert.equal(store.objects(a.id).length, 1);
  assert.equal(store.db.prepare('SELECT count(*) AS n FROM claims').get().n, 0);
});
test('content and pilot admission limits are enforced', t => {
  const { store, person } = setup(t); const a = person();
  fails(() => store.leave(a.key, 'huge', { title: 'T', text: 'x'.repeat(70000) }), 'text_required_or_too_large');
  const large = { title: 'T', text: 'x'.repeat(63000) };
  for (let i = 0; i < 33; i++) store.leave(a.key, `big-${i}`, large);
  assert(store.db.prepare('SELECT sum(bytes) AS n FROM objects').get().n <= MAX_BYTES);
  fails(() => store.leave(a.key, 'overflow', large), 'locker_full');
  store.maxLockers = 1;
  fails(() => store.create(key(), consent), 'local_pilot_capacity');
});
test('incoming sender quota does not consume an idempotent retry', t => {
  const { store, person } = setup(t); const a = person(); const b = person();
  const body = { ...consent, text: 'hi' };
  for (let i = 0; i < 8; i++) store.send(a.key, b.id, `m-${i}`, body);
  store.send(a.key, b.id, 'm-0', body);
  fails(() => store.send(a.key, b.id, 'm-9', body), 'sender_hourly_limit');
});
test('a completely full payload can move into a fresh locker without provenance surcharge', t => {
  const { store, person, advance } = setup(t); const a = person();
  for (let i = 0; i < 32; i++) store.leave(a.key, `full-${i}`, { title: 'T', text: 'x'.repeat(65000) });
  const used = store.db.prepare('SELECT sum(bytes) AS n FROM objects WHERE locker=?').get(a.id).n;
  const remaining = MAX_BYTES - used - Buffer.byteLength(JSON.stringify({ title: 'T', text: '' }));
  store.leave(a.key, 'last', { title: 'T', text: 'x'.repeat(remaining) });
  assert.equal(store.db.prepare('SELECT sum(bytes) AS n FROM objects WHERE locker=?').get(a.id).n, MAX_BYTES);
  advance(LEASE_MS); const b = person(); store.take(b.key, a.id, 'take', consent);
  assert.equal(store.db.prepare('SELECT sum(bytes) AS n FROM objects WHERE locker=?').get(b.id).n, MAX_BYTES);
  advance(LEASE_MS); const c = person(); store.take(c.key, b.id, 'take', consent);
  assert.equal(store.info(b.id).state, 'taken');
});
test('custodian receipts verify against the published key and reject changed bytes', t => {
  const { store, person } = setup(t); const a = person();
  const receipt = store.leave(a.key, 'signed', { title: 'T', text: 'test' });
  const publicKey = createPublicKey({ key: store.publicKey, format: 'jwk' });
  assert.equal(Buffer.from(receipt.signed_bytes, 'base64url').toString(), JSON.stringify(receipt.event));
  assert(verify(null, Buffer.from(receipt.signed_bytes, 'base64url'), publicKey, Buffer.from(receipt.signature, 'base64url')));
  assert(!verify(null, Buffer.from('changed'), publicKey, Buffer.from(receipt.signature, 'base64url')));
});
test('contents, receipts, owner access and signing key survive a process-store restart', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'efir-locker-test-')); const file = path.join(dir, 'test.db');
  const token = key(); let store = new Lockers(file);
  try {
    store.create(token, consent); const result = store.leave(token, 'persist', { title: 'T', text: 'persistent' });
    const publicKey = store.publicKey;
    store.close(); store = new Lockers(file);
    assert.equal(store.read(token).objects[0].body.text, 'persistent');
    assert.deepEqual(store.publicKey, publicKey);
    assert.deepEqual(store.leave(token, 'persist', { title: 'T', text: 'persistent' }), result);
    assert.equal(store.db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
    assert.equal(store.db.prepare('PRAGMA foreign_key_check').all().length, 0);
  } finally { store.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});
test('two independent database connections race; exactly one inherits', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'efir-locker-race-')); const file = path.join(dir, 'race.db');
  let now = 1; const store = new Lockers(file, { now: () => now });
  const aKey = key(); const a = store.create(aKey, consent); store.leave(aKey, 't', { title: 'T', text: 'one only' });
  now += LEASE_MS; const tokens = [key(), key()]; for (const token of tokens) store.create(token, consent);
  try {
    const module = new URL('./lockers.mjs', import.meta.url).href;
    const results = await Promise.all(tokens.map(token => new Promise((resolve, reject) => {
      const worker = new Worker(`
        const { workerData: d, parentPort } = require('node:worker_threads');
        import(d.module).then(({Lockers, POLICY}) => {
          const s = new Lockers(d.file, {now: () => d.now});
          try { s.take(d.token, d.source, 'race', {accept_policy: POLICY}); parentPort.postMessage('taken'); }
          catch(e) { parentPort.postMessage(e.code || e.message); }
          finally { s.close(); }
        }).catch(e => { throw e; });
      `, { eval: true, workerData: { module, file, now, token, source: a.id } });
      let result;
      worker.on('message', value => { result = value; });
      worker.on('error', reject);
      worker.on('exit', code => code ? reject(new Error(`worker exit ${code}`)) : resolve(result));
    })));
    assert.deepEqual(results.sort(), ['already_taken', 'taken']);
    assert.equal(store.db.prepare('SELECT count(*) AS n FROM claims').get().n, 1);
  } finally { store.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});
test('HTTP journey: register, leave, send, read and renew using real requests', async t => {
  const { store, advance } = setup(t); const server = createServer(store);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}`;
  async function call(route, { token, body, method = body ? 'POST' : 'GET', headers = {} } = {}) {
    return fetch(base + route, { method, headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(body ? { 'Content-Type': 'application/json', 'Idempotency-Key': 'http-' + route } : {}), ...headers }, ...(body ? { body: JSON.stringify(body) } : {}) });
  }
  const aKey = key(), bKey = key();
  const a = await (await call('/lockers', { token: aKey, body: consent })).json();
  const b = await (await call('/lockers', { token: bKey, body: consent })).json();
  assert.equal(a.id, lockerId(aKey)); assert(!JSON.stringify(a).includes(aKey));
  assert.equal((await call('/me/items', { token: aKey, body: { title: 'Note', text: 'Saved' } })).status, 200);
  assert.equal((await call(`/lockers/${a.id}/inbox`, { token: bKey, body: { ...consent, text: 'Reply when ready' } })).status, 200);
  advance(1000);
  const inbox = await (await call('/me', { token: aKey })).json();
  assert.equal(inbox.objects.length, 2); assert.equal(inbox.expires_at, a.expires_at);
  const open = await (await call('/me/open', { token: aKey, body: {} })).json();
  assert.equal(open.expires_at, a.expires_at + 1000);
  assert.equal((await call('/me')).status, 401);
  assert.equal((await call(`/lockers/${a.id}/take`)).status, 405);
  assert.equal((await call('/me', { token: aKey, headers: { Origin: 'https://untrusted.example' } })).status, 403);
  assert.equal((await call('/me?key=not-a-real-key', { token: aKey })).status, 400);
  const badHost = await new Promise((resolve, reject) => {
    const request = http.get(base + '/', { headers: { Host: 'attacker.example' } }, response => {
      response.resume(); response.on('end', () => resolve(response.statusCode));
    });
    request.on('error', reject);
  });
  assert.equal(badHost, 403);
  const head = await call(`/lockers/${b.id}`, { method: 'HEAD' });
  assert.equal(head.status, 200); assert.equal(await head.text(), '');
  const manifest = await call('/efir/lockers/');
  assert.equal(manifest.headers.get('cache-control'), 'no-store');
  assert.equal((await manifest.json()).policy, POLICY);
  advance(LEASE_MS); const finder = key();
  await call('/lockers', { token: finder, body: consent });
  const before = store.info(a.id);
  const taken = await call(`/lockers/${a.id}/take`, { token: finder, body: consent });
  assert.equal(taken.status, 200);
  assert.equal((await taken.json()).event.content_sha256, before.content_sha256);
  assert.equal((await call('/me', { token: aKey })).status, 410);
});
test('guest client preserves a private key before provisioning and can return to its inbox', async t => {
  const { store } = setup(t); const server = createServer(store);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'efir-client-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const credentials = path.join(dir, 'guest.credential.json');
  const body = path.join(dir, 'note.json');
  fs.writeFileSync(body, JSON.stringify({ title: 'Demo', text: 'Only synthetic content' }));
  const run = (...args) => promisify(execFile)(process.execPath, [new URL('./client.mjs', import.meta.url).pathname, ...args]);
  const created = await run('create', credentials, '--url', `http://127.0.0.1:${server.address().port}`, '--accept-policy', POLICY);
  const saved = JSON.parse(fs.readFileSync(credentials, 'utf8'));
  assert.equal(fs.statSync(credentials).mode & 0o777, 0o600);
  assert(!created.stdout.includes(saved.key));
  const retried = await run('create', credentials, '--accept-policy', POLICY);
  assert.equal(JSON.parse(created.stdout).id, JSON.parse(retried.stdout).id);
  await run('leave', credentials, '--file', body, '--op', 'client-test');
  const read = await run('open', credentials);
  assert.equal(JSON.parse(read.stdout).objects[0].body.text, 'Only synthetic content');
  assert(!read.stdout.includes(saved.key));
});
