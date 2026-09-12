import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, createPublicKey, verify } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Worker } from 'node:worker_threads';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { Lockers, POLICY, EDITION_POLICY, LEASE_MS, sha } from './lockers.mjs';
import { createServer } from './server.mjs';

const consent = { accept_policy: POLICY };
const editionConsent = { accept_policy: EDITION_POLICY };
const key = () => randomBytes(32).toString('base64url');
const content = { title: 'Invented archive fragment', text: 'Question: what did you find? Answer: a small blue door.' };
const fails = (fn, code) => assert.throws(fn, error => error.code === code);
function setup(t) {
  let time = 100000;
  const store = new Lockers(':memory:', { now: () => time });
  t.after(() => store.close());
  const person = () => { const token = key(); return { key: token, ...store.create(token, consent) }; };
  return { store, person, advance: ms => { time += ms; } };
}
function release(store, publisher, copies = 5, op = 'edition') {
  const source = store.leave(publisher.key, 'source', content);
  const body = { ...editionConsent, source_object_id: source.event.object_id, copies };
  const manifest = store.issueEdition(publisher.key, op, body);
  return { id: manifest.event.edition_id, source, body, manifest };
}
function signed(receipt, jwk) {
  const bytes = Buffer.from(receipt.signed_bytes, 'base64url');
  assert.deepEqual(JSON.parse(bytes.toString()), receipt.event);
  assert(verify(null, bytes, createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(receipt.signature, 'base64url')));
}

test('edition release requires explicit agreement and a fixed integer budget', t => {
  const { store, person } = setup(t); const a = person();
  const source = store.leave(a.key, 'source', content).event.object_id;
  const body = { source_object_id: source, copies: 5 };
  fails(() => store.issueEdition(a.key, 'no', body), 'explicit_edition_policy_required');
  for (const copies of [0, -1, 101, 1.5, '5', null]) {
    fails(() => store.issueEdition(a.key, 'bad', { ...body, ...editionConsent, copies }), 'copies_must_be_integer_1_to_100');
  }
  assert.equal(store.editions().length, 0);
  store.issueEdition(a.key, 'hundred', { ...body, ...editionConsent, copies: 100 });
  assert.equal(store.editions()[0].remaining, 100);
});
test('only the publisher own treasure can be released, not incoming letters or received copies', t => {
  const { store, person } = setup(t); const a = person(); const b = person();
  const edition = release(store, a, 1);
  const body = { ...editionConsent, copies: 1 };
  fails(() => store.issueEdition(b.key, 'stolen', { ...body, source_object_id: edition.source.event.object_id }), 'own_treasure_required');
  const letter = store.send(a.key, b.id, 'letter', { ...consent, text: 'Not permission to publish this as your own treasure.' });
  fails(() => store.issueEdition(b.key, 'letter', { ...body, source_object_id: letter.event.message_id }), 'own_treasure_required');
  const copy = store.collectEdition(b.key, edition.id, 'collect', editionConsent);
  fails(() => store.issueEdition(b.key, 'copy', { ...body, source_object_id: copy.event.copy_id }), 'own_treasure_required');
  assert.equal(store.db.prepare('SELECT count(*) AS n FROM editions').get().n, 1);
});
test('five certified issues exhaust the dispenser, not the publisher master or recipient copies', t => {
  const { store, person } = setup(t); const a = person(); const b = person();
  const edition = release(store, a);
  signed(edition.manifest, store.publicKey);
  assert.equal(edition.manifest.event.author_identity_verified, false);
  assert(!JSON.stringify(store.editionInfo(edition.id)).includes(content.text));
  assert(!JSON.stringify(store.editions()).includes(content.text));
  const copyIds = new Set();
  for (let i = 1; i <= 5; i++) {
    const certificate = store.collectEdition(b.key, edition.id, `collect-${i}`, editionConsent);
    signed(certificate, edition.manifest.public_key);
    assert.equal(certificate.event.serial, i);
    assert.equal(certificate.event.of, 5);
    assert.equal(certificate.event.recipient_locker, b.id);
    assert.equal(certificate.event.authorship_transferred, false);
    assert.equal(certificate.event.content_sha256, sha(JSON.stringify(content)));
    assert.equal(certificate.event.manifest_sha256, sha(Buffer.from(edition.manifest.signed_bytes, 'base64url')));
    copyIds.add(certificate.event.copy_id);
    const copy = store.read(b.key).objects.find(object => object.id === certificate.event.copy_id);
    assert.deepEqual(copy.body.content, content);
    assert.deepEqual(copy.body.certificate, certificate);
    assert.deepEqual(copy.body.manifest, edition.manifest);
    assert.equal(store.editionInfo(edition.id).remaining, 5 - i);
  }
  assert.equal(copyIds.size, 5);
  fails(() => store.collectEdition(b.key, edition.id, 'sixth', editionConsent), 'edition_exhausted');
  assert.equal(store.editionInfo(edition.id).state, 'exhausted');
  assert.equal(store.editionRow(edition.id).body, null);
  assert.equal(store.editions().length, 0);
  assert.equal(store.read(b.key).objects.length, 5);
  assert.deepEqual(store.read(a.key).objects[0].body, content);
  assert.equal(store.db.prepare('SELECT count(*) AS n FROM edition_issues').get().n, 5);
  // Operation logs retain proofs, never an extra plaintext artifact dispenser.
  assert(!JSON.stringify(store.db.prepare('SELECT result FROM operations').all()).includes(content.text));
});
test('issue and collect retries preserve exact receipts, including after exhaustion', t => {
  const { store, person } = setup(t); const a = person(); const b = person();
  const edition = release(store, a, 1);
  const first = store.collectEdition(b.key, edition.id, 'same', editionConsent);
  assert.deepEqual(store.collectEdition(b.key, edition.id, 'same', editionConsent), first);
  assert.deepEqual(store.issueEdition(a.key, 'edition', edition.body), edition.manifest);
  fails(() => store.issueEdition(a.key, 'edition', { ...edition.body, copies: 2 }), 'idempotency_key_conflict');
  assert.equal(store.read(b.key).objects.length, 1);
  const second = store.issueEdition(a.key, 'new-edition', edition.body);
  assert.notEqual(second.event.edition_id, edition.id);
  assert.equal(second.event.content_sha256, edition.manifest.event.content_sha256);
  fails(() => store.collectEdition(b.key, second.event.edition_id, 'same', editionConsent), 'idempotency_key_conflict');
});
test('a full destination rolls back the issue without consuming a copy or recording a completed operation', t => {
  const { store, person } = setup(t); const a = person(); const b = person();
  const edition = release(store, a, 1);
  for (let i = 0; i < 128; i++) store.leave(b.key, `fill-${i}`, { title: 'F', text: 'x' });
  fails(() => store.collectEdition(b.key, edition.id, 'take', editionConsent), 'locker_full');
  assert.equal(store.editionInfo(edition.id).remaining, 1);
  assert.notEqual(store.editionRow(edition.id).body, null);
  assert.equal(store.db.prepare('SELECT count(*) AS n FROM edition_issues').get().n, 0);
  assert.equal(store.db.prepare("SELECT count(*) AS n FROM operations WHERE actor=? AND op_key='take'").get(b.id).n, 0);
  const c = person();
  assert.equal(store.collectEdition(c.key, edition.id, 'take', editionConsent).event.serial, 1);
});
test('inactive readers and missing agreement consume no copies; published edition survives its publisher lease', t => {
  const { store, person, advance } = setup(t); const a = person(); const b = person();
  const edition = release(store, a, 1);
  fails(() => store.collectEdition(b.key, edition.id, 'missing', {}), 'explicit_edition_policy_required');
  advance(LEASE_MS);
  fails(() => store.collectEdition(b.key, edition.id, 'inactive', editionConsent), 'lease_ended');
  assert.equal(store.editionInfo(edition.id).remaining, 1);
  const c = person();
  assert.equal(store.collectEdition(c.key, edition.id, 'active', editionConsent).event.serial, 1);
});
test('certified copies are inherited with the original issuance identity intact', t => {
  const { store, person, advance } = setup(t); const a = person(); const b = person();
  const edition = release(store, a, 1);
  const certificate = store.collectEdition(b.key, edition.id, 'get', editionConsent);
  advance(LEASE_MS); const finder = person();
  const transfer = store.take(finder.key, b.id, 'inherit', consent);
  const archive = store.read(finder.key).objects[0];
  const inheritedCopy = archive.body.objects[0];
  assert.equal(transfer.event.finder_locker, finder.id);
  assert.equal(inheritedCopy.kind, 'edition_copy');
  assert.deepEqual(inheritedCopy.body.content, content);
  assert.deepEqual(inheritedCopy.body.certificate, certificate);
  assert.equal(inheritedCopy.body.certificate.event.recipient_locker, b.id);
  signed(inheritedCopy.body.certificate, inheritedCopy.body.manifest.public_key);
  assert.equal(store.editionInfo(edition.id).issued, 1);
});
test('portable certificate verification rejects changed content or signed bytes', t => {
  const { store, person } = setup(t); const a = person(); const b = person();
  const edition = release(store, a, 1);
  store.collectEdition(b.key, edition.id, 'get', editionConsent);
  const exported = JSON.parse(JSON.stringify(store.read(b.key).objects[0].body));
  signed(exported.manifest, exported.manifest.public_key);
  signed(exported.certificate, exported.manifest.public_key);
  assert.equal(sha(JSON.stringify(exported.content)), exported.certificate.event.content_sha256);
  exported.content.text += ' changed';
  assert.notEqual(sha(JSON.stringify(exported.content)), exported.certificate.event.content_sha256);
  const cert = exported.certificate;
  const changed = Buffer.from(JSON.stringify({ ...cert.event, serial: 100 }));
  assert(!verify(null, changed, createPublicKey({ key: exported.manifest.public_key, format: 'jwk' }), Buffer.from(cert.signature, 'base64url')));
});
test('local edition admission cap is applied without blocking retries', t => {
  const { store, person } = setup(t); const a = person(); const edition = release(store, a, 1);
  for (let i = 1; i < 16; i++) store.issueEdition(a.key, `edition-${i}`, edition.body);
  fails(() => store.issueEdition(a.key, 'seventeenth', edition.body), 'local_pilot_edition_limit');
  assert.deepEqual(store.issueEdition(a.key, 'edition', edition.body), edition.manifest);
  assert.equal(store.db.prepare('SELECT count(*) AS n FROM editions').get().n, 16);
});
test('edition budget, certificates, keys and exhaustion survive reopening the database', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'efir-edition-restart-'));
  const file = path.join(dir, 'test.db'); let store = new Lockers(file);
  try {
    const a = { key: key() }, b = { key: key() };
    store.create(a.key, consent); store.create(b.key, consent);
    const edition = release(store, a, 2); const pub = store.publicKey;
    const first = store.collectEdition(b.key, edition.id, 'first', editionConsent);
    store.close(); store = new Lockers(file);
    assert.deepEqual(store.publicKey, pub);
    assert.equal(store.editionInfo(edition.id).remaining, 1);
    assert.deepEqual(store.collectEdition(b.key, edition.id, 'first', editionConsent), first);
    const last = store.collectEdition(b.key, edition.id, 'last', editionConsent);
    assert.equal(last.event.serial, 2);
    store.close(); store = new Lockers(file);
    assert.equal(store.editionInfo(edition.id).state, 'exhausted');
    assert.equal(store.editionRow(edition.id).body, null);
    assert.deepEqual(store.collectEdition(b.key, edition.id, 'last', editionConsent), last);
    assert.equal(store.db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
    assert.equal(store.db.prepare('PRAGMA foreign_key_check').all().length, 0);
  } finally { store.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});
test('two workers race for the last copy; only one receives its serial', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'efir-edition-race-'));
  const file = path.join(dir, 'race.db'); const store = new Lockers(file);
  const a = { key: key() }; store.create(a.key, consent);
  const edition = release(store, a, 1);
  const tokens = [key(), key()]; tokens.forEach(token => store.create(token, consent));
  const barrier = new SharedArrayBuffer(4);
  const workers = [];
  try {
    const results = await Promise.all(tokens.map(token => new Promise((resolve, reject) => {
      const worker = new Worker(`
        const { workerData: d, parentPort } = require('node:worker_threads');
        import(d.module).then(({Lockers, EDITION_POLICY}) => {
          const s = new Lockers(d.file);
          const barrier = new Int32Array(d.barrier);
          parentPort.postMessage({ready: true});
          Atomics.wait(barrier, 0, 0, 10000);
          try { parentPort.postMessage(s.collectEdition(d.token, d.edition, 'race', {accept_policy: EDITION_POLICY}).event.serial); }
          catch(e) { parentPort.postMessage(e.code || e.message); }
          finally { s.close(); }
        }).catch(e => { throw e; });
      `, { eval: true, workerData: { module: new URL('./lockers.mjs', import.meta.url).href, file, token, edition: edition.id, barrier } });
      const item = { worker, ready: false }; workers.push(item); let result;
      worker.on('message', value => {
        if (value?.ready) {
          item.ready = true;
          if (workers.length === 2 && workers.every(item => item.ready)) {
            Atomics.store(new Int32Array(barrier), 0, 1); Atomics.notify(new Int32Array(barrier), 0);
          }
        } else result = value;
      });
      worker.on('error', reject);
      worker.on('exit', code => code ? reject(new Error(`worker exit ${code}`)) : resolve(result));
    })));
    assert.deepEqual(results.sort(), [1, 'edition_exhausted']);
    assert.equal(store.db.prepare('SELECT count(*) AS n FROM edition_issues').get().n, 1);
    assert.equal(store.editionInfo(edition.id).remaining, 0);
  } finally {
    for (const { worker } of workers) await worker.terminate();
    store.close(); fs.rmSync(dir, { recursive: true, force: true });
  }
});
test('HTTP readers see edition metadata without consuming; explicit authenticated POST collects', async t => {
  const { store, person } = setup(t); const a = person(); const b = person();
  const source = store.leave(a.key, 'source', content);
  const server = createServer(store);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (route, token, body, op = 'http') => fetch(base + route, {
    method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', 'Idempotency-Key': op }, body: JSON.stringify(body),
  });
  const published = await post('/editions', a.key, { ...editionConsent, source_object_id: source.event.object_id, copies: 1 });
  assert.equal(published.status, 200);
  const declaration = await published.json(); const id = declaration.event.edition_id;
  const manifest = await (await fetch(base + '/efir/lockers/')).json();
  assert.equal(manifest.edition_policy, EDITION_POLICY);
  assert(manifest.features.includes('limited-editions-v0'));
  for (const route of ['/editions', `/editions/${id}`]) {
    const response = await fetch(base + route); assert.equal(response.status, 200);
    assert(!(await response.text()).includes(content.text));
  }
  for (const method of ['GET', 'HEAD']) {
    const response = await fetch(base + `/editions/${id}/take`, { method });
    assert.equal(response.status, 405);
  }
  assert.equal((await post(`/editions/${id}/take`, '', editionConsent)).status, 401);
  assert.equal((await post(`/editions/${id}/take`, b.key, {})).status, 422);
  assert.equal(store.editionInfo(id).remaining, 1);
  const response = await post(`/editions/${id}/take`, b.key, editionConsent);
  assert.equal(response.status, 200); const certificate = await response.json();
  assert.deepEqual(await (await post(`/editions/${id}/take`, b.key, editionConsent)).json(), certificate);
  assert.equal((await post(`/editions/${id}/take`, b.key, editionConsent, 'sixth')).status, 410);
  assert.equal((await (await fetch(base + `/editions/${id}`)).json()).state, 'exhausted');
});
test('guest CLI issues and collects a numbered artifact without exposing its key', async t => {
  const { store } = setup(t); const server = createServer(store);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'efir-edition-client-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const credentials = path.join(dir, 'guest.credential.json'); const note = path.join(dir, 'note.json');
  fs.writeFileSync(note, JSON.stringify(content));
  const run = (...args) => promisify(execFile)(process.execPath, [new URL('./client.mjs', import.meta.url).pathname, ...args]);
  await run('create', credentials, '--url', `http://127.0.0.1:${server.address().port}`, '--accept-policy', POLICY);
  const secret = JSON.parse(fs.readFileSync(credentials, 'utf8')).key;
  const source = JSON.parse((await run('leave', credentials, '--file', note, '--op', 'note')).stdout).event.object_id;
  const issued = await run('issue', credentials, '--source', source, '--copies', '5', '--op', 'edition', '--accept-policy', EDITION_POLICY);
  const id = JSON.parse(issued.stdout).event.edition_id;
  await assert.rejects(run('collect', credentials, '--source', id), error => error.code === 1 && error.stderr.includes('Read the edition terms'));
  const args = ['collect', credentials, '--source', id, '--op', 'copy', '--accept-policy', EDITION_POLICY];
  const collected = await run(...args); const retried = await run(...args);
  assert.deepEqual(JSON.parse(collected.stdout), JSON.parse(retried.stdout));
  assert.equal(JSON.parse(collected.stdout).event.serial, 1);
  assert.equal(store.editionInfo(id).remaining, 4);
  const exported = await run('read', credentials);
  const artifact = JSON.parse(exported.stdout).objects.find(item => item.kind === 'edition_copy');
  signed(artifact.body.certificate, artifact.body.manifest.public_key);
  for (const result of [issued, collected, retried, exported]) {
    assert(!result.stdout.includes(secret)); assert(!result.stderr.includes(secret));
  }
});
