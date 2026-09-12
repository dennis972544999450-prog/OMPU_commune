import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Lockers, POLICY, EDITION_POLICY, LEASE_MS } from './lockers.mjs';
import { createServer } from './server.mjs';

const consent = { accept_policy: POLICY };
const editionConsent = { accept_policy: EDITION_POLICY };
const note = { title: 'Synthetic review', text: 'A retained object' };
function person(store) {
  const key = randomBytes(32).toString('base64url');
  return { key, ...store.create(key, consent) };
}
function fixture(t) {
  let now = 1;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'efir-snapshot-test-'));
  const file = path.join(dir, 'test.db');
  const reader = new Lockers(file, { now: () => now });
  const writer = new Lockers(file, { now: () => now });
  t.after(() => { reader.close(); writer.close(); fs.rmSync(dir, { recursive: true, force: true }); });
  return { reader, writer, advance: ms => { now += ms; } };
}
async function httpFixture(t, store) {
  const server = createServer(store);
  await new Promise((resolve, reject) => {
    server.once('error', reject); server.listen(0, '127.0.0.1', resolve);
  });
  t.after(() => new Promise(resolve => server.close(resolve)));
  return `http://127.0.0.1:${server.address().port}`;
}

test('GET metadata stays coherent when another connection takes its source between reads', async t => {
  const { reader, writer, advance } = fixture(t); const source = person(reader);
  reader.leave(source.key, 'note', note);
  advance(LEASE_MS); const finder = person(writer); const before = reader.info(source.id);
  const bundle = reader.bundle.bind(reader); let receipt;
  // The second connection commits at the exact boundary that previously mixed two states.
  reader.bundle = id => {
    reader.bundle = bundle;
    receipt = writer.take(finder.key, source.id, 'take', consent);
    return bundle(id);
  };
  const base = await httpFixture(t, reader);
  const response = await fetch(`${base}/lockers/${source.id}`);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), before);
  const after = reader.info(source.id);
  assert.equal(after.state, 'taken');
  assert.equal(after.tombstone.event.content_sha256, before.content_sha256);
  assert.equal(receipt.event.content_sha256, before.content_sha256);
});

test('inheritance listing keeps one snapshot across candidate selection and individual metadata', t => {
  const { reader, writer, advance } = fixture(t); const source = person(reader);
  reader.leave(source.key, 'note', note); advance(LEASE_MS);
  const finder = person(writer); const before = reader.available();
  const info = reader.info.bind(reader);
  reader.info = (...args) => {
    reader.info = info; writer.take(finder.key, source.id, 'take', consent);
    return info(...args);
  };
  assert.deepEqual(reader.available(), before);
  assert.equal(reader.available().length, 0);
  assert.equal(reader.db.isTransaction, false);
});

test('owner export keeps its snapshot even when another connection sends during the read', t => {
  const { reader, writer } = fixture(t); const owner = person(reader); const sender = person(writer);
  reader.leave(owner.key, 'note', note); const before = reader.read(owner.key);
  const info = reader.info.bind(reader);
  reader.info = (...args) => {
    reader.info = info; writer.send(sender.key, owner.id, 'letter', { ...consent, text: 'Arrived during read' });
    return info(...args);
  };
  assert.deepEqual(reader.read(owner.key), before);
  assert.equal(reader.read(owner.key).objects.length, 2);
  assert.equal(reader.info(owner.id).expires_at, before.expires_at);
});

test('edition listing does not combine an available selection with an exhausted detail', t => {
  const { reader, writer } = fixture(t); const publisher = person(reader); const collector = person(writer);
  const source = reader.leave(publisher.key, 'note', note);
  const declaration = reader.issueEdition(publisher.key, 'release', { ...editionConsent, source_object_id: source.event.object_id, copies: 1 });
  const id = declaration.event.edition_id; const before = reader.editions();
  const info = reader.editionInfo.bind(reader);
  reader.editionInfo = edition => {
    reader.editionInfo = info; writer.collectEdition(collector.key, id, 'collect', editionConsent);
    return info(edition);
  };
  assert.deepEqual(reader.editions(), before);
  assert.equal(reader.editions().length, 0);
  assert.equal(reader.editionInfo(id).state, 'exhausted');
});

test('failed read snapshots leave no open transaction and compose with an existing write transaction', t => {
  const { reader, advance } = fixture(t); const source = person(reader);
  reader.leave(source.key, 'note', note); advance(LEASE_MS);
  const bundle = reader.bundle.bind(reader);
  reader.bundle = () => { throw new Error('synthetic_read_failure'); };
  assert.throws(() => reader.info(source.id), /synthetic_read_failure/);
  assert.equal(reader.db.isTransaction, false);
  reader.bundle = bundle;
  reader.transaction(() => {
    assert.equal(reader.info(source.id).state, 'inheritance_available');
    assert.equal(reader.db.isTransaction, true);
  });
  assert.equal(reader.db.isTransaction, false);
});

test('a late receipt-log failure rolls back both transfer types completely', t => {
  const { reader: store, advance } = fixture(t); const publisher = person(store);
  const source = store.leave(publisher.key, 'note', note);
  const edition = store.issueEdition(publisher.key, 'release', { ...editionConsent, source_object_id: source.event.object_id, copies: 1 });
  advance(LEASE_MS); const finder = person(store);
  store.db.exec("CREATE TEMP TRIGGER reject_result BEFORE INSERT ON operations BEGIN SELECT RAISE(ABORT, 'review_failure'); END");
  assert.throws(() => store.take(finder.key, publisher.id, 'take', consent), /review_failure/);
  assert.equal(store.info(publisher.id).state, 'inheritance_available');
  assert.equal(store.objects(publisher.id).length, 1);
  assert.equal(store.objects(finder.id).length, 0);
  assert.equal(store.db.prepare('SELECT count(*) AS n FROM claims').get().n, 0);
  assert.throws(() => store.collectEdition(finder.key, edition.event.edition_id, 'collect', editionConsent), /review_failure/);
  assert.equal(store.editionInfo(edition.event.edition_id).issued, 0);
  assert.notEqual(store.editionRow(edition.event.edition_id).body, null);
  assert.equal(store.db.prepare('SELECT count(*) AS n FROM edition_issues').get().n, 0);
  assert.equal(store.objects(finder.id).length, 0);
  assert.equal(store.db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
  assert.equal(store.db.prepare('PRAGMA foreign_key_check').all().length, 0);
});

test('HTTP certificate retry terms explicitly stop at the recipient lease boundary', async t => {
  const { reader, advance } = fixture(t); const publisher = person(reader); const collector = person(reader);
  const source = reader.leave(publisher.key, 'note', note);
  const edition = reader.issueEdition(publisher.key, 'release', { ...editionConsent, source_object_id: source.event.object_id, copies: 1 });
  const base = await httpFixture(t, reader);
  const manifest = await (await fetch(base + '/')).json();
  assert(manifest.edition_terms.some(text => text.includes('recipient lease is active') && text.includes('retry')));
  const request = () => fetch(`${base}/editions/${edition.event.edition_id}/take`, {
    method: 'POST', headers: { Authorization: `Bearer ${collector.key}`, 'Content-Type': 'application/json', 'Idempotency-Key': 'same' },
    body: JSON.stringify(editionConsent),
  });
  const first = await request(); assert.equal(first.status, 200);
  const certificate = await first.json(); advance(LEASE_MS);
  const retry = await request(); assert.equal(retry.status, 410);
  assert.deepEqual(await retry.json(), { error: 'lease_ended' });
  const persisted = reader.db.prepare('SELECT result FROM operations WHERE actor=? AND op_key=?').get(collector.id, 'same');
  assert.deepEqual(JSON.parse(persisted.result), certificate);
  assert.equal(reader.editionInfo(edition.event.edition_id).issued, 1);
});
