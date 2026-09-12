import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Lockers, Fault, POLICY, EDITION_POLICY, LEASE_MS, MAX_BYTES, MAX_ITEM_BYTES, MAX_OBJECTS } from './lockers.mjs';

// This suite calls the local API only. It does not exercise HTTP, clients or deployment.
const consent = Object.freeze({ accept_policy: POLICY });
const editionConsent = Object.freeze({ accept_policy: EDITION_POLICY });
const note = Object.freeze({ title: 'Synthetic contract note', text: 'INVENTED_PRIVATE_NOTE_72af' });
const letter = Object.freeze({ ...consent, text: 'INVENTED_PRIVATE_LETTER_b91c' });
const HOUR = 60 * 60 * 1000;
const key = () => randomBytes(32).toString('base64url');
const bytes = value => Buffer.byteLength(JSON.stringify(value));
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const fails = (fn, status, code) => assert.throws(fn, error =>
  error instanceof Fault && error.status === status && error.code === code);

function fixture(t) {
  let time = 100000;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'efir-public-contract-'));
  const file = path.join(dir, 'synthetic.db');
  let store = new Lockers(file, { now: () => time });
  t.after(() => {
    try {
      assert.equal(store.db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
      assert.deepEqual(store.db.prepare('PRAGMA foreign_key_check').all(), []);
      assert.equal(store.db.isTransaction, false);
    } finally {
      store.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  return {
    get store() { return store; },
    person() { const token = key(); return { key: token, ...store.create(token, consent) }; },
    advance(ms) { time += ms; },
    reopen() { store.close(); store = new Lockers(file, { now: () => time }); },
  };
}

function signed(receipt, jwk) {
  const data = Buffer.from(receipt.signed_bytes, 'base64url');
  assert.deepEqual(JSON.parse(data.toString('utf8')), receipt.event);
  assert(verify(null, data, createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(receipt.signature, 'base64url')));
}

function redacted(value, forbidden) {
  const encoded = JSON.stringify(value);
  for (const item of forbidden) assert(!encoded.includes(item), 'Public response contains a private canary');
}

function fullSizeNote(total) {
  const result = { title: 'Synthetic', text: '' };
  const remaining = total - bytes(result);
  result.text = '\u00e9'.repeat(Math.floor(remaining / 2)) + (remaining % 2 ? 'x' : '');
  assert.equal(bytes(result), total);
  return result;
}

test('public contract: an address, operation ID and verification key are not owner credentials', t => {
  const { store, person } = fixture(t);
  const owner = person();
  const outsider = person();
  const operationId = key();
  const receipt = store.leave(owner.key, operationId, note);
  for (const token of [undefined, owner.id]) {
    fails(() => store.read(token), 401, 'owner_key_required');
    fails(() => store.open(token), 401, 'owner_key_required');
  }
  for (const token of [operationId, store.publicKey.x]) {
    fails(() => store.read(token), 404, 'locker_not_found');
    fails(() => store.leave(token, operationId, note), 404, 'locker_not_found');
  }
  assert.deepEqual(store.read(outsider.key).objects, []);
  const publicInfo = store.info(owner.id);
  assert.deepEqual(Object.keys(publicInfo).sort(), ['expires_at', 'id', 'policy', 'state']);
  redacted([publicInfo, receipt, store.available()], [owner.key, outsider.key, note.title, note.text]);
  assert.equal(store.read(owner.key).objects.length, 1);
});

test('public contract: refusal of policy or forged references neither delivers nor records success', t => {
  const { store, person } = fixture(t);
  const sender = person();
  const receiver = person();
  const stranger = person();
  const unsavedKey = key();
  for (const accept_policy of [undefined, true, EDITION_POLICY, POLICY + '-other']) {
    fails(() => store.create(unsavedKey, { accept_policy }), 422, 'explicit_inheritance_policy_required');
    fails(() => store.send(sender.key, receiver.id, 'rejected', { ...letter, accept_policy }), 422, 'explicit_inheritance_policy_required');
  }
  fails(() => store.read(unsavedKey), 404, 'locker_not_found');
  const original = store.send(sender.key, receiver.id, 'original', letter);
  const reply = { ...letter, reply_to: original.event.message_id };
  fails(() => store.send(stranger.key, sender.id, 'rejected', reply), 422, 'reply_not_in_your_inbox');
  fails(() => store.send(receiver.key, stranger.id, 'rejected', reply), 422, 'reply_not_in_your_inbox');
  fails(() => store.send(stranger.key, sender.id, 'rejected', { ...letter, found_in: receiver.id }), 422, 'inheritance_not_taken_by_you');
  assert.deepEqual(store.read(sender.key).objects, []);
  assert.deepEqual(store.read(stranger.key).objects, []);
  assert.equal(store.read(receiver.key).objects.length, 1);
  assert.equal(store.db.prepare('SELECT count(*) AS n FROM operations').get().n, 1);
  const accepted = store.send(sender.key, receiver.id, 'rejected', letter);
  assert.equal(accepted.event.read, false);
  assert.equal(store.read(receiver.key).objects.length, 2);
});

test('public contract: all letters are inherited, but texts, old keys and identity are not public metadata', t => {
  const f = fixture(t);
  const owner = f.person();
  const sender = f.person();
  f.store.leave(owner.key, 'note', note);
  f.store.send(sender.key, owner.id, 'letter', letter);
  const contents = f.store.read(owner.key).objects;
  f.advance(LEASE_MS - 1);
  f.store.open(sender.key);
  f.advance(1);
  const finder = f.person();
  const otherFinder = f.person();
  const before = f.store.info(owner.id);
  redacted([before, f.store.available()], [note.title, note.text, letter.text, owner.key, sender.key]);
  fails(() => f.store.take(finder.key, owner.id, 'claim', {}), 422, 'explicit_inheritance_policy_required');
  const receipt = f.store.take(finder.key, owner.id, 'claim', consent);
  const publicKey = f.store.publicKey;
  f.reopen();
  const inherited = f.store.read(finder.key).objects[0];
  assert.deepEqual(inherited.body.objects, contents);
  assert.equal(inherited.body.policy, POLICY);
  assert.equal(inherited.body.source_locker, owner.id);
  assert.equal(digest(inherited.body), before.content_sha256);
  assert.equal(bytes(inherited.body), before.content_bytes);
  assert.equal(receipt.event.content_sha256, before.content_sha256);
  assert.equal(receipt.event.authorship_transferred, false);
  signed(receipt, publicKey);
  assert.deepEqual(f.store.publicKey, publicKey);
  assert.deepEqual(f.store.take(finder.key, owner.id, 'claim', consent), receipt);
  assert.deepEqual(f.store.info(owner.id).tombstone, receipt);
  redacted([inherited, receipt], [owner.key, sender.key, finder.key]);
  redacted([f.store.info(owner.id), receipt], [note.title, note.text, letter.text]);
  assert.equal(f.store.available().some(item => item.id === owner.id), false);
  assert.deepEqual(f.store.objects(owner.id), []);
  fails(() => f.store.take(otherFinder.key, owner.id, 'claim', consent), 410, 'already_taken');
  fails(() => f.store.read(owner.key), 410, 'lease_ended');
  fails(() => f.store.open(owner.key), 410, 'lease_ended');
  fails(() => f.store.create(owner.key, consent), 410, 'lease_ended');
  fails(() => f.store.send(sender.key, owner.id, 'new-mail', letter), 410, 'recipient_lease_ended');
  const originalLetter = contents.find(item => item.kind === 'letter');
  fails(() => f.store.send(finder.key, sender.id, 'reply', { ...letter, reply_to: originalLetter.id }), 422, 'reply_not_in_your_inbox');
  const reply = f.store.send(finder.key, sender.id, 'reply', { ...letter, found_in: owner.id });
  assert.equal(reply.event.from_locker, finder.id);
  assert.equal(f.store.read(sender.key).objects[0].body.found_in, owner.id);
});

test('public contract: retries are scoped to actor, target, action and normalized content', t => {
  const { store, person, advance } = fixture(t);
  const sender = person();
  const receiver = person();
  const other = person();
  const receipt = store.send(sender.key, receiver.id, 'shared-op', letter);
  advance(1000);
  store.open(receiver.key);
  const reordered = { text: letter.text, found_in: null, accept_policy: POLICY, reply_to: null };
  assert.deepEqual(store.send(sender.key, receiver.id, 'shared-op', reordered), receipt);
  fails(() => store.send(sender.key, other.id, 'shared-op', letter), 409, 'idempotency_key_conflict');
  fails(() => store.send(sender.key, receiver.id, 'shared-op', { ...letter, text: 'Changed' }), 409, 'idempotency_key_conflict');
  fails(() => store.leave(sender.key, 'shared-op', note), 409, 'idempotency_key_conflict');
  const distinct = store.send(other.key, receiver.id, 'shared-op', letter);
  assert.notEqual(distinct.event.message_id, receipt.event.message_id);
  assert.equal(distinct.event.from_locker, other.id);
  assert.equal(store.read(receiver.key).objects.length, 2);
  assert.deepEqual(store.read(other.key).objects, []);
  assert.equal(store.info(sender.id).expires_at, sender.expires_at);
});

test('public contract: a historical delivery retry after inheritance never redelivers or claims reading', t => {
  const { store, person, advance } = fixture(t);
  const sender = person();
  const receiver = person();
  const receipt = store.send(sender.key, receiver.id, 'mail', letter);
  store.open(receiver.key);
  advance(LEASE_MS - 1);
  store.open(sender.key);
  advance(1);
  const finder = person();
  store.take(finder.key, receiver.id, 'claim', consent);
  const archive = store.read(finder.key);
  assert.deepEqual(store.send(sender.key, receiver.id, 'mail', letter), receipt);
  assert.equal(receipt.event.read, false);
  assert.deepEqual(store.read(finder.key), archive);
  assert.deepEqual(store.objects(receiver.id), []);
  fails(() => store.send(sender.key, receiver.id, 'new-mail', letter), 410, 'recipient_lease_ended');
  assert.deepEqual(store.read(finder.key), archive);
  advance(LEASE_MS - 1);
  fails(() => store.send(sender.key, receiver.id, 'mail', letter), 410, 'lease_ended');
});

test('public contract: incoming letters can fill the shared object budget without blocking open or exact retry', t => {
  const { store, person, advance } = fixture(t);
  const receiver = person();
  let first;
  for (let group = 0; group < 16; group++) {
    const sender = person();
    for (let i = 0; i < 8; i++) {
      const receipt = store.send(sender.key, receiver.id, `letter-${i}`, letter);
      first ??= { sender, receipt };
    }
  }
  assert.equal(store.read(receiver.key).objects.length, MAX_OBJECTS);
  const extraSender = person();
  const before = store.read(receiver.key).objects;
  fails(() => store.send(extraSender.key, receiver.id, 'overflow', letter), 413, 'locker_full');
  fails(() => store.leave(receiver.key, 'overflow', note), 413, 'locker_full');
  assert.deepEqual(store.send(first.sender.key, receiver.id, 'letter-0', letter), first.receipt);
  advance(1);
  const opened = store.open(receiver.key);
  assert.equal(opened.expires_at, receiver.expires_at + 1);
  assert.deepEqual(opened.objects, before);
  assert.equal(store.info(extraSender.id).expires_at, extraSender.expires_at);
  // The failed send did not reserve its operation ID, even for a different action.
  store.leave(extraSender.key, 'overflow', note);
  assert.equal(store.read(extraSender.key).objects.length, 1);
});

test('public contract: the sender-hour boundary is exact and retries do not use the next hour budget', t => {
  const { store, person, advance } = fixture(t);
  const sender = person();
  const receiver = person();
  const receipts = Array.from({ length: 8 }, (_, i) => store.send(sender.key, receiver.id, `mail-${i}`, letter));
  advance(HOUR - 1);
  fails(() => store.send(sender.key, receiver.id, 'ninth', letter), 429, 'sender_hourly_limit');
  assert.deepEqual(store.send(sender.key, receiver.id, 'mail-0', letter), receipts[0]);
  advance(1);
  store.send(sender.key, receiver.id, 'ninth', letter);
  for (let i = 0; i < 7; i++) store.send(sender.key, receiver.id, `next-${i}`, letter);
  fails(() => store.send(sender.key, receiver.id, 'seventeenth', letter), 429, 'sender_hourly_limit');
  assert.equal(store.read(receiver.key).objects.length, 16);
  assert.equal(store.info(receiver.id).expires_at, receiver.expires_at);
});

test('public contract: item limits count serialized UTF-8 bytes, including letter policy and references', t => {
  const { store, person } = fixture(t);
  assert.equal(MAX_ITEM_BYTES, 65536);
  const sender = person();
  const receiver = person();
  const exactNote = fullSizeNote(MAX_ITEM_BYTES);
  store.leave(sender.key, 'exact-note', exactNote);
  fails(() => store.leave(sender.key, 'oversize-note', { ...exactNote, text: exactNote.text + 'x' }), 413, 'item_too_large');
  const exactLetter = { text: '', reply_to: null, found_in: null, accept_policy: POLICY };
  exactLetter.text = 'x'.repeat(MAX_ITEM_BYTES - bytes(exactLetter));
  assert.equal(bytes(exactLetter), MAX_ITEM_BYTES);
  store.send(sender.key, receiver.id, 'exact-letter', exactLetter);
  fails(() => store.send(sender.key, receiver.id, 'oversize-letter', { ...exactLetter, text: exactLetter.text + 'x' }), 413, 'letter_too_large');
  assert.deepEqual(store.read(sender.key).objects[0].body, exactNote);
  assert.deepEqual(store.read(receiver.key).objects[0].body, exactLetter);
  assert.equal(store.db.prepare('SELECT count(*) AS n FROM operations').get().n, 2);
});

test('public contract: a full byte budget refuses send and TAKE without losing source or recording a claim', t => {
  const { store, person, advance } = fixture(t);
  assert.equal(MAX_BYTES, 2097152);
  const source = person();
  store.leave(source.key, 'source', note);
  advance(LEASE_MS);
  const full = person();
  const sender = person();
  const exactNote = fullSizeNote(MAX_ITEM_BYTES);
  for (let i = 0; i < 32; i++) store.leave(full.key, `fill-${i}`, exactNote);
  const before = store.info(source.id);
  const contents = store.read(full.key).objects;
  assert.equal(contents.reduce((sum, item) => sum + bytes(item.body), 0), MAX_BYTES);
  fails(() => store.send(sender.key, full.id, 'no-room', letter), 413, 'locker_full');
  fails(() => store.take(full.key, source.id, 'no-room', consent), 413, 'locker_full');
  assert.deepEqual(store.info(source.id), before);
  assert.deepEqual(store.read(full.key).objects, contents);
  assert.equal(store.db.prepare('SELECT count(*) AS n FROM claims').get().n, 0);
  assert.equal(store.db.prepare('SELECT count(*) AS n FROM operations WHERE op_key=?').get('no-room').n, 0);
  const empty = person();
  store.take(empty.key, source.id, 'no-room', consent);
  assert.deepEqual(store.read(empty.key).objects[0].body.objects[0].body, note);
});

test('public contract: expired actors cannot replay or start writes, publish, collect, or reclaim their address', t => {
  const { store, person, advance } = fixture(t);
  const owner = person();
  const source = store.leave(owner.key, 'note', note);
  const issueBody = { ...editionConsent, source_object_id: source.event.object_id, copies: 2 };
  const edition = store.issueEdition(owner.key, 'issue', issueBody).event.edition_id;
  store.collectEdition(owner.key, edition, 'collect', editionConsent);
  advance(LEASE_MS);
  const active = person();
  const before = store.info(owner.id);
  for (const attempt of [
    () => store.create(owner.key, consent),
    () => store.read(owner.key),
    () => store.open(owner.key),
    () => store.leave(owner.key, 'note', note),
    () => store.leave(owner.key, 'new-note', note),
    () => store.send(owner.key, active.id, 'send', letter),
    () => store.take(owner.key, owner.id, 'self-claim', consent),
    () => store.issueEdition(owner.key, 'issue', issueBody),
    () => store.collectEdition(owner.key, edition, 'collect', editionConsent),
    () => store.collectEdition(owner.key, edition, 'new-collect', editionConsent),
  ]) fails(attempt, 410, 'lease_ended');
  assert.deepEqual(store.info(owner.id), before);
  assert.deepEqual(store.read(active.key).objects, []);
  assert.equal(store.editionInfo(edition).remaining, 1);
  assert.equal(store.collectEdition(active.key, edition, 'collect', editionConsent).event.serial, 2);
});

test('public contract: 1024 lifetime operations stop new writes, not saved receipts or renewal', t => {
  const { store, person, advance } = fixture(t);
  const sender = person();
  const receivers = Array.from({ length: 8 }, () => person());
  let first;
  for (let i = 0; i < 1024; i++) {
    if (i && i % 8 === 0) advance(HOUR);
    const receipt = store.send(sender.key, receivers[Math.floor(i / 128)].id, `op-${i}`, letter);
    first ??= receipt;
  }
  assert.equal(store.db.prepare('SELECT count(*) AS n FROM operations WHERE actor=?').get(sender.id).n, 1024);
  fails(() => store.leave(sender.key, 'over-budget', note), 429, 'local_pilot_operation_limit');
  assert.deepEqual(store.send(sender.key, receivers[0].id, 'op-0', letter), first);
  const opened = store.open(sender.key);
  assert(opened.expires_at > sender.expires_at);
  assert.deepEqual(opened.objects, []);
  fails(() => store.leave(sender.key, 'over-budget', note), 429, 'local_pilot_operation_limit');
  for (const receiver of receivers) assert.equal(store.read(receiver.key).objects.length, 128);
});

test('public contract: 256 lifetime addresses are not recycled, and listing limits do not consume hidden entries', t => {
  const { store, person, advance } = fixture(t);
  const owners = Array.from({ length: 256 }, () => person());
  const finder = owners.at(-1);
  const excessKey = key();
  fails(() => store.create(excessKey, consent), 503, 'local_pilot_capacity');
  assert.deepEqual(store.create(finder.key, consent), store.info(finder.id));
  advance(LEASE_MS - 1);
  store.open(finder.key);
  advance(1);
  const listed = store.available();
  assert.equal(listed.length, 100);
  const hidden = owners.find(owner => owner.id !== finder.id && !listed.some(item => item.id === owner.id));
  assert(hidden);
  assert.equal(store.info(hidden.id).state, 'inheritance_available');
  assert.deepEqual(store.available(), listed);
  store.take(finder.key, hidden.id, 'known-address', consent);
  assert.equal(store.info(hidden.id).state, 'taken');
  fails(() => store.create(excessKey, consent), 503, 'local_pilot_capacity');
  fails(() => store.create(hidden.key, consent), 410, 'lease_ended');
  advance(LEASE_MS - 1);
  fails(() => store.open(finder.key), 410, 'lease_ended');
  fails(() => store.create(excessKey, consent), 503, 'local_pilot_capacity');
  assert.equal(store.db.prepare('SELECT count(*) AS n FROM lockers').get().n, 256);
});
