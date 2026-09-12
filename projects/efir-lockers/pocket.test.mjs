import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile, spawnSync } from 'node:child_process';
import { promisify } from 'node:util';
import { createServer as httpServer } from 'node:http';
import { randomBytes, createPublicKey, verify, generateKeyPairSync, sign } from 'node:crypto';
import { Lockers, POLICY, EDITION_POLICY, LEASE_MS, sha } from './lockers.mjs';
import { createServer } from './server.mjs';
import { verifyPocket, keyFingerprint, MAX_POCKET_BYTES } from './pocket-format.mjs';

const run = promisify(execFile);
const cli = new URL('dist/pocket.mjs', import.meta.url).pathname;
const consent = { accept_policy: POLICY };
const credential = () => randomBytes(32).toString('base64url');
const copy = value => JSON.parse(JSON.stringify(value));
function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'efir-pocket-'));
  let time = 100000;
  const store = new Lockers(path.join(dir, 'test.db'), { now: () => time });
  t.after(() => { store.close(); fs.rmSync(dir, { recursive: true, force: true }); });
  const key = credential(), address = store.create(key, consent).id;
  return { store, key, address, dir, advance: ms => { time += ms; } };
}
function unchanged(store) {
  return JSON.stringify(['lockers', 'objects', 'operations', 'claims', 'editions', 'edition_issues', 'settings']
    .map(table => store.db.prepare(`SELECT * FROM ${table}`).all()));
}
function independentVerify(pocket, jwk) {
  const event = JSON.parse(Buffer.from(pocket.receipt.signed_bytes, 'base64url'));
  assert(verify(null, Buffer.from(pocket.receipt.signed_bytes, 'base64url'), createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(pocket.receipt.signature, 'base64url')));
  const bytes = Buffer.from(pocket.content, 'base64url');
  assert.equal(sha(bytes), event.content_sha256);
  assert.equal(bytes.length, event.content_bytes);
  return JSON.parse(bytes);
}

test('pocket: whole consistent snapshot includes Unicode, letters, editions and nested inheritance', t => {
  const { store, key, advance } = fixture(t);
  const other = credential(); const otherId = store.create(other, consent).id;
  const note = { title: 'Привет', text: 'A line\nA second line: café, 海. <script>never execute me</script>' };
  const left = store.leave(key, 'note', note);
  const edition = store.issueEdition(key, 'issue', { source_object_id: left.event.object_id, copies: 2, accept_policy: EDITION_POLICY });
  store.collectEdition(other, edition.event.edition_id, 'collect', { accept_policy: EDITION_POLICY });
  store.send(key, otherId, 'letter', { ...consent, text: 'Only the recipient exports this letter.' });
  advance(LEASE_MS - 1); store.open(key); advance(2);
  store.take(key, otherId, 'take', consent);
  const before = unchanged(store);
  const pocket = store.pocket(key);
  assert.deepEqual(verifyPocket(pocket).snapshot, store.read(key));
  assert.deepEqual(independentVerify(pocket, store.publicKey), store.read(key));
  assert.equal(verifyPocket(pocket).snapshot.objects[1].body.objects.length, 2);
  assert.equal(unchanged(store), before);
  assert(!JSON.stringify(pocket).includes(key));
  assert(!Buffer.from(pocket.content, 'base64url').toString().includes(key));
});

test('pocket: exporting is read-only and does not renew or spend an operation', t => {
  const { store, key, advance } = fixture(t);
  const expiry = store.read(key).expires_at;
  advance(1234);
  const before = unchanged(store);
  const result = verifyPocket(store.pocket(key));
  assert.equal(result.summary.lease_ends_at_capture, expiry);
  assert.equal(result.summary.captured_at, 101234);
  assert.equal(unchanged(store), before);
  assert.equal(result.summary.key_anchor, 'embedded_key_only');
});

test('pocket: exported snapshot survives expiry and source transfer', t => {
  const { store, key, advance, dir } = fixture(t);
  store.leave(key, 'note', { title: 'Stay readable', text: 'Historical, not live ownership' });
  const pocket = store.pocket(key);
  const keyPin = keyFingerprint(store.publicKey);
  advance(LEASE_MS);
  assert.throws(() => store.pocket(key), /lease_ended/);
  const finder = credential(); store.create(finder, consent);
  store.take(finder, pocket.receipt.event.locker, 'take', consent);
  const file = path.join(dir, 'historical.json'); fs.writeFileSync(file, JSON.stringify(pocket));
  const snapshot = verifyPocket(pocket, { expectedKey: keyPin }).snapshot;
  assert.equal(snapshot.objects[0].body.text, 'Historical, not live ownership');
  assert.equal(snapshot.id, pocket.receipt.event.locker);
});

test('pocket: tampering with bytes, displayed event, signature, origin, ID or declared size is rejected', t => {
  const { store, key } = fixture(t);
  store.leave(key, 'note', { title: 'Original', text: 'Original bytes' });
  const original = store.pocket(key);
  for (const mutate of [
    p => { p.content = Buffer.from(Buffer.from(p.content, 'base64url').toString().replace('Original bytes', 'Forged contents')).toString('base64url'); },
    p => { p.receipt.event.custodian = 'https://evil.invalid'; },
    p => { p.receipt.event.locker = 'l_' + 'f'.repeat(32); },
    p => { p.receipt.event.content_bytes++; },
    p => { p.receipt.signature = Buffer.alloc(64).toString('base64url'); },
    p => { p.receipt.signer = 'https://evil.invalid'; },
    p => { p.content += '='; },
    p => { p.public_key.d = 'not a public key'; },
    p => { p.owner_key = key; },
    p => { p.format = 'unknown/0'; },
  ]) {
    const changed = copy(original); mutate(changed); assert.throws(() => verifyPocket(changed));
  }
  assert.throws(() => verifyPocket(original, { expectedLocker: 'l_' + '0'.repeat(32) }));
  assert.throws(() => verifyPocket(original, { expectedCustodian: 'another host' }));
});

test('pocket: an attacker re-signing with their own key cannot pass a retained host fingerprint', t => {
  const { store, key } = fixture(t);
  const pocket = store.pocket(key);
  const trusted = keyFingerprint(store.publicKey);
  const fake = generateKeyPairSync('ed25519');
  pocket.public_key = fake.publicKey.export({ format: 'jwk' });
  pocket.receipt.signature = sign(null, Buffer.from(pocket.receipt.signed_bytes, 'base64url'), fake.privateKey).toString('base64url');
  assert.equal(verifyPocket(pocket).summary.key_anchor, 'embedded_key_only');
  assert.throws(() => verifyPocket(pocket, { expectedKey: trusted }));
});

test('pocket: unauthenticated, unknown and expired credentials cannot export', t => {
  const { store, key, advance } = fixture(t);
  assert.throws(() => store.pocket(undefined), /owner_key_required/);
  assert.throws(() => store.pocket(credential()), /locker_not_found/);
  advance(LEASE_MS);
  assert.throws(() => store.pocket(key), /lease_ended/);
});

test('pocket CLI: real save, no renewal, then offline read in a fresh process with network forbidden', async t => {
  const { store, key, address, dir, advance } = fixture(t);
  store.leave(key, 'note', { title: 'Portable', text: 'No house needed to read this.' });
  const server = createServer(store);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const cred = path.join(dir, 'credential.json'), file = path.join(dir, 'pocket.json');
  fs.writeFileSync(cred, JSON.stringify({ key, base }), { mode: 0o600 });
  advance(1234); const before = unchanged(store);
  const saved = await run(process.execPath, [cli, 'save', cred, file]);
  const report = JSON.parse(saved.stdout);
  assert.equal(report.saved, true); assert.equal(report.locker, address); assert.equal(report.lease_renewed, false);
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  assert.equal(unchanged(store), before);
  assert(!saved.stdout.includes(key)); assert(!saved.stdout.includes(cred));
  await new Promise(resolve => server.close(resolve));
  fs.unlinkSync(cred);
  const forbidFetch = `globalThis.fetch=()=>{throw Error('NETWORK_MUST_NOT_BE_USED')};process.argv=['node',${JSON.stringify(cli)},'read',${JSON.stringify(file)},'--expect-key',${JSON.stringify(report.key_sha256)},'--contents'];await import(${JSON.stringify(new URL('dist/pocket.mjs', import.meta.url).href)})`;
  const read = await run(process.execPath, ['--input-type=module', '-e', forbidFetch]);
  assert.equal(JSON.parse(read.stdout).snapshot.objects[0].body.text, 'No house needed to read this.');
  const quiet = await run(process.execPath, [cli, 'read', file]);
  assert(!quiet.stdout.includes('No house needed'));
  const denied = spawnSync(process.execPath, [cli, 'read', file, '--expect-key', '0'.repeat(64)], { encoding: 'utf8' });
  assert.equal(denied.status, 1); assert(!denied.stderr.includes(file));
});

test('pocket CLI: refuse to overwrite or follow a symlink before making a request', t => {
  const { dir } = fixture(t);
  const original = path.join(dir, 'existing.json'), link = path.join(dir, 'link.json');
  fs.writeFileSync(original, 'KEEP'); fs.symlinkSync(original, link);
  for (const file of [original, link]) {
    const result = spawnSync(process.execPath, [cli, 'save', 'MISSING_PRIVATE_CREDENTIAL', file], { encoding: 'utf8' });
    assert.equal(result.status, 1); assert.match(result.stderr, /Output already exists/);
    assert.equal(result.stdout, ''); assert(!result.stderr.includes(file));
  }
  assert.equal(fs.readFileSync(original, 'utf8'), 'KEEP');
});

test('pocket CLI: invalid, oversized, and secret-shaped input fail without leaking contents', t => {
  const { dir } = fixture(t);
  const file = path.join(dir, 'private.json');
  for (const text of ['{"secret":"never-print-me"', '[]', 'null', 'x'.repeat(MAX_POCKET_BYTES + 1)]) {
    fs.writeFileSync(file, text);
    const result = spawnSync(process.execPath, [cli, 'read', file], { encoding: 'utf8' });
    assert.equal(result.status, 1); assert.equal(result.stdout, '');
    assert(!result.stderr.includes('never-print-me')); assert(!result.stderr.includes(file));
  }
});

test('pocket CLI: malformed origin, credential mode and key fail before any network request', t => {
  const { dir, key } = fixture(t);
  const file = path.join(dir, 'credential.json');
  for (const base of ['http://example.com', 'https://x.invalid/path', 'https://x.invalid/?token=SECRET', 'https://user:pass@x.invalid', 'https://x.invalid/a/..']) {
    fs.writeFileSync(file, JSON.stringify({ key, base }), { mode: 0o600 });
    const result = spawnSync(process.execPath, [cli, 'save', file, path.join(dir, 'out.json')], { encoding: 'utf8' });
    assert.equal(result.status, 1); assert(!result.stderr.includes(key));
    assert(!fs.existsSync(path.join(dir, 'out.json')));
  }
  fs.writeFileSync(file, JSON.stringify({ key, base: 'https://x.invalid' })); fs.chmodSync(file, 0o644);
  const result = spawnSync(process.execPath, [cli, 'save', file, path.join(dir, 'out.json')], { encoding: 'utf8' });
  assert.equal(result.status, 1); assert.match(result.stderr, /mode 0600/);
});

test('pocket CLI: redirected export does not forward the owner key to a second origin', async t => {
  const { store, dir, key } = fixture(t);
  let received = 0;
  const receiver = httpServer((req, res) => { received++; res.end('{}'); });
  await new Promise(resolve => receiver.listen(0, '127.0.0.1', resolve));
  t.after(() => receiver.close());
  const redirector = httpServer((req, res) => {
    if (req.url === '/') { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify({ receipt_public_key: store.publicKey })); }
    else { res.writeHead(302, { Location: `http://127.0.0.1:${receiver.address().port}/steal` }); res.end(); }
  });
  await new Promise(resolve => redirector.listen(0, '127.0.0.1', resolve));
  t.after(() => redirector.close());
  const cred = path.join(dir, 'credential.json'), output = path.join(dir, 'pocket.json');
  fs.writeFileSync(cred, JSON.stringify({ key, base: `http://127.0.0.1:${redirector.address().port}` }), { mode: 0o600 });
  await assert.rejects(run(process.execPath, [cli, 'save', cred, output]), error => {
    assert.equal(error.stdout, ''); assert(!error.stderr.includes(key)); return true;
  });
  assert.equal(received, 0); assert(!fs.existsSync(output));
});

test('pocket CLI: a mistakenly deposited owner key is not exported in encoded form', async t => {
  const { store, dir, key } = fixture(t);
  store.leave(key, 'mistake', { title: 'Synthetic mistake', text: key });
  const server = createServer(store);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const cred = path.join(dir, 'credential.json'), output = path.join(dir, 'pocket.json');
  fs.writeFileSync(cred, JSON.stringify({ key, base: `http://127.0.0.1:${server.address().port}` }), { mode: 0o600 });
  await assert.rejects(run(process.execPath, [cli, 'save', cred, output]), error => {
    assert.match(error.stderr, /Export contains the owner credential/);
    assert(!error.stderr.includes(key)); assert.equal(error.stdout, ''); return true;
  });
  assert(!fs.existsSync(output));
});
