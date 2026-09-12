import { createHash, generateKeyPairSync, createPrivateKey, createPublicKey, sign, timingSafeEqual } from 'node:crypto';
import { Buffer } from 'node:buffer';
import { POCKET_FORMAT } from './pocket-format.mjs';

export const POLICY = 'efir-locker-inheritance/0';
export const EDITION_POLICY = 'efir-artifact-edition/0';
export const LEASE_MS = 14 * 24 * 60 * 60 * 1000;
export const MAX_BYTES = 2 * 1024 * 1024;
export const MAX_ITEM_BYTES = 64 * 1024;
export const MAX_OBJECTS = 128;
export const sha = value => createHash('sha256').update(value).digest('hex');
const encode = value => JSON.stringify(value);
const size = value => Buffer.byteLength(encode(value));

export class Fault extends Error {
  constructor(status, code) { super(code); this.status = status; this.code = code; }
}
const fail = (status, code) => { throw new Fault(status, code); };
function validKey(key) {
  if (typeof key !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(key) || Buffer.from(key, 'base64url').toString('base64url') !== key) {
    fail(401, 'owner_key_required');
  }
}
export function lockerId(key) {
  validKey(key);
  return `l_${sha('efir-locker-id/0:' + key).slice(0, 32)}`;
}
function consent(body) {
  if (body.accept_policy !== POLICY) fail(422, 'explicit_inheritance_policy_required');
}
function text(value, max, code) {
  if (typeof value !== 'string' || !value.trim() || Buffer.byteLength(value) > max) fail(422, code);
  return value;
}

export class LockerStore {
  constructor(db, { now = Date.now, maxLockers = 256, signer = 'local-pilot-custodian', maxBytes = MAX_BYTES, maxSerializedBytes = maxBytes * 2 } = {}) {
    this.now = now;
    this.maxLockers = maxLockers;
    this.db = db;
    this.signer = signer;
    this.maxBytes = maxBytes;
    this.maxSerializedBytes = maxSerializedBytes;
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS lockers (
        id TEXT PRIMARY KEY, key_hash TEXT NOT NULL, created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL, retired INTEGER NOT NULL DEFAULT 0,
        policy TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS objects (
        id TEXT PRIMARY KEY, locker TEXT NOT NULL REFERENCES lockers(id),
        kind TEXT NOT NULL, from_locker TEXT, created_at INTEGER NOT NULL,
        body TEXT NOT NULL, bytes INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS objects_by_locker ON objects(locker, created_at, id);
      CREATE TABLE IF NOT EXISTS operations (
        actor TEXT NOT NULL REFERENCES lockers(id), op_key TEXT NOT NULL,
        fingerprint TEXT NOT NULL, result TEXT NOT NULL,
        PRIMARY KEY(actor, op_key)
      );
      CREATE TABLE IF NOT EXISTS claims (
        source TEXT PRIMARY KEY REFERENCES lockers(id),
        target TEXT NOT NULL REFERENCES lockers(id), object_id TEXT NOT NULL,
        receipt TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS editions (
        id TEXT PRIMARY KEY, publisher TEXT NOT NULL REFERENCES lockers(id),
        source_object TEXT NOT NULL, title TEXT NOT NULL, created_at INTEGER NOT NULL,
        copies INTEGER NOT NULL CHECK(copies BETWEEN 1 AND 100),
        issued INTEGER NOT NULL DEFAULT 0 CHECK(issued>=0 AND issued<=copies),
        body TEXT, content_sha256 TEXT NOT NULL, content_bytes INTEGER NOT NULL,
        manifest TEXT NOT NULL,
        CHECK((issued<copies AND body IS NOT NULL) OR (issued=copies AND body IS NULL))
      );
      CREATE TABLE IF NOT EXISTS edition_issues (
        edition TEXT NOT NULL REFERENCES editions(id), serial INTEGER NOT NULL,
        recipient TEXT NOT NULL REFERENCES lockers(id), object_id TEXT NOT NULL UNIQUE,
        certificate TEXT NOT NULL, PRIMARY KEY(edition,serial)
      );
      CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);
    `);
    this.transaction(() => {
      let row = this.db.prepare("SELECT value FROM settings WHERE name='receipt_key'").get();
      if (!row) {
        const { privateKey } = generateKeyPairSync('ed25519');
        const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
        this.db.prepare("INSERT INTO settings VALUES ('receipt_key', ?)").run(pem);
        row = { value: pem };
      }
      this.signingKey = createPrivateKey(row.value);
      this.publicKey = createPublicKey(this.signingKey).export({ format: 'jwk' });
    });
  }
  close() { this.db.close(); }
  transaction(fn, { snapshot = false } = {}) {
    // Composed reads share their caller's transaction or one consistent WAL snapshot.
    if (snapshot && this.db.isTransaction) return fn();
    if (this.db.transactionSync) return this.db.transactionSync(fn);
    this.db.exec(snapshot ? 'BEGIN' : 'BEGIN IMMEDIATE');
    try { const result = fn(); this.db.exec('COMMIT'); return result; }
    catch (error) { this.db.exec('ROLLBACK'); throw error; }
  }
  row(id) {
    const row = this.db.prepare('SELECT * FROM lockers WHERE id=?').get(id);
    if (!row) fail(404, 'locker_not_found');
    return row;
  }
  state(row, now = this.now()) {
    return row.retired ? 'taken' : now >= row.expires_at ? 'inheritance_available' : 'private';
  }
  owner(key, requireActive = true, now = this.now()) {
    const id = lockerId(key);
    const row = this.row(id);
    const got = Buffer.from(sha('efir-locker-auth/0:' + key));
    if (!timingSafeEqual(got, Buffer.from(row.key_hash))) fail(401, 'wrong_key');
    if (requireActive && this.state(row, now) !== 'private') fail(410, 'lease_ended');
    return row;
  }
  receipt(event) {
    const bytes = Buffer.from(encode(event));
    return {
      event, signed_bytes: bytes.toString('base64url'),
      signature: sign(null, bytes, this.signingKey).toString('base64url'),
      signer: this.signer,
    };
  }
  objects(id) {
    return this.db.prepare('SELECT * FROM objects WHERE locker=? ORDER BY created_at,id').all(id)
      .map(row => ({ id: row.id, kind: row.kind, from_locker: row.from_locker, created_at: row.created_at, body: JSON.parse(row.body) }));
  }
  bundle(id) { return { source_locker: id, policy: POLICY, objects: this.objects(id) }; }
  info(id, now = this.now()) {
    return this.transaction(() => {
      const row = this.row(id);
      const result = { id, state: this.state(row, now), expires_at: row.expires_at, policy: row.policy };
      if (result.state === 'inheritance_available') {
        const bytes = encode(this.bundle(id));
        result.content_sha256 = sha(bytes);
        result.content_bytes = Buffer.byteLength(bytes);
      }
      if (result.state === 'taken') result.tombstone = JSON.parse(this.db.prepare('SELECT receipt FROM claims WHERE source=?').get(id).receipt);
      return result;
    }, { snapshot: true });
  }
  available() {
    return this.transaction(() => {
      const now = this.now();
      return this.db.prepare('SELECT id FROM lockers WHERE expires_at<=? AND retired=0 ORDER BY expires_at,id LIMIT 100')
        .all(now).map(row => this.info(row.id, now));
    }, { snapshot: true });
  }
  create(key, body) {
    consent(body);
    const id = lockerId(key);
    return this.transaction(() => {
      const existing = this.db.prepare('SELECT * FROM lockers WHERE id=?').get(id);
      if (existing) { this.owner(key); return this.info(id); }
      if (this.db.prepare('SELECT count(*) AS n FROM lockers').get().n >= this.maxLockers) fail(503, 'local_pilot_capacity');
      const now = this.now();
      this.db.prepare('INSERT INTO lockers(id,key_hash,created_at,expires_at,policy) VALUES (?,?,?,?,?)')
        .run(id, sha('efir-locker-auth/0:' + key), now, now + LEASE_MS, POLICY);
      return this.info(id);
    });
  }
  read(key) {
    return this.transaction(() => {
      const now = this.now();
      const owner = this.owner(key, true, now);
      return { ...this.info(owner.id, now), objects: this.objects(owner.id) };
    }, { snapshot: true });
  }
  pocket(key) {
    return this.transaction(() => {
      const now = this.now();
      const owner = this.owner(key, true, now);
      const content = Buffer.from(encode({ ...this.info(owner.id, now), objects: this.objects(owner.id) }));
      return {
        format: POCKET_FORMAT, content: content.toString('base64url'),
        receipt: this.receipt({
          type: 'locker_snapshot', format: POCKET_FORMAT, custodian: this.signer,
          locker: owner.id, at: now, content_sha256: sha(content), content_bytes: content.length,
        }),
        public_key: this.publicKey,
      };
    }, { snapshot: true });
  }
  open(key) {
    return this.transaction(() => {
      const now = this.now();
      const owner = this.owner(key, true, now);
      this.db.prepare('UPDATE lockers SET expires_at=? WHERE id=?')
        .run(Math.max(owner.expires_at, now + LEASE_MS), owner.id);
      return this.read(key);
    });
  }
  operation(key, opKey, action, body, fn) {
    text(opKey, 128, 'idempotency_key_required');
    return this.transaction(() => {
      const now = this.now();
      const actor = this.owner(key, true, now);
      const fingerprint = sha(encode({ action, body }));
      const prior = this.db.prepare('SELECT fingerprint,result FROM operations WHERE actor=? AND op_key=?').get(actor.id, opKey);
      if (prior) {
        if (prior.fingerprint !== fingerprint) fail(409, 'idempotency_key_conflict');
        return JSON.parse(prior.result);
      }
      if (this.db.prepare('SELECT count(*) AS n FROM operations WHERE actor=?').get(actor.id).n >= 1024) fail(429, 'local_pilot_operation_limit');
      const result = fn(actor, now);
      this.db.prepare('INSERT INTO operations VALUES (?,?,?,?)').run(actor.id, opKey, fingerprint, encode(result));
      return result;
    });
  }
  insert(locker, id, kind, from, now, body, chargedBytes = size(body)) {
    const bytes = chargedBytes;
    const used = this.db.prepare('SELECT coalesce(sum(bytes),0) AS bytes,coalesce(sum(length(CAST(body AS BLOB))),0) AS physical,count(*) AS n FROM objects WHERE locker=?').get(locker);
    if (used.bytes + bytes > this.maxBytes || used.n >= MAX_OBJECTS || used.physical + size(body) > this.maxSerializedBytes) fail(413, 'locker_full');
    this.db.prepare('INSERT INTO objects VALUES (?,?,?,?,?,?,?)').run(id, locker, kind, from, now, encode(body), bytes);
  }
  leave(key, opKey, body) {
    text(body.title, 200, 'title_required');
    text(body.text, MAX_ITEM_BYTES, 'text_required_or_too_large');
    if (size(body) > MAX_ITEM_BYTES) fail(413, 'item_too_large');
    const content = { title: body.title, text: body.text };
    return this.operation(key, opKey, 'leave', content, (actor, now) => {
      const id = `o_${sha(actor.id + ':' + opKey)}`;
      this.insert(actor.id, id, 'treasure', actor.id, now, content);
      return this.receipt({ type: 'left', object_id: id, locker: actor.id, at: now, sha256: sha(encode(content)) });
    });
  }
  send(key, target, opKey, body) {
    consent(body);
    text(body.text, MAX_ITEM_BYTES, 'text_required_or_too_large');
    const content = { text: body.text, reply_to: body.reply_to ?? null, found_in: body.found_in ?? null, accept_policy: POLICY };
    for (const field of ['reply_to', 'found_in']) {
      if (content[field] !== null) text(content[field], 100, 'invalid_reference');
    }
    if (size(content) > MAX_ITEM_BYTES) fail(413, 'letter_too_large');
    return this.operation(key, opKey, 'send:' + target, content, (actor, now) => {
      if (this.state(this.row(target), now) !== 'private') fail(410, 'recipient_lease_ended');
      const recent = this.db.prepare("SELECT count(*) AS n FROM objects WHERE locker=? AND from_locker=? AND kind='letter' AND created_at>?")
        .get(target, actor.id, now - 3600000).n;
      if (recent >= 8) fail(429, 'sender_hourly_limit');
      if (content.reply_to) {
        const original = this.db.prepare("SELECT * FROM objects WHERE id=? AND kind='letter'").get(content.reply_to);
        if (!original || original.locker !== actor.id || original.from_locker !== target) fail(422, 'reply_not_in_your_inbox');
      }
      if (content.found_in) {
        const claim = this.db.prepare('SELECT * FROM claims WHERE source=? AND target=?').get(content.found_in, actor.id);
        if (!claim) fail(422, 'inheritance_not_taken_by_you');
      }
      const id = `m_${sha(actor.id + ':' + opKey)}`;
      this.insert(target, id, 'letter', actor.id, now, content);
      return this.receipt({ type: 'delivered_to_locker', message_id: id, from_locker: actor.id, to_locker: target, at: now, read: false, sha256: sha(encode(content)) });
    });
  }
  take(key, source, opKey, body) {
    consent(body);
    return this.operation(key, opKey, 'take:' + source, { accept_policy: POLICY }, (actor, now) => {
      const row = this.row(source);
      const state = this.state(row, now);
      if (state === 'private') fail(409, 'inheritance_not_available');
      if (state === 'taken') fail(410, 'already_taken');
      const bundle = this.bundle(source);
      const bytes = encode(bundle);
      const objectId = `h_${sha(source)}`;
      const charged = this.db.prepare('SELECT coalesce(sum(bytes),0) AS n FROM objects WHERE locker=?').get(source).n;
      // The destination copy, retired address and source removal commit together.
      // Provenance does not consume the payload allowance again on every transfer.
      this.insert(actor.id, objectId, 'inheritance', source, now, bundle, charged);
      const receipt = this.receipt({
        type: 'inheritance_taken', source_locker: source, finder_locker: actor.id,
        object_id: objectId, at: now, content_sha256: sha(bytes), content_bytes: Buffer.byteLength(bytes),
        authorship_transferred: false,
      });
      this.db.prepare('INSERT INTO claims VALUES (?,?,?,?)').run(source, actor.id, objectId, encode(receipt));
      this.db.prepare('UPDATE lockers SET retired=1 WHERE id=?').run(source);
      this.db.prepare('DELETE FROM objects WHERE locker=?').run(source);
      return receipt;
    });
  }
  editionRow(id) {
    const row = this.db.prepare('SELECT * FROM editions WHERE id=?').get(id);
    if (!row) fail(404, 'edition_not_found');
    return row;
  }
  editionInfo(id) {
    const row = this.editionRow(id);
    return {
      id, title: row.title, publisher_locker: row.publisher,
      copies: row.copies, issued: row.issued, remaining: row.copies - row.issued,
      state: row.issued === row.copies ? 'exhausted' : 'available',
      manifest: JSON.parse(row.manifest),
    };
  }
  editions() {
    return this.transaction(() => this.db.prepare('SELECT id FROM editions WHERE issued<copies ORDER BY created_at,id LIMIT 100')
      .all().map(row => this.editionInfo(row.id)), { snapshot: true });
  }
  issueEdition(key, opKey, body) {
    if (body.accept_policy !== EDITION_POLICY) fail(422, 'explicit_edition_policy_required');
    text(body.source_object_id, 100, 'source_object_required');
    if (!Number.isInteger(body.copies) || body.copies < 1 || body.copies > 100) fail(422, 'copies_must_be_integer_1_to_100');
    const request = { source_object_id: body.source_object_id, copies: body.copies, accept_policy: EDITION_POLICY };
    return this.operation(key, opKey, 'issue-edition', request, (actor, now) => {
      const source = this.db.prepare("SELECT * FROM objects WHERE id=? AND locker=? AND kind='treasure'")
        .get(request.source_object_id, actor.id);
      if (!source) fail(404, 'own_treasure_required');
      if (this.db.prepare('SELECT count(*) AS n FROM editions').get().n >= 256 ||
          this.db.prepare('SELECT count(*) AS n FROM editions WHERE publisher=?').get(actor.id).n >= 16) fail(429, 'local_pilot_edition_limit');
      const id = `e_${sha(actor.id + ':' + opKey)}`;
      const digest = sha(source.body);
      const title = JSON.parse(source.body).title;
      const manifest = this.receipt({
        type: 'edition_declared', edition_id: id, publisher_locker: actor.id,
        source_object_id: source.id, source_created_at: source.created_at,
        title, copies: request.copies, content_sha256: digest,
        content_bytes: Buffer.byteLength(source.body), at: now, policy: EDITION_POLICY,
        scope: 'certified_issues_from_this_edition_only',
        author_identity_verified: false,
      });
      // Carry the verification key with the artifact; trust still needs an external anchor.
      manifest.public_key = this.publicKey;
      this.db.prepare('INSERT INTO editions(id,publisher,source_object,title,created_at,copies,body,content_sha256,content_bytes,manifest) VALUES (?,?,?,?,?,?,?,?,?,?)')
        .run(id, actor.id, source.id, title, now, request.copies, source.body, digest, Buffer.byteLength(source.body), encode(manifest));
      return manifest;
    });
  }
  collectEdition(key, edition, opKey, body) {
    if (body.accept_policy !== EDITION_POLICY) fail(422, 'explicit_edition_policy_required');
    return this.operation(key, opKey, 'collect-edition:' + edition, { accept_policy: EDITION_POLICY }, (actor, now) => {
      const row = this.editionRow(edition);
      if (row.issued >= row.copies) fail(410, 'edition_exhausted');
      const serial = row.issued + 1;
      const objectId = `c_${sha(edition + ':' + serial)}`;
      const manifest = JSON.parse(row.manifest);
      const certificate = this.receipt({
        type: 'edition_copy_issued', edition_id: edition, copy_id: objectId,
        serial, of: row.copies, recipient_locker: actor.id, at: now,
        publisher_locker: row.publisher, content_sha256: row.content_sha256,
        content_bytes: row.content_bytes, manifest_sha256: sha(Buffer.from(manifest.signed_bytes, 'base64url')),
        authorship_transferred: false,
      });
      // A full locker or a failed write consumes neither a serial nor a copy.
      this.insert(actor.id, objectId, 'edition_copy', row.publisher, now, {
        content: JSON.parse(row.body), manifest, certificate,
      }, row.content_bytes);
      this.db.prepare('INSERT INTO edition_issues VALUES (?,?,?,?,?)')
        .run(edition, serial, actor.id, objectId, encode(certificate));
      this.db.prepare('UPDATE editions SET issued=?,body=CASE WHEN ?=copies THEN NULL ELSE body END WHERE id=?')
        .run(serial, serial, edition);
      return certificate;
    });
  }
}
