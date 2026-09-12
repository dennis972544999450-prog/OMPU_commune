import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { lockerId } from './lockers-core.mjs';
import { ClientError, serverOrigin } from './client-origin.mjs';
import { keyFingerprint, verifyPocket, MAX_POCKET_BYTES } from './pocket-format.mjs';

function readJson(file, max = MAX_POCKET_BYTES) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > max) throw new ClientError('Input must be a bounded regular file.');
    const bytes = Buffer.alloc(max + 1);
    const count = fs.readSync(fd, bytes, 0, max + 1, 0);
    if (count > max) throw new ClientError('Input file is too large.');
    return { value: JSON.parse(bytes.subarray(0, count).toString('utf8')), mode: stat.mode };
  } finally { fs.closeSync(fd); }
}

async function get(url, key, max = MAX_POCKET_BYTES) {
  const response = await fetch(url, {
    redirect: 'error', signal: AbortSignal.timeout(15000),
    headers: key ? { Authorization: `Bearer ${key}` } : {},
  });
  if (!response.ok) throw new ClientError(`Export refused: HTTP ${response.status}; response contents not logged.`);
  const chunks = []; let length = 0;
  for await (const bytes of response.body) {
    length += bytes.length;
    if (length > max) throw new ClientError('Response is too large.');
    chunks.push(bytes);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

// Publish a completed, synced file without replacing an earlier pocket or key.
function writePrivate(file, bytes) {
  const target = path.resolve(file);
  const temporary = path.join(path.dirname(target), `.efir-pocket-${randomUUID()}.tmp`);
  let created = false;
  try {
    const fd = fs.openSync(temporary, 'wx', 0o600); created = true;
    try { fs.writeFileSync(fd, bytes); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    fs.linkSync(temporary, target);
  } finally { if (created) fs.unlinkSync(temporary); }
}

process.umask(0o077);
try {
  const [command, input, ...args] = process.argv.slice(2);
  const output = command === 'save' ? args.shift() : undefined;
  let expectedKey; let contents = false;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--expect-key' && expectedKey === undefined && /^[a-f0-9]{64}$/.test(args[i + 1] ?? '')) expectedKey = args[++i];
    else if (args[i] === '--contents' && command === 'read' && !contents) contents = true;
    else throw new ClientError('Unknown or incomplete option.');
  }
  if (!['save', 'read'].includes(command) || !input || (command === 'save' && !output)) {
    throw new ClientError('Usage: node pocket.mjs save CREDENTIAL_FILE NEW_POCKET_FILE [--expect-key SHA256] | read POCKET_FILE [--expect-key SHA256] [--contents]');
  }
  if (command === 'read') {
    const result = verifyPocket(readJson(input).value, { expectedKey });
    console.log(JSON.stringify(contents ? result : result.summary, null, 2));
  } else {
    // Fail before fetching if the destination already exists, including a symlink.
    try { fs.lstatSync(output); throw new ClientError('Output already exists; choose a new filename.'); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    const { value: credentials, mode } = readJson(input, 8192);
    if (mode & 0o077) throw new ClientError('Credential file must have mode 0600.');
    const id = lockerId(credentials.key);
    const base = serverOrigin(credentials.base);
    const manifest = await get(new URL('/', base), undefined, 65536);
    const fingerprint = keyFingerprint(manifest.receipt_public_key);
    if (expectedKey && fingerprint !== expectedKey) throw new ClientError('Host key differs from the expected fingerprint.');
    const pocket = await get(new URL('/me/pocket', base), credentials.key);
    const verified = verifyPocket(pocket, { expectedKey: fingerprint, expectedLocker: id, expectedCustodian: manifest.origin ?? 'local-pilot-custodian' });
    if (base.protocol === 'https:' && manifest.origin !== base.origin) throw new ClientError('Manifest origin does not match the requested host.');
    const bytes = JSON.stringify(pocket, null, 2) + '\n';
    if (bytes.includes(credentials.key) || JSON.stringify(verified.snapshot).includes(credentials.key)) throw new ClientError('Export contains the owner credential; nothing saved.');
    writePrivate(output, bytes);
    console.log(JSON.stringify({
      ...verified.summary, saved: true, lease_renewed: false,
      key_anchor: expectedKey ? 'matches_supplied_fingerprint' : 'manifest_from_requested_origin',
      note: 'Keep this plaintext file private. Offline checking needs no owner key. No import or address recovery is implied.',
    }, null, 2));
  }
} catch (error) {
  console.error(error instanceof ClientError ? error.message : 'Pocket could not be saved or verified; paths and contents not logged.');
  process.exitCode = 1;
}
