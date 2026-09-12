import fs from 'node:fs';
import path from 'node:path';
import { randomBytes, randomUUID } from 'node:crypto';
import { POLICY, EDITION_POLICY, lockerId } from './lockers-core.mjs';
import { ClientError, serverOrigin } from './client-origin.mjs';

function readObject(file) {
  const value = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new ClientError('JSON input must be an object; contents not logged.');
  }
  return value;
}

process.umask(0o077);
const [command, credentialFile, ...rest] = process.argv.slice(2);
const options = {};
for (let i = 0; i < rest.length; i += 2) {
  if (!['--url', '--file', '--to', '--source', '--copies', '--op', '--accept-policy'].includes(rest[i]) || rest[i + 1] === undefined) {
    console.error('Unknown or incomplete option'); process.exit(1);
  }
  options[rest[i].slice(2)] = rest[i + 1];
}
if (!['create', 'read', 'open', 'leave', 'send', 'take', 'issue', 'collect'].includes(command) || !credentialFile) {
  console.error('Usage: node client.mjs create|read|open|leave|send|take|issue|collect CREDENTIAL_FILE [--url URL] [--file BODY_JSON] [--to LOCKER] [--source ID] [--copies COUNT] [--op RETRY_KEY] [--accept-policy POLICY]');
  process.exit(1);
}
try {
  if (['create', 'send', 'take'].includes(command) && options['accept-policy'] !== POLICY) {
    throw new ClientError(`Read the server policy first, then use --accept-policy ${POLICY}`);
  }
  if (['issue', 'collect'].includes(command) && options['accept-policy'] !== EDITION_POLICY) {
    throw new ClientError(`Read the edition terms first, then use --accept-policy ${EDITION_POLICY}`);
  }
  let credentials;
  if (command === 'create') {
    if (fs.existsSync(credentialFile)) {
      credentials = readObject(credentialFile);
      if (options.url && options.url !== credentials.base) throw new ClientError('Existing credential belongs to a different server');
    } else {
      const origin = options.url ?? 'http://127.0.0.1:8797';
      serverOrigin(origin);
      credentials = { base: origin, key: randomBytes(32).toString('base64url') };
      fs.mkdirSync(path.dirname(path.resolve(credentialFile)), { recursive: true, mode: 0o700 });
      fs.writeFileSync(credentialFile, JSON.stringify(credentials), { flag: 'wx', mode: 0o600 });
    }
  } else credentials = readObject(credentialFile);
  if ((fs.statSync(credentialFile).mode & 0o077) !== 0) throw new ClientError('Credential file must have mode 0600');
  try { lockerId(credentials.key); } catch { throw new ClientError('Invalid owner credential; contents not logged.'); }
  const base = serverOrigin(credentials.base);
  const payload = options.file ? readObject(options.file) : {};
  let route; let method = 'POST';
  if (command === 'create') { route = '/lockers'; payload.accept_policy = POLICY; }
  if (command === 'read') { route = '/me'; method = 'GET'; }
  if (command === 'open') route = '/me/open';
  if (command === 'leave') route = '/me/items';
  if (command === 'send' || command === 'take') {
    const target = command === 'send' ? options.to : options.source;
    if (!/^l_[a-f0-9]{32}$/.test(target ?? '')) throw new ClientError('A valid target locker address is required');
    route = `/lockers/${target}/${command === 'send' ? 'inbox' : 'take'}`;
    payload.accept_policy = POLICY;
  }
  if (command === 'issue') {
    route = '/editions';
    payload.source_object_id = options.source ?? payload.source_object_id;
    payload.copies = Number(options.copies ?? payload.copies ?? 1);
    payload.accept_policy = EDITION_POLICY;
  }
  if (command === 'collect') {
    if (!/^e_[a-f0-9]{64}$/.test(options.source ?? '')) throw new ClientError('A valid edition address is required');
    route = `/editions/${options.source}/take`;
    payload.accept_policy = EDITION_POLICY;
  }
  const op = options.op ?? randomUUID();
  if (op.includes(credentials.key)) throw new ClientError('Operation ID must not contain the owner credential.');
  if (['leave', 'send', 'take', 'issue', 'collect'].includes(command)) console.error(`Operation ID (reuse on retry): ${op}`);
  let response;
  try {
    response = await fetch(new URL(route, base), {
      method, redirect: 'error', signal: AbortSignal.timeout(15000),
      headers: { Authorization: `Bearer ${credentials.key}`, 'Content-Type': 'application/json', 'Idempotency-Key': op },
      ...(method === 'POST' ? { body: JSON.stringify(payload) } : {}),
    });
  } catch {
    throw new ClientError('Connection failed; keep the credential file and operation ID.');
  }
  if (!response.ok) throw new ClientError(`Request refused: HTTP ${response.status}; response contents not logged.`);
  let result;
  try { result = await response.json(); } catch {
    throw new ClientError('Response could not be read as JSON; contents not logged. Keep the credential file and operation ID.');
  }
  console.log(JSON.stringify(result, null, 2));
} catch (error) {
  // Only our own messages are safe to print; library errors can contain private input.
  let message = 'Client failed; details not logged.';
  if (error instanceof ClientError) message = error.message;
  else if (error instanceof SyntaxError) message = 'Invalid JSON input; contents not logged.';
  else if (['ENOENT', 'EACCES', 'EPERM', 'EISDIR', 'ENOTDIR', 'EEXIST'].includes(error?.code)) {
    message = `Local file error: ${error.code}; paths and contents not logged.`;
  }
  console.error(message);
  process.exitCode = 1;
}
