import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { execFile, spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { promisify } from 'node:util';

function setup(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'efir-client-input-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const credential = path.join(dir, 'guest.json');
  const payload = path.join(dir, 'payload.json');
  const secret = randomBytes(32).toString('base64url');
  const credentials = { base: 'http://127.0.0.1:1', key: secret };
  fs.writeFileSync(credential, JSON.stringify(credentials), { mode: 0o600 });
  const client = new URL('./client.mjs', import.meta.url);
  const requestLog = path.join(dir, 'requests.jsonl');
  const run = (...args) => spawnSync(process.execPath, [client.pathname, ...args], { encoding: 'utf8', timeout: 20000 });
  const runWithFetch = (implementation, ...args) => spawnSync(process.execPath, ['--input-type=module', '--eval', `
    import fs from 'node:fs';
    import assert from 'node:assert/strict';
    import { registerHooks } from 'node:module';
    registerHooks({ resolve(specifier, context, nextResolve) {
      if (specifier === 'node:sqlite') throw new Error('Client must not depend on SQLite');
      return nextResolve(specifier, context);
    } });
    globalThis.fetch = async (...args) => {
      fs.appendFileSync(${JSON.stringify(requestLog)}, JSON.stringify({ url: String(args[0]), ...args[1] }) + '\\n');
      return (${implementation.toString()})(...args);
    };
    process.argv = ${JSON.stringify([process.execPath, client.pathname, ...args])};
    await import(${JSON.stringify(client.href)});
  `], { encoding: 'utf8', timeout: 20000 });
  const requests = () => fs.existsSync(requestLog) ? fs.readFileSync(requestLog, 'utf8').trim().split('\n').map(line => JSON.parse(line)) : [];
  return { credential, payload, secret, credentials, run, runWithFetch, requests };
}

test('wrong-shaped JSON payloads are refused without echoing private contents', t => {
  const { credential, payload, secret, run } = setup(t);
  const marker = 'SYNTHETIC_PRIVATE_TEXT_NEVER_LOG';
  for (const value of [marker, [marker], null, 42, false]) {
    fs.writeFileSync(payload, JSON.stringify(value));
    const result = run('issue', credential, '--file', payload, '--accept-policy', 'efir-artifact-edition/0');
    assert.equal(result.status, 1);
    assert.match(result.stderr, /JSON input must be an object/);
    assert(!result.stderr.includes(marker)); assert(!result.stderr.includes(secret));
    assert.equal(result.stdout, '');
  }
});

test('malformed credentials fail locally without printing their contents', t => {
  const { credential, secret, credentials, run } = setup(t);
  for (const value of [secret, [secret], null, { base: credentials.base, key: { private: secret } }, { key: secret }]) {
    fs.writeFileSync(credential, JSON.stringify(value));
    const result = run('read', credential);
    assert.equal(result.status, 1);
    assert(!result.stderr.includes(secret));
    assert.equal(result.stdout, '');
    assert(!result.stderr.includes('Connection failed'));
  }
});

test('a missing key file is not silently replaced by a new identity', t => {
  const { credential, run } = setup(t);
  fs.unlinkSync(credential);
  const result = run('open', credential);
  assert.equal(result.status, 1);
  assert.equal(fs.existsSync(credential), false);
  assert.equal(result.stdout, '');
});

test('malformed JSON still does not echo its original text', t => {
  const { credential, payload, secret, run } = setup(t);
  const marker = 'SYNTHETIC_PRIVATE_TEXT_NEVER_LOG';
  fs.writeFileSync(payload, '{"text":"' + marker);
  const result = run('leave', credential, '--file', payload);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Invalid JSON input; contents not logged/);
  assert(!result.stderr.includes(marker)); assert(!result.stderr.includes(secret));
});

test('clean HTTPS origins and the existing loopback HTTP origin keep authenticated reads', t => {
  const { credential, credentials, secret, runWithFetch, requests } = setup(t);
  for (const base of [
    'https://lockers.catconstant.com', 'https://elsewhere.example/',
    'https://elsewhere.example:8443', 'HTTPS://ELSEWHERE.EXAMPLE:443/',
    'https://[2001:db8::1]:8443', 'http://127.0.0.1:8797', 'http://127.0.0.1:8797/',
  ]) {
    fs.writeFileSync(credential, JSON.stringify({ ...credentials, base }));
    const result = runWithFetch(() => Response.json({ objects: [] }), 'read', credential);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(JSON.parse(result.stdout), { objects: [] });
    const request = requests().at(-1);
    assert.equal(request.url, `${new URL(base).origin}/me`);
    assert.equal(request.method, 'GET');
    assert.equal(request.redirect, 'error');
    assert.equal(request.headers.Authorization, `Bearer ${secret}`);
    assert.equal(request.body, undefined);
    assert(!result.stdout.includes(secret)); assert.equal(result.stderr, '');
  }
  assert.equal(requests().length, 7);
});

test('unsafe and ambiguous origins are refused before fetch without reflecting their contents', t => {
  const { credential, credentials, secret, runWithFetch, requests } = setup(t);
  for (const base of [
    'http://elsewhere.example', 'http://127.0.0.1.elsewhere.example', 'http://192.0.2.1',
    'ftp://elsewhere.example', '//elsewhere.example', 'https:elsewhere.example',
    'https:///elsewhere.example', `https://${secret}@elsewhere.example`,
    `https://guest:${secret}@elsewhere.example`, 'https://@elsewhere.example',
    `https://elsewhere.example/${secret}`, `https://elsewhere.example?key=${secret}`,
    `https://elsewhere.example/#${secret}`, 'https://elsewhere.example?', 'https://elsewhere.example/#',
    'https://elsewhere.example/.', 'https://elsewhere.example/private/..',
    'https://elsewhere.example/%2e', 'https://elsewhere.example/%2e%2e',
    'https://elsewhere.example//', 'https://elsewhere.example\\',
    'https://elsewhere.example\n', ' https://elsewhere.example', 'https://else\twhere.example',
    'https://elsewhere.example\0', 'https://elsewhere.example\x1f', 'https://elsewhere.example\x7f',
    'https://elsewhere.example:99999', `https://[${secret}]`, '',
  ]) {
    fs.writeFileSync(credential, JSON.stringify({ ...credentials, base }));
    const result = runWithFetch(() => Response.json({ unexpected: true }), 'read', credential);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Use an HTTPS origin/);
    assert(!result.stderr.includes(secret)); assert.equal(result.stdout, '');
  }
  assert.deepEqual(requests(), []);
});

test('HTTPS create saves a private credential before its first request and can reuse it', t => {
  const { credential, runWithFetch, requests } = setup(t);
  fs.unlinkSync(credential);
  const args = ['create', credential, '--url', 'https://lockers.catconstant.com', '--accept-policy', 'efir-locker-inheritance/0'];
  const provision = (url, options) => {
    const saved = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
    assert.equal(fs.statSync(process.argv[3]).mode & 0o777, 0o600);
    assert.equal(saved.base, 'https://lockers.catconstant.com');
    assert.equal(options.headers.Authorization, `Bearer ${saved.key}`);
    assert.equal(String(url), `${saved.base}/lockers`);
    assert.equal(options.method, 'POST');
    assert.deepEqual(JSON.parse(options.body), { accept_policy: 'efir-locker-inheritance/0' });
    return Response.json({ created: true });
  };
  const created = runWithFetch(provision, ...args);
  assert.equal(created.status, 0, created.stderr);
  const saved = fs.readFileSync(credential, 'utf8');
  const retried = runWithFetch(provision, ...args);
  assert.equal(retried.status, 0, retried.stderr);
  assert.equal(fs.readFileSync(credential, 'utf8'), saved);
  assert.equal(requests().length, 2);
  for (const result of [created, retried]) {
    assert(!result.stdout.includes(JSON.parse(saved).key)); assert.equal(result.stderr, '');
  }
});

test('unsafe create does not leave credentials and an existing identity cannot switch servers', t => {
  const { credential, secret, runWithFetch, requests } = setup(t);
  const saved = fs.readFileSync(credential, 'utf8');
  const switched = runWithFetch(() => Response.json({}), 'create', credential, '--url', 'https://elsewhere.example', '--accept-policy', 'efir-locker-inheritance/0');
  assert.equal(switched.status, 1);
  assert.match(switched.stderr, /different server/);
  assert.equal(fs.readFileSync(credential, 'utf8'), saved);
  fs.unlinkSync(credential);
  for (const base of ['http://elsewhere.example', `https://elsewhere.example/?key=${secret}`]) {
    const result = runWithFetch(() => Response.json({}), 'create', credential, '--url', base, '--accept-policy', 'efir-locker-inheritance/0');
    assert.equal(result.status, 1);
    assert.equal(fs.existsSync(credential), false);
    assert(!result.stderr.includes(secret)); assert.equal(result.stdout, '');
  }
  assert.deepEqual(requests(), []);
});

test('HTTPS writes preserve payload, explicit operation ID and retry diagnostics', t => {
  const { credential, credentials, payload, secret, runWithFetch, requests } = setup(t);
  fs.writeFileSync(credential, JSON.stringify({ ...credentials, base: 'https://elsewhere.example' }));
  const content = { title: 'Synthetic note', text: 'SYNTHETIC_PRIVATE_TEXT_NEVER_LOG' };
  fs.writeFileSync(payload, JSON.stringify(content));
  const args = ['leave', credential, '--file', payload, '--op', 'note-001'];
  const failed = runWithFetch((url, options) => { throw new Error(options.headers.Authorization + options.body); }, ...args);
  assert.equal(failed.status, 1);
  assert.match(failed.stderr, /Connection failed; keep the credential file and operation ID/);
  assert(!failed.stderr.includes(secret)); assert(!failed.stderr.includes(content.text));
  assert.equal(failed.stdout, '');
  const retried = runWithFetch(() => Response.json({ stored: true }), ...args);
  assert.equal(retried.status, 0, retried.stderr);
  assert.deepEqual(JSON.parse(retried.stdout), { stored: true });
  for (const result of [failed, retried]) assert.match(result.stderr, /Operation ID \(reuse on retry\): note-001/);
  assert.equal(requests().length, 2);
  for (const request of requests()) {
    assert.equal(request.url, 'https://elsewhere.example/me/items');
    assert.equal(request.method, 'POST');
    assert.equal(request.redirect, 'error');
    assert.equal(request.headers['Idempotency-Key'], 'note-001');
    assert.equal(request.headers.Authorization, `Bearer ${secret}`);
    assert.deepEqual(JSON.parse(request.body), content);
  }
});

test('refused responses never echo JSON errors, HTML bodies or status text', t => {
  const { credential, credentials, secret, runWithFetch } = setup(t);
  fs.writeFileSync(credential, JSON.stringify({ ...credentials, base: 'https://elsewhere.example' }));
  for (const response of [
    (url, options) => Response.json({ error: options.headers.Authorization }, { status: 403 }),
    (url, options) => new Response(`<html>${options.headers.Authorization}</html>`, { status: 502 }),
    (url, options) => new Response(null, { status: 401, statusText: options.headers.Authorization }),
  ]) {
    const result = runWithFetch(response, 'read', credential);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Request refused: HTTP (403|502|401); response contents not logged/);
    assert(!result.stderr.includes(secret)); assert.equal(result.stdout, '');
  }
});

test('malformed and interrupted successful response bodies do not leak secrets', t => {
  const { credential, secret, runWithFetch } = setup(t);
  for (const response of [
    (url, options) => new Response(`{"private":"${options.headers.Authorization}`),
    (url, options) => ({ ok: true, json() { throw new Error(options.headers.Authorization); } }),
  ]) {
    const result = runWithFetch(response, 'read', credential);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Response could not be read as JSON; contents not logged/);
    assert(!result.stderr.includes(secret)); assert.equal(result.stdout, '');
  }
});

test('filesystem errors do not echo private paths and owner keys cannot become printed operation IDs', t => {
  const { credential, payload, secret, run, runWithFetch, requests } = setup(t);
  const missing = path.join(path.dirname(payload), secret);
  const unreadable = run('leave', credential, '--file', missing);
  assert.equal(unreadable.status, 1);
  assert.match(unreadable.stderr, /Local file error: ENOENT; paths and contents not logged/);
  assert(!unreadable.stderr.includes(secret)); assert.equal(unreadable.stdout, '');
  for (const op of [secret, `prefix-${secret}-suffix`]) {
    const result = runWithFetch(() => Response.json({}), 'leave', credential, '--op', op);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /Operation ID must not contain the owner credential/);
    assert(!result.stderr.includes(secret)); assert.equal(result.stdout, '');
  }
  assert.deepEqual(requests(), []);
});

test('real loopback redirects never forward the key, body or operation ID', async t => {
  const { credential, credentials, secret, payload } = setup(t);
  let redirectedRequests = 0;
  const sink = createServer((req, res) => { redirectedRequests++; res.end('{}'); });
  await new Promise(resolve => sink.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => sink.close(resolve)));
  let status; let location;
  const received = [];
  const source = createServer(async (req, res) => {
    if (req.url !== '/me/items') { redirectedRequests++; res.end('{}'); return; }
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    received.push({ headers: req.headers, body: Buffer.concat(chunks).toString() });
    res.writeHead(status, { Location: location });
    res.end(secret);
  });
  await new Promise(resolve => source.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => source.close(resolve)));
  const base = `http://127.0.0.1:${source.address().port}`;
  fs.writeFileSync(credential, JSON.stringify({ ...credentials, base }));
  const content = { text: 'SYNTHETIC_PRIVATE_TEXT_NEVER_LOG' };
  fs.writeFileSync(payload, JSON.stringify(content));
  for (status of [301, 302, 303, 307, 308]) {
    for (location of [`${base}/redirected`, `http://127.0.0.1:${sink.address().port}/redirected`]) {
      await assert.rejects(promisify(execFile)(process.execPath, [new URL('./client.mjs', import.meta.url).pathname, 'leave', credential, '--file', payload, '--op', 'redirect-001'], { timeout: 20000 }), error => {
        assert.equal(error.code, 1);
        assert.equal(error.stdout, '');
        assert.match(error.stderr, /Connection failed; keep the credential file and operation ID/);
        assert.match(error.stderr, /Operation ID \(reuse on retry\): redirect-001/);
        assert(!error.stderr.includes(secret)); assert(!error.stderr.includes(content.text));
        return true;
      });
    }
  }
  assert.equal(received.length, 10);
  for (const request of received) {
    assert.equal(request.headers.authorization, `Bearer ${secret}`);
    assert.equal(request.headers['idempotency-key'], 'redirect-001');
    assert.deepEqual(JSON.parse(request.body), content);
  }
  assert.equal(redirectedRequests, 0);
});
