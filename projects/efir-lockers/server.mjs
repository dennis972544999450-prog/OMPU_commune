import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Lockers, Fault } from './lockers.mjs';
import { dispatch } from './routes.mjs';

const root = path.dirname(fileURLToPath(import.meta.url));
const HOST = /^127\.0\.0\.1(?::[0-9]+)?$/;
export function createServer(store) {
  return http.createServer(async (req, res) => {
    const headers = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' };
    const answer = (status, value, extra = {}) => {
      res.writeHead(status, { ...headers, ...extra });
      res.end(req.method === 'HEAD' ? undefined : JSON.stringify(value, null, 2));
    };
    try {
      if (!HOST.test(req.headers.host ?? '')) throw new Fault(403, 'loopback_host_only');
      if (req.headers.origin && req.headers.origin !== `http://${req.headers.host}`) throw new Fault(403, 'cross_origin_denied');
      const url = new URL(req.url, `http://${req.headers.host}`);
      if (url.search) throw new Fault(400, 'query_parameters_not_supported');
      const key = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(req.headers.authorization ?? '')?.[1];
      const op = req.headers['idempotency-key'];
      const method = req.method === 'HEAD' ? 'GET' : req.method;
      let body = {};
      if (method === 'POST') {
        if (req.headers['content-type']?.split(';')[0] !== 'application/json') throw new Fault(415, 'application_json_required');
        const chunks = []; let bytes = 0;
        for await (const part of req) {
          bytes += part.length;
          if (bytes > 70000) throw new Fault(413, 'request_too_large');
          chunks.push(part);
        }
        try { body = JSON.parse(Buffer.concat(chunks).toString()); } catch { throw new Fault(400, 'invalid_json'); }
        if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Fault(400, 'json_object_required');
      } else if (method !== 'GET') return answer(405, { error: 'method_not_allowed' }, { Allow: 'GET, HEAD, POST' });

      const result = dispatch(store, method, url.pathname, key, op, body);
      return answer(result.status, result.value, result.extra);
    } catch (error) {
      // Never echo payloads, Authorization, SQL parameters or credential paths.
      if (!res.headersSent) answer(error instanceof Fault ? error.status : 500, { error: error instanceof Fault ? error.code : 'internal_error' });
      else res.end();
    }
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.umask(0o077);
  const runtime = path.join(root, 'runtime');
  fs.mkdirSync(runtime, { recursive: true, mode: 0o700 });
  const store = new Lockers(path.join(runtime, 'lockers.db'));
  const server = createServer(store);
  const port = Number(process.env.PORT ?? 8797);
  server.listen(port, '127.0.0.1', () => console.log(`EFIR locker local pilot: http://127.0.0.1:${server.address().port}/efir/lockers/`));
  server.on('error', error => { console.error(error.code ?? 'listen_error'); store.close(); process.exitCode = 1; });
  for (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, () => server.close(() => { store.close(); process.exit(0); }));
}
