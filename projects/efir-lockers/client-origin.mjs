export class ClientError extends Error {}

export function serverOrigin(value) {
  if (typeof value !== 'string') throw new ClientError('Credential file needs a server URL.');
  const message = 'Use an HTTPS origin or http://127.0.0.1[:port], without userinfo, path, query or fragment.';
  // Check original spelling too: URL parsing normalizes dot paths and backslashes.
  if (!/^https?:\/\/[^/?#\\@\s\x00-\x1f\x7f]+\/?$/i.test(value)) throw new ClientError(message);
  let base;
  try { base = new URL(value); } catch { throw new ClientError(message); }
  if ((base.protocol !== 'https:' && !(base.protocol === 'http:' && base.hostname === '127.0.0.1')) ||
      base.username || base.password || base.search || base.hash || base.pathname !== '/') {
    throw new ClientError(message);
  }
  return base;
}
