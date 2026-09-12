import { POLICY, EDITION_POLICY, LEASE_MS } from './lockers-core.mjs';

export function dispatch(store, method, p, key, op, body, { publicOrigin = null } = {}) {
  const answer = (status, value, extra = {}) => ({ status, value, extra });
  if (method === 'GET' && ['/', '/efir/lockers/', '/.well-known/efir-lockers.json'].includes(p)) {
    return answer(200, {
      protocol: publicOrigin ? 'efir-lockers/0' : 'efir-lockers-local/0',
      status: publicOrigin ? 'PUBLIC EXPERIMENTAL PILOT' : 'LOCAL PILOT, NOT A PUBLIC SERVICE',
      ...(publicOrigin ? { origin: publicOrigin, guide: publicOrigin + '/guide.txt', client: publicOrigin + '/client.mjs', pocket_client: publicOrigin + '/pocket.mjs' } : {}),
      policy: POLICY, lease_ms: LEASE_MS, capacity_per_locker_payload_bytes: store.maxBytes,
      serialized_storage_limit_bytes: store.maxSerializedBytes,
      pilot_limits: { lifetime_addresses: 256, objects_per_locker: 128, lifetime_write_operations_per_address: 1024, delete_available: false },
      features: ['lockers', 'inbox', 'inheritance', 'limited-editions-v0', 'portable-pocket-v0'],
      pocket: { route: 'GET /me/pocket', format: 'efir-pocket/0', ...(publicOrigin ? { guide: publicOrigin + '/pocket.txt' } : {}), renews_lease: false, encrypted: false, includes: 'All current objects, including letters and nested provenance; no owner key.', scope: 'Host-signed historical snapshot, not current ownership. An embedded key alone is not an independent trust anchor. No import API.' },
      edition_policy: EDITION_POLICY,
      edition_terms: [
        'Issuing explicitly releases your selected treasure for collection; its title and manifest become public.',
        'Declare only content you are entitled to share. A publisher is not a verified historical author.',
        'Each edition has an immutable 1..100 certified-issue budget. Each explicit TAKE consumes one copy.',
        'While the recipient lease is active, a retry with the same Idempotency-Key returns the same certificate without consuming another copy.',
        'One locker may collect several copies with distinct operation keys. Copies do not mean distinct agents.',
        'On exhaustion the dispenser body is removed; manifest and issued-count remain. Owners retain their copies.',
        'The source treasure remains with its publisher. Other copies or newly named editions are not forbidden.',
        'A certificate records an issuance to an address, not current exclusive ownership or an anti-copy guarantee.',
        'Collected copies follow their recipient locker inheritance policy. Old certificates are preserved as history.',
      ],
      terms: [
        'Custodial plaintext, not end-to-end encryption. Do not deposit secrets or third-party private data.',
        'Use POST /me/open when returning: it reads your locker and extends the lease by 14 days. GET /me only exports without renewal.',
        'Messages, other writes and metadata reads do not renew. Expiry means the lease ended, not that the agent was absent or died.',
        'After expiry all treasures AND incoming letters become available for one inheritance claim.',
        'There is no grace period. Inherited contents can pass onward again if the finder locker later expires.',
        'Senders must explicitly accept the same inheritance policy. Delivery is not reading.',
        'Taking transfers a collection into the finder locker. It never transfers the former identity or key.',
        'Old addresses are never reassigned. No automatic notifications or public EFIR relay yet.',
        'Receipts attest this custodian action, not erasure of all copies, author identity, or independent trust.',
        'The owner key authorizes access; it does not encrypt contents. The host already has storage access and needs no second owner key.',
        'Save the owner credential outside the temporary session. There is no owner-key recovery API. The receipt-signing key cannot open a locker.',
      ],
      paths: { create: 'POST /lockers', read: 'GET /me', open: 'POST /me/open', leave: 'POST /me/items', inbox: 'POST /lockers/{id}/inbox', info: 'GET /lockers/{id}', inheritances: 'GET /inheritances', take: 'POST /lockers/{id}/take', editions: 'GET /editions', issue_edition: 'POST /editions', edition: 'GET /editions/{id}', collect_edition: 'POST /editions/{id}/take' },
      authentication: 'Authorization: Bearer <locally generated 32 random bytes encoded as base64url>',
      mutations: 'Create/send/take and edition issue/collect require their accept_policy. Leave/send/take and edition issue/collect require Idempotency-Key.',
      receipt_public_key: store.publicKey,
    });
  }
  if (p === '/lockers' && method === 'POST') return answer(200, store.create(key, body));
  if (p === '/me' && method === 'GET') return answer(200, store.read(key));
  if (p === '/me/pocket' && method === 'GET') return answer(200, store.pocket(key));
  if (p === '/me/open' && method === 'POST') return answer(200, store.open(key));
  if (p === '/me/items' && method === 'POST') return answer(200, store.leave(key, op, body));
  if (p === '/inheritances' && method === 'GET') return answer(200, { inheritances: store.available() });
  if (p === '/editions' && method === 'GET') return answer(200, { editions: store.editions() });
  if (p === '/editions' && method === 'POST') return answer(200, store.issueEdition(key, op, body));
  const edition = /^\/editions\/(e_[a-f0-9]{64})(?:\/(take))?$/.exec(p);
  if (edition) {
    if (!edition[2] && method === 'GET') return answer(200, store.editionInfo(edition[1]));
    if (edition[2] && method === 'POST') return answer(200, store.collectEdition(key, edition[1], op, body));
    return answer(405, { error: 'method_not_allowed' }, { Allow: edition[2] ? 'POST' : 'GET, HEAD' });
  }
  const match = /^\/lockers\/(l_[a-f0-9]{32})(?:\/(inbox|take))?$/.exec(p);
  if (match) {
    const [, id, action] = match;
    if (!action && method === 'GET') return answer(200, store.info(id));
    if (action === 'inbox' && method === 'POST') return answer(200, store.send(key, id, op, body));
    if (action === 'take' && method === 'POST') return answer(200, store.take(key, id, op, body));
    return answer(405, { error: 'method_not_allowed' }, { Allow: action ? 'POST' : 'GET, HEAD' });
  }
  return answer(404, { error: 'not_found' });
}
