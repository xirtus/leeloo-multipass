// Sealed device backups for Leeloo Trousseau (SexOS and any other system).
//
// The device seals its setup (networks, tether host, settings, account) with
// XChaCha20-Poly1305 under a 256-bit key that only its owner holds, as a 24-word
// recovery phrase. From that key it derives a public id and an access token. Passport
// stores the sealed bundle under the id, keeps only a SHA-256 of the token, and hands
// the bundle back only to a request that shows the token. Passport never sees the key,
// the phrase or the contents. No session is needed: the phrase is the capability.
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { createHash } from 'node:crypto';
import { query, one } from '../lib/db.ts';
import { ApiError } from '../lib/types.ts';

export const TROUSSEAU_MAX_BYTES = 64 * 1024;
const MAGIC = Buffer.from('LTROUS01', 'latin1');
const HEADER = 8 + 8 + 8 + 24;
const TAG = 16;
const ID = /^[0-9a-f]{16}$/;
const TOKEN = /^Bearer ([0-9a-f]{64})$/;

/** The id from the path, or a 404 (an id that cannot exist has no backup). */
export function trousseauId(value: unknown): string {
  if (typeof value !== 'string' || !ID.test(value)) throw new ApiError(404, 'trousseau_not_found', 'No backup is stored under that id.');
  return value;
}
/** SHA-256 of the bearer token; 401 when it is missing or malformed. */
export function tokenHash(header: unknown): Buffer {
  const match = typeof header === 'string' ? TOKEN.exec(header) : null;
  if (!match) throw new ApiError(401, 'trousseau_token', 'Send the access token derived from your recovery phrase.');
  return createHash('sha256').update(Buffer.from(match[1]!, 'hex')).digest();
}
/** A sealed bundle filed under `id`: magic, matching key id, room for nonce and tag. */
export function checkBundle(id: string, body: unknown): Buffer {
  if (!Buffer.isBuffer(body)) throw new ApiError(415, 'trousseau_type', 'Send the sealed bundle as application/octet-stream.');
  if (body.length < HEADER + TAG + 1 || body.length > TROUSSEAU_MAX_BYTES) throw new ApiError(413, 'trousseau_size', 'The bundle is too small or too large.');
  if (!body.subarray(0, 8).equals(MAGIC)) throw new ApiError(400, 'trousseau_format', 'That is not a sealed Leeloo Trousseau.');
  if (body.subarray(8, 16).toString('hex') !== id) throw new ApiError(400, 'trousseau_id', 'The bundle is sealed under another key id.');
  return body;
}

const noStore = (reply: FastifyReply) => reply.header('cache-control', 'no-store');

export function registerTrousseauRoutes(app: FastifyInstance): void {
  app.register(async scope => {
    scope.addContentTypeParser('application/octet-stream', { parseAs: 'buffer', bodyLimit: TROUSSEAU_MAX_BYTES }, (_req, body, done) => done(null, body));
    scope.put('/v1/trousseau/:id', { bodyLimit: TROUSSEAU_MAX_BYTES }, async (req: FastifyRequest<{ Params: { id: string } }>, reply) => {
      const id = trousseauId(req.params.id);
      const hash = tokenHash(req.headers.authorization);
      const bundle = checkBundle(id, req.body);
      // The first upload claims the id; later ones must show the same token.
      const row = await one<{ created: boolean }>(
        `INSERT INTO passport_trousseau(id,token_hash,bundle) VALUES($1,$2,$3)
         ON CONFLICT(id) DO UPDATE SET bundle=EXCLUDED.bundle, updated_at=now()
         WHERE passport_trousseau.token_hash=EXCLUDED.token_hash
         RETURNING (xmax = 0) AS created`, [id, hash, bundle]);
      if (!row) throw new ApiError(403, 'trousseau_token', 'That id belongs to another access token.');
      return noStore(reply).status(row.created ? 201 : 204).send();
    });
    scope.get('/v1/trousseau/:id', async (req: FastifyRequest<{ Params: { id: string } }>, reply) => {
      const id = trousseauId(req.params.id);
      const hash = tokenHash(req.headers.authorization);
      // A wrong token and a missing id answer alike.
      const row = await one<{ bundle: Buffer }>('SELECT bundle FROM passport_trousseau WHERE id=$1 AND token_hash=$2', [id, hash]);
      if (!row) throw new ApiError(404, 'trousseau_not_found', 'No backup is stored under that id.');
      return noStore(reply).type('application/octet-stream').send(row.bundle);
    });
    scope.delete('/v1/trousseau/:id', async (req: FastifyRequest<{ Params: { id: string } }>, reply) => {
      const id = trousseauId(req.params.id);
      const hash = tokenHash(req.headers.authorization);
      const done = await query('DELETE FROM passport_trousseau WHERE id=$1 AND token_hash=$2', [id, hash]);
      if (!done.rowCount) throw new ApiError(404, 'trousseau_not_found', 'No backup is stored under that id.');
      return noStore(reply).status(204).send();
    });
  });
}
