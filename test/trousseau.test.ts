import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import { randomBytes } from 'node:crypto';
import { registerPassportRoutes, migrate } from '../src/index.ts';
import { trousseauId, tokenHash, checkBundle } from '../src/routes/trousseau.ts';
import { query, closePool } from '../src/lib/db.ts';

const settings = { publicUrl: 'https://passport.example', storageKey: 'test-key-of-at-least-thirty-two-characters', databaseUrl: process.env.MULTIPASS_DATABASE_URL || 'postgresql://test@localhost/unused_for_unit_tests' };
process.env.MULTIPASS_PUBLIC_URL ??= settings.publicUrl;
process.env.MULTIPASS_STORAGE_KEY ??= settings.storageKey;
process.env.MULTIPASS_DATABASE_URL ??= settings.databaseUrl;

function bundle(id: string, size = 120): Buffer {
  const b = randomBytes(size); Buffer.from('LTROUS01', 'latin1').copy(b, 0); Buffer.from(id, 'hex').copy(b, 8); return b;
}
const token = () => randomBytes(32).toString('hex');

test('ids, tokens and bundles are checked before any storage', () => {
  assert.equal(trousseauId('0123456789abcdef'), '0123456789abcdef');
  for (const bad of ['0123456789ABCDEF', '0123', '../etc/passwd', 42]) assert.throws(() => trousseauId(bad), /No backup/);
  assert.equal(tokenHash('Bearer ' + 'ab'.repeat(32)).length, 32);
  for (const bad of [undefined, 'Bearer short', 'Basic ' + 'ab'.repeat(32), 'Bearer ' + 'AB'.repeat(32)]) assert.throws(() => tokenHash(bad), /access token/);
  const id = '00112233aabbccdd';
  assert.ok(checkBundle(id, bundle(id)));
  assert.throws(() => checkBundle(id, bundle('ffffffffffffffff')), /another key id/);
  assert.throws(() => checkBundle(id, Buffer.from('LTROUS01')), /too small/);
  assert.throws(() => checkBundle(id, bundle(id, 70 * 1024)), /too large/);
  const wrong = bundle(id); wrong[0] = 0x41; assert.throws(() => checkBundle(id, wrong), /not a sealed/);
  assert.throws(() => checkBundle(id, { not: 'bytes' }), /octet-stream/);
});

test('requests without a valid token never reach the database', async () => {
  const app = Fastify({ logger: false }); app.register(cookie); app.register(registerPassportRoutes, { ...settings, authenticate: async () => null }); await app.ready();
  const id = '00112233aabbccdd';
  const put = await app.inject({ method: 'PUT', url: `/v1/trousseau/${id}`, headers: { 'content-type': 'application/octet-stream' }, payload: bundle(id) });
  assert.equal(put.statusCode, 401);
  // The recovery phrase is the capability here: a host sign-in link would not help.
  assert.equal(put.json().error, 'trousseau_token'); assert.equal(put.json().signInUrl, undefined);
  const get = await app.inject({ url: `/v1/trousseau/not-an-id`, headers: { authorization: 'Bearer ' + token() } });
  assert.equal(get.statusCode, 404);
  const json = await app.inject({ method: 'PUT', url: `/v1/trousseau/${id}`, headers: { authorization: 'Bearer ' + token(), 'content-type': 'application/json' }, payload: '{}' });
  assert.equal(json.statusCode, 415);
  const big = await app.inject({ method: 'PUT', url: `/v1/trousseau/${id}`, headers: { authorization: 'Bearer ' + token(), 'content-type': 'application/octet-stream' }, payload: bundle(id, 70 * 1024) });
  assert.equal(big.statusCode, 413, 'an oversized backup is a client error, not a server failure');
  await app.close();
});

describe('sealed backups in PostgreSQL', { skip: process.env.MULTIPASS_RUN_DATABASE_TESTS !== '1' }, () => {
  const app = Fastify({ logger: false });
  before(async () => { await migrate(); app.register(cookie); app.register(registerPassportRoutes, { authenticate: async () => null }); await app.ready(); });
  after(async () => { await app.close(); await closePool(); });
  test('the first upload claims the id, the same token updates and fetches it, others cannot', async () => {
    const id = randomBytes(8).toString('hex'), mine = token(), theirs = token();
    const put = (t: string, b: Buffer) => app.inject({ method: 'PUT', url: `/v1/trousseau/${id}`, headers: { authorization: 'Bearer ' + t, 'content-type': 'application/octet-stream' }, payload: b });
    const first = bundle(id); assert.equal((await put(mine, first)).statusCode, 201);
    const second = bundle(id); assert.equal((await put(mine, second)).statusCode, 204);
    assert.equal((await put(theirs, bundle(id))).statusCode, 403);
    const got = await app.inject({ url: `/v1/trousseau/${id}`, headers: { authorization: 'Bearer ' + mine } });
    assert.equal(got.statusCode, 200); assert.equal(got.headers['cache-control'], 'no-store'); assert.deepEqual(got.rawPayload, second);
    assert.equal((await app.inject({ url: `/v1/trousseau/${id}`, headers: { authorization: 'Bearer ' + theirs } })).statusCode, 404);
    const row = (await query('SELECT token_hash FROM passport_trousseau WHERE id=$1', [id])).rows[0];
    assert.notEqual(row.token_hash.toString('hex'), mine, 'only the hash is kept');
    assert.equal((await app.inject({ method: 'DELETE', url: `/v1/trousseau/${id}`, headers: { authorization: 'Bearer ' + theirs } })).statusCode, 404);
    assert.equal((await app.inject({ method: 'DELETE', url: `/v1/trousseau/${id}`, headers: { authorization: 'Bearer ' + mine } })).statusCode, 204);
  });
});
