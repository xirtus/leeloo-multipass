// Leeloo accounts against a real PostgreSQL, with a software passkey (ES256,
// attestation "none") built here so the server's real WebAuthn checks run end to end.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { registerPassportRoutes, migrate, SESSION_COOKIE } from '../src/index.ts';
import { query, closePool } from '../src/lib/db.ts';

// Minimal CBOR: unsigned/negative ints, byte and text strings, maps.
function head(major: number, n: number): Buffer {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  const b = Buffer.alloc(3); b[0] = (major << 5) | 25; b.writeUInt16BE(n, 1); return b;
}
function cbor(value: unknown): Buffer {
  if (typeof value === 'number') return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
  if (typeof value === 'string') { const b = Buffer.from(value, 'utf8'); return Buffer.concat([head(3, b.length), b]); }
  if (value instanceof Map) return Buffer.concat([head(5, value.size), ...[...value].flatMap(([k, v]) => [cbor(k), cbor(v)])]);
  throw Error('unsupported');
}
const b64 = (b: Buffer) => b.toString('base64url');

class SoftPasskey {
  keys = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  id: Buffer;
  counter = 0;
  rpID: string; origin: string;
  constructor(rpID: string, origin: string, idLength = 32) { this.rpID = rpID; this.origin = origin; this.id = randomBytes(idLength); }
  private rpHash() { return createHash('sha256').update(this.rpID).digest(); }
  private client(type: string, challenge: string) { return Buffer.from(JSON.stringify({ type, challenge, origin: this.origin, crossOrigin: false })); }
  create(challenge: string) {
    const jwk = this.keys.publicKey.export({ format: 'jwk' });
    const cose = cbor(new Map<number, unknown>([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x!, 'base64url')], [-3, Buffer.from(jwk.y!, 'base64url')]]));
    const len = Buffer.alloc(2); len.writeUInt16BE(this.id.length);
    const authData = Buffer.concat([this.rpHash(), Buffer.from([0x45]), Buffer.alloc(4), Buffer.alloc(16), len, this.id, cose]);
    const attestationObject = cbor(new Map<string, unknown>([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));
    return { id: b64(this.id), rawId: b64(this.id), type: 'public-key', clientExtensionResults: {},
      response: { clientDataJSON: b64(this.client('webauthn.create', challenge)), attestationObject: b64(attestationObject), transports: ['internal'] } };
  }
  get(challenge: string, userHandle: string, flags = 0x05) {
    const count = Buffer.alloc(4); count.writeUInt32BE(++this.counter);
    const authData = Buffer.concat([this.rpHash(), Buffer.from([flags]), count]);
    const clientDataJSON = this.client('webauthn.get', challenge);
    const signature = sign('sha256', Buffer.concat([authData, createHash('sha256').update(clientDataJSON).digest()]), this.keys.privateKey);
    return { id: b64(this.id), rawId: b64(this.id), type: 'public-key', clientExtensionResults: {},
      response: { clientDataJSON: b64(clientDataJSON), authenticatorData: b64(authData), signature: b64(signature), userHandle } };
  }
}

describe('Leeloo accounts: passkeys and sessions', { skip: process.env.MULTIPASS_RUN_DATABASE_TESTS !== '1' }, () => {
  const origin = process.env.MULTIPASS_PUBLIC_URL!;
  const headers = { origin };
  // Long on purpose: principals may be 200 characters, WebAuthn user ids only 64 bytes.
  const player = 'host-account:' + randomUUID() + ':' + 'x'.repeat(140);
  let hostSignedIn = true;
  const app = Fastify({ logger: false });
  const passkey = new SoftPasskey(new URL(origin).hostname, origin);
  let sessionCookie = '';
  before(async () => {
    await migrate();
    app.register(cookie);
    app.register(registerPassportRoutes, { authenticate: async () => hostSignedIn ? { principalId: player } : null });
    await app.ready();
  });
  after(async () => { await app.close(); await closePool(); });

  test('a signed-in host account adds a passkey', async () => {
    const start = await app.inject({ method: 'POST', url: '/v1/account/passkeys/options', headers });
    assert.equal(start.statusCode, 200, start.body);
    const { flow, options } = start.json();
    assert.equal(options.rp.id, new URL(origin).hostname);
    assert.equal(options.authenticatorSelection.residentKey, 'required');
    assert.equal(options.authenticatorSelection.userVerification, 'required');
    assert.equal(Buffer.from(options.user.id, 'base64url').length, 32, 'user handle is a bounded hash');
    const done = await app.inject({ method: 'POST', url: '/v1/account/passkeys', headers, payload: { flow, response: passkey.create(options.challenge), label: 'Test phone' } });
    assert.equal(done.statusCode, 201, done.body);
    const again = await app.inject({ method: 'POST', url: '/v1/account/passkeys', headers, payload: { flow, response: passkey.create(options.challenge) } });
    assert.equal(again.statusCode, 400, 'a registration flow is single-use');
    const account = (await app.inject({ url: '/v1/account' })).json();
    assert.equal(account.principalId, player); assert.equal(account.passkeys.length, 1); assert.equal(account.passkeys[0].label, 'Test phone');
  });

  test('the passkey alone signs in to the same account', async () => {
    hostSignedIn = false;
    assert.equal((await app.inject({ url: '/v1/account' })).statusCode, 401);
    const start = (await app.inject({ method: 'POST', url: '/v1/account/sign-in/options', headers })).json();
    const signIn = await app.inject({ method: 'POST', url: '/v1/account/sign-in', headers, payload: { flow: start.flow, response: passkey.get(start.options.challenge, b64(Buffer.from(player))) } });
    assert.equal(signIn.statusCode, 200, signIn.body);
    assert.equal(signIn.json().principalId, player);
    const set = signIn.cookies.find(c => c.name === SESSION_COOKIE)!;
    assert.ok(set.httpOnly && set.secure && set.sameSite === 'Lax');
    sessionCookie = `${SESSION_COOKIE}=${set.value}`;
    const stored = (await query('SELECT token_hash FROM passport_sessions WHERE principal_id=$1', [player])).rows;
    assert.equal(stored.length, 1); assert.notEqual(Buffer.from(stored[0].token_hash).toString('base64url'), set.value, 'only a hash is stored');
    const account = await app.inject({ url: '/v1/account', headers: { cookie: sessionCookie } });
    assert.equal(account.statusCode, 200); assert.equal(account.json().principalId, player);
    const networks = await app.inject({ url: '/v1/networks', headers: { cookie: sessionCookie } });
    assert.equal(networks.statusCode, 200, 'network stamps accept the Leeloo session too');
  });

  test('replayed, foreign-origin and unknown assertions are refused', async () => {
    const start = (await app.inject({ method: 'POST', url: '/v1/account/sign-in/options', headers })).json();
    const response = passkey.get(start.options.challenge, b64(Buffer.from(player)));
    assert.equal((await app.inject({ method: 'POST', url: '/v1/account/sign-in', headers: { origin: 'https://evil.example' }, payload: { flow: start.flow, response } })).statusCode, 403);
    assert.equal((await app.inject({ method: 'POST', url: '/v1/account/sign-in', headers, payload: { flow: start.flow, response } })).statusCode, 200);
    assert.equal((await app.inject({ method: 'POST', url: '/v1/account/sign-in', headers, payload: { flow: start.flow, response } })).statusCode, 400, 'challenge is single-use');
    const next = (await app.inject({ method: 'POST', url: '/v1/account/sign-in/options', headers })).json();
    const stranger = new SoftPasskey(new URL(origin).hostname, origin);
    const unknown = await app.inject({ method: 'POST', url: '/v1/account/sign-in', headers, payload: { flow: next.flow, response: stranger.get(next.options.challenge, b64(Buffer.from('x'))) } });
    assert.equal(unknown.statusCode, 401); assert.equal(unknown.json().signInUrl, undefined);
    const forged = (await app.inject({ method: 'POST', url: '/v1/account/sign-in/options', headers })).json();
    const wrongChallenge = passkey.get('not-the-challenge', b64(Buffer.from(player)));
    assert.equal((await app.inject({ method: 'POST', url: '/v1/account/sign-in', headers, payload: { flow: forged.flow, response: wrongChallenge } })).statusCode, 401);
  });

  test('a passkey without user verification is refused', async () => {
    const start = (await app.inject({ method: 'POST', url: '/v1/account/sign-in/options', headers })).json();
    const response = passkey.get(start.options.challenge, b64(Buffer.from(player)), 0x01);
    assert.equal((await app.inject({ method: 'POST', url: '/v1/account/sign-in', headers, payload: { flow: start.flow, response } })).statusCode, 401);
  });

  test('a long credential id can be removed', async () => {
    hostSignedIn = true;
    const extra = new SoftPasskey(new URL(origin).hostname, origin, 300);
    const start = (await app.inject({ method: 'POST', url: '/v1/account/passkeys/options', headers })).json();
    assert.equal((await app.inject({ method: 'POST', url: '/v1/account/passkeys', headers, payload: { flow: start.flow, response: extra.create(start.options.challenge) } })).statusCode, 201);
    const removed = await app.inject({ method: 'POST', url: '/v1/account/passkeys/remove', headers, payload: { id: b64(extra.id) } });
    assert.equal(removed.statusCode, 204, removed.body);
    assert.equal((await app.inject({ url: '/v1/account' })).json().passkeys.length, 1);
    hostSignedIn = false;
  });

  test('sign-out ends the session', async () => {
    const out = await app.inject({ method: 'POST', url: '/v1/account/sign-out', headers: { ...headers, cookie: sessionCookie } });
    assert.equal(out.statusCode, 204);
    assert.equal((await app.inject({ url: '/v1/account', headers: { cookie: sessionCookie } })).statusCode, 401);
  });

  test('deleting the host account removes its passkeys and sessions', async () => {
    await query('DELETE FROM passport_principals WHERE id=$1', [player]);
    assert.equal((await query('SELECT 1 FROM passport_passkeys WHERE principal_id=$1', [player])).rowCount, 0);
    assert.equal((await query('SELECT 1 FROM passport_sessions WHERE principal_id=$1', [player])).rowCount, 0);
  });
});
