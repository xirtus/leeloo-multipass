// Leeloo accounts: passkey sign-in and sessions.
//
// The principal is the account. A person adds passkeys (WebAuthn, through the
// maintained @simplewebauthn/server library: no home-grown cryptography) while
// signed in, then signs in with any of them. Matrix, Bluesky and the other networks
// stay linked identities on the same principal, so a host's existing sign-in keeps
// landing in the same account.
//
// A session is a random 256-bit token in an HttpOnly cookie; only its SHA-256 is
// stored. Challenges live in the core's encrypted, expiring, single-use state.
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { createHash, randomBytes } from 'node:crypto';
import { z } from 'zod';
import {
  generateAuthenticationOptions, generateRegistrationOptions,
  verifyAuthenticationResponse, verifyRegistrationResponse,
  type AuthenticationResponseJSON, type AuthenticatorTransportFuture, type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { getConfig } from '../lib/config.ts';
import { query, one } from '../lib/db.ts';
import { stateStore } from '../lib/network-accounts.ts';
import { ApiError } from '../lib/types.ts';

export const SESSION_COOKIE = 'leeloo_session';
export const SESSION_DAYS = 30;
const RP_NAME = 'Leeloo Multipass';
const TOKEN = /^[A-Za-z0-9_-]{43}$/;

type Registration = { principalId: string; challenge: string };
type SignIn = { challenge: string };
const registrations = stateStore<Registration>('passkey-register:', 300);
const signIns = stateStore<SignIn>('passkey-sign-in:', 300);

const rpID = () => new URL(getConfig().publicUrl).hostname;
// WebAuthn caps user.id at 64 bytes and principals can be 200 characters, so the
// handle is a domain-separated SHA-256 of the principal. Sign-in looks the passkey
// up by credential id, never by this handle.
const userHandle = (principalId: string) => new Uint8Array(createHash('sha256').update('leeloo-webauthn-user\0' + principalId).digest());
const hash = (token: string) => createHash('sha256').update(token).digest();
const noStore = (reply: FastifyReply) => reply.header('cache-control', 'no-store');
const flowId = z.string().regex(/^[A-Za-z0-9_-]{32}$/);
const label = z.string().trim().min(1).max(80);
const jsonObject = z.record(z.unknown());

function cookieOptions(maxAge?: number) {
  const { sessionCookieDomain } = getConfig();
  return { path: '/', httpOnly: true, secure: true, sameSite: 'lax' as const, ...(sessionCookieDomain ? { domain: sessionCookieDomain } : {}), ...(maxAge === undefined ? {} : { maxAge }) };
}

/**
 * The Leeloo account behind this request's session cookie, or null. Hosts can call
 * it from their own `authenticate` adapter to accept a Leeloo sign-in.
 */
export async function leelooSession(request: FastifyRequest): Promise<{ principalId: string } | null> {
  const token = request.cookies?.[SESSION_COOKIE];
  if (typeof token !== 'string' || !TOKEN.test(token)) return null;
  const row = await one<{ principal_id: string }>('SELECT principal_id FROM passport_sessions WHERE token_hash=$1 AND expires_at>now()', [hash(token)]);
  return row ? { principalId: row.principal_id } : null;
}

/** Open a session for `principalId` and set its cookie. */
export async function openLeelooSession(reply: FastifyReply, principalId: string): Promise<void> {
  const token = randomBytes(32).toString('base64url');
  await query('DELETE FROM passport_sessions WHERE expires_at < now()');
  await query(`INSERT INTO passport_sessions(token_hash,principal_id,expires_at) VALUES($1,$2,now()+$3*interval '1 day')`, [hash(token), principalId, SESSION_DAYS]);
  reply.setCookie(SESSION_COOKIE, token, cookieOptions(SESSION_DAYS * 86400));
}

/** End this request's Leeloo session, if any, and clear its cookie (for a host's own sign-out). */
export async function closeLeelooSession(request: FastifyRequest, reply: FastifyReply): Promise<void> {
  const token = request.cookies?.[SESSION_COOKIE];
  if (typeof token === 'string' && TOKEN.test(token)) await query('DELETE FROM passport_sessions WHERE token_hash=$1', [hash(token)]);
  reply.clearCookie(SESSION_COOKIE, cookieOptions());
}

const audit = (principalId: string, action: string, target: string | null) =>
  query('INSERT INTO passport_audit_events(principal_id,action,target) VALUES($1,$2,$3)', [principalId, action, target]);

export function registerAccountRoutes(app: FastifyInstance, deps: { requireSession: (req: FastifyRequest) => Promise<{ principalId: string }> }): void {
  function sameOrigin(req: FastifyRequest) {
    if (req.headers.origin !== getConfig().publicUrl) throw new ApiError(403, 'account_origin', 'Manage your account from your trusted Passport page.');
  }
  async function owner(req: FastifyRequest) {
    const auth = await deps.requireSession(req);
    await query('INSERT INTO passport_principals(id) VALUES($1) ON CONFLICT DO NOTHING', [auth.principalId]);
    return auth;
  }

  app.get('/v1/account', async (req, reply) => {
    const { principalId } = await owner(req);
    const row = await one<{ display_name: string | null }>('SELECT display_name FROM passport_principals WHERE id=$1', [principalId]);
    const passkeys = (await query(`SELECT credential_id AS id,label,backed_up AS "backedUp",created_at AS "createdAt",last_used_at AS "lastUsedAt" FROM passport_passkeys WHERE principal_id=$1 ORDER BY created_at`, [principalId])).rows;
    return noStore(reply).send({ principalId, displayName: row?.display_name ?? null, passkeys });
  });

  app.post('/v1/account/name', async (req, reply) => {
    sameOrigin(req);
    const { principalId } = await owner(req);
    const { displayName } = z.object({ displayName: label }).parse(req.body);
    await query('UPDATE passport_principals SET display_name=$2 WHERE id=$1', [principalId, displayName]);
    return noStore(reply).status(204).send();
  });

  // Adding a passkey needs an existing sign-in (the host's, or another passkey).
  app.post('/v1/account/passkeys/options', async (req, reply) => {
    sameOrigin(req);
    const { principalId } = await owner(req);
    const row = await one<{ display_name: string | null }>('SELECT display_name FROM passport_principals WHERE id=$1', [principalId]);
    const existing = (await query<{ credential_id: string; transports: string[] }>('SELECT credential_id,transports FROM passport_passkeys WHERE principal_id=$1', [principalId])).rows;
    const name = row?.display_name ?? 'Leeloo account';
    const options = await generateRegistrationOptions({
      rpName: RP_NAME, rpID: rpID(), userID: userHandle(principalId), userName: name, userDisplayName: name,
      attestationType: 'none',
      excludeCredentials: existing.map(c => ({ id: c.credential_id, transports: c.transports as AuthenticatorTransportFuture[] })),
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    });
    const flow = randomBytes(24).toString('base64url');
    await registrations.set(flow, { principalId, challenge: options.challenge });
    return noStore(reply).send({ flow, options });
  });

  app.post('/v1/account/passkeys', async (req, reply) => {
    sameOrigin(req);
    const { principalId } = await owner(req);
    const body = z.object({ flow: flowId, response: jsonObject, label: label.optional() }).parse(req.body);
    const pending = await registrations.consume(body.flow);
    if (!pending || pending.principalId !== principalId) throw new ApiError(400, 'passkey_flow', 'That passkey request expired. Start again.');
    const result = await verifyRegistrationResponse({
      response: body.response as unknown as RegistrationResponseJSON, expectedChallenge: pending.challenge,
      expectedOrigin: getConfig().publicUrl, expectedRPID: rpID(),
    }).catch(() => ({ verified: false as const }));
    if (!result.verified) throw new ApiError(400, 'passkey_rejected', 'The passkey could not be verified. Try again.');
    const { credential, credentialBackedUp } = result.registrationInfo;
    const saved = await one(`INSERT INTO passport_passkeys(credential_id,principal_id,public_key,counter,transports,label,backed_up)
      VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(credential_id) DO NOTHING RETURNING credential_id`,
      [credential.id, principalId, Buffer.from(credential.publicKey), credential.counter, credential.transports ?? [], body.label ?? 'Passkey', credentialBackedUp]);
    if (!saved) throw new ApiError(409, 'passkey_exists', 'That passkey is already registered.');
    await audit(principalId, 'passkey_added', credential.id);
    return noStore(reply).status(201).send({ id: credential.id });
  });

  // Credential ids can be longer than a path parameter allows, so it travels in the body.
  app.post('/v1/account/passkeys/remove', async (req, reply) => {
    sameOrigin(req);
    const { principalId } = await owner(req);
    const { id } = z.object({ id: z.string().min(16).max(1400) }).parse(req.body);
    const done = await query('DELETE FROM passport_passkeys WHERE credential_id=$1 AND principal_id=$2', [id, principalId]);
    if (!done.rowCount) throw new ApiError(404, 'passkey_not_found', 'No such passkey on this account.');
    await audit(principalId, 'passkey_removed', id);
    return noStore(reply).status(204).send();
  });

  // Sign-in: discoverable passkeys with user verification, so no account name is typed or revealed.
  app.post('/v1/account/sign-in/options', async (req, reply) => {
    sameOrigin(req);
    const options = await generateAuthenticationOptions({ rpID: rpID(), userVerification: 'required' });
    const flow = randomBytes(24).toString('base64url');
    await signIns.set(flow, { challenge: options.challenge });
    return noStore(reply).send({ flow, options });
  });

  app.post('/v1/account/sign-in', async (req, reply) => {
    sameOrigin(req);
    const body = z.object({ flow: flowId, response: jsonObject }).parse(req.body);
    const pending = await signIns.consume(body.flow);
    if (!pending) throw new ApiError(400, 'passkey_flow', 'That sign-in expired. Start again.');
    const response = body.response as unknown as AuthenticationResponseJSON;
    const failed = () => new ApiError(401, 'passkey_sign_in', 'That passkey is not registered here.');
    if (typeof response.id !== 'string') throw failed();
    const stored = await one<{ principal_id: string; public_key: Buffer; counter: string; transports: string[] }>(
      'SELECT principal_id,public_key,counter,transports FROM passport_passkeys WHERE credential_id=$1', [response.id]);
    if (!stored) throw failed();
    const result = await verifyAuthenticationResponse({
      response, expectedChallenge: pending.challenge, expectedOrigin: getConfig().publicUrl, expectedRPID: rpID(),
      credential: { id: response.id, publicKey: new Uint8Array(stored.public_key), counter: Number(stored.counter), transports: stored.transports as AuthenticatorTransportFuture[] },
    }).catch(() => ({ verified: false as const, authenticationInfo: undefined }));
    if (!result.verified || !result.authenticationInfo) throw failed();
    await query('UPDATE passport_passkeys SET counter=$2,last_used_at=now() WHERE credential_id=$1', [response.id, result.authenticationInfo.newCounter]);
    await openLeelooSession(reply, stored.principal_id);
    await audit(stored.principal_id, 'signed_in', 'passkey');
    return noStore(reply).send({ principalId: stored.principal_id });
  });

  app.post('/v1/account/sign-out', async (req, reply) => {
    sameOrigin(req);
    await closeLeelooSession(req, reply);
    return noStore(reply).status(204).send();
  });
}
