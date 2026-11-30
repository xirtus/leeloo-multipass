import type {} from '@fastify/cookie';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { ZodError } from 'zod';
import { configurePassport, getConfig, type PassportConfigInput } from './lib/config.ts';
import { registerNetworkRoutes } from './routes/networks.ts';
import { registerTrousseauRoutes } from './routes/trousseau.ts';
import { registerAccountRoutes, leelooSession } from './routes/accounts.ts';
import { ApiError } from './lib/types.ts';
export { migrate } from './lib/migrate.ts';
export { closePool } from './lib/db.ts';
export { ApiError } from './lib/types.ts';
export { configurePassport, getConfig, type PassportConfig, type PassportConfigInput } from './lib/config.ts';
export { unseal } from './lib/network-accounts.ts';
export { leelooSession, openLeelooSession, closeLeelooSession, SESSION_COOKIE, SESSION_DAYS } from './routes/accounts.ts';
export { TROUSSEAU_MAX_BYTES } from './routes/trousseau.ts';
export type { NetworkProvider } from './lib/network-accounts.ts';
export interface AuthenticatedPrincipal { principalId: string; }
export interface PassportRoutesOptions extends PassportConfigInput {
  /** Must verify a host-owned session. Never return browser-claimed identities. */
  authenticate(request: FastifyRequest): Promise<AuthenticatedPrincipal | null>;
}
export async function registerPassportRoutes(app: FastifyInstance, options: PassportRoutesOptions): Promise<void> {
  configurePassport(options);
  if (!app.hasRequestDecorator('cookies')) throw Error('Register @fastify/cookie before the Passport plugin.');
  if (typeof options.authenticate !== 'function') throw Error('A host-authenticated session adapter is required.');
  app.setErrorHandler((error, request, reply) => {
    if (error instanceof ApiError) return reply.status(error.statusCode).send({ error: error.code, message: error.message, ...(error.statusCode === 401 && error.code === 'unauthenticated' ? { signInUrl: getConfig().signInUrl } : {}) });
    if (error instanceof ZodError) return reply.status(400).send({ error: 'invalid_payload', message: 'Connection fields are invalid.' });
    // Fastify's own request errors (body too large, wrong content type) keep their 4xx status.
    const fastifyCode = (error as { code?: unknown }).code, status = (error as { statusCode?: unknown }).statusCode;
    if (typeof fastifyCode === 'string' && fastifyCode.startsWith('FST_ERR_CTP_') && typeof status === 'number' && status >= 400 && status < 500) return reply.status(status).send({ error: 'invalid_request', message: status === 413 ? 'The request body is too large.' : 'The request body could not be read.' });
    // Do not serialize provider errors, request URLs, authorization codes or credentials.
    request.log.warn({ code: 'passport_request_failed' }, 'Passport operation did not complete');
    return reply.status(500).send({ error: 'passport_request_failed', message: 'The Passport operation could not complete. Check the provider and try again.' });
  });
  // Sealed device backups: the recovery phrase is the capability, so no session.
  registerTrousseauRoutes(app);
  // A Leeloo passkey session counts first; otherwise the host's own sign-in.
  const requireSession = async (request: FastifyRequest) => {
    const principal = (await leelooSession(request)) ?? await options.authenticate(request);
    if (!principal || typeof principal.principalId !== 'string' || !principal.principalId.trim() || principal.principalId.length > 200 || /[\u0000-\u001f\u007f]/.test(principal.principalId)) throw new ApiError(401, 'unauthenticated', 'Sign in before using your Leeloo account.');
    return { principalId: principal.principalId };
  };
  registerNetworkRoutes(app, { requireSession });
  registerAccountRoutes(app, { requireSession });
}
