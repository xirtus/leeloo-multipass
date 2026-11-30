# Core security boundaries

The core links accounts for a principal authenticated either by its host application or by one of the principal's own Leeloo passkeys. It never establishes a principal from a browser claim, merges primary logins, or makes linked networks accept Passport login. Use an immutable host account ID. Provider handles, Matrix IDs and ActivityPub actor URLs belong in separate connection records.

## Passkeys and sessions

A principal is the Leeloo account. Passkeys are added only while the principal is already signed in (host session or another passkey), and are verified with the maintained `@simplewebauthn/server` library: challenge, origin (the configured public URL), RP ID (its host name), user verification (required, since a passkey alone signs in), signature and counter. The WebAuthn user handle is a domain-separated SHA-256 of the principal, so long principal ids fit its 64-byte limit. Registration and sign-in challenges are encrypted, expire after five minutes and are consumed once. Sign-in uses discoverable credentials, so no account name is typed or revealed, and an unknown passkey gets the same answer as a bad signature.

A successful sign-in opens a session: a random 256-bit token in an HttpOnly, Secure, SameSite=Lax cookie (`leeloo_session`, 30 days). Only its SHA-256 is stored; sign-out deletes it. The cookie is host-only unless the host sets `sessionCookieDomain` to the Passport host or a parent domain. Hosts that share a parent domain must all be trusted. Account mutations accept only requests from the configured public origin. Rate limiting stays the host's job.

## Provider credentials

The backend sees temporary OAuth credentials while checking ownership. Pending OAuth/PKCE/DPoP state and Mastodon client credentials are encrypted at rest using a host-side key. That is not an end-to-end encrypted vault. The current Matrix and OAuth adapters terminate/revoke temporary sessions after checks. A future profile-writing feature needs separate write consent and a different token lifecycle.

Flow state is tied to the authenticated principal, expected provider/account and an HttpOnly browser cookie. It expires and is consumed once. ActivityPub profile challenges are tied to the principal, account and discovered actor. WebFinger discovery alone is not ownership proof.

The outbound connector validates HTTPS and the actual DNS addresses used by sockets, denies private/reserved networks, limits response sizes/time, rechecks redirects and refuses credential-bearing POST redirects. A reverse proxy and egress policy should provide additional operational controls. Do not expose PostgreSQL or the encryption key to client code.

## Standards and future adapters

Matrix account data is not inherently end-to-end encrypted. Storing ciphertext there requires an explicit client-side key, recovery and device model. A private room alone does not solve secret custody.

A local Matrix session cannot mint a MiAuth token for an independent server. MiAuth and IndieAuth need their own consent and validation adapters. Nostr should use public-key proofs and approved NIP-07/NIP-46 signing; do not derive signing keys from Matrix IDs or collect `nsec` values.

A third-party Sign in with Leeloo flow needs a maintained OIDC provider, registered relying parties and conformance checks. An ownership stamp, popup lifecycle or JSON object from an embedding page is not an authentication assertion. Do not invent an unreviewed DID method or OAuth replacement as a shortcut.

## Operations and tenant model

Require explicit HTTPS configuration and exact embedding origins. The plugin denies cross-origin mutations and does not enable cross-origin account APIs by default. Cookie/session configuration, rate limits, log filtering, TLS and backup policies belong to the host. Use the example's query-stripping logger as a starting point, not a complete production policy.

Keep each installation in its own process and database. Configuration, OAuth clients, signing-key cache and stores are process-scoped. This implementation is not a multi-tenant sandbox.

The ActivityPub actor is an ownership-checking service actor. Its empty collection endpoints and non-accepting inbox do not implement a social-network server, posting bridge or universal inbox.
