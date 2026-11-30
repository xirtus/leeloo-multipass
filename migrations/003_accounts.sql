-- Leeloo accounts: passkeys and sign-in sessions on top of passport_principals.
--
-- A principal is the account. Passkeys (WebAuthn) are how a person signs in to it;
-- Matrix, Bluesky and the other networks stay linked identities. Only a SHA-256 of a
-- session token is stored.
ALTER TABLE passport_principals ADD COLUMN display_name text CHECK(display_name IS NULL OR length(display_name) BETWEEN 1 AND 80);
CREATE TABLE passport_passkeys (
 credential_id text PRIMARY KEY CHECK(length(credential_id) BETWEEN 16 AND 1400),
 principal_id text NOT NULL REFERENCES passport_principals(id) ON DELETE CASCADE,
 public_key bytea NOT NULL,
 counter bigint NOT NULL DEFAULT 0,
 transports text[] NOT NULL DEFAULT '{}',
 label text NOT NULL DEFAULT 'Passkey' CHECK(length(label) BETWEEN 1 AND 80),
 backed_up boolean NOT NULL DEFAULT false,
 created_at timestamptz NOT NULL DEFAULT now(),
 last_used_at timestamptz
);
CREATE INDEX passport_passkeys_principal ON passport_passkeys(principal_id);
CREATE TABLE passport_sessions (
 token_hash bytea PRIMARY KEY,
 principal_id text NOT NULL REFERENCES passport_principals(id) ON DELETE CASCADE,
 created_at timestamptz NOT NULL DEFAULT now(),
 expires_at timestamptz NOT NULL
);
CREATE INDEX passport_sessions_principal ON passport_sessions(principal_id);
CREATE INDEX passport_sessions_expiry ON passport_sessions(expires_at);
