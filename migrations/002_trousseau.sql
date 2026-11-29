-- Sealed device backups (Leeloo Trousseau). Passport stores only ciphertext sealed on
-- the device under a key it never sees; rows are found by that key's public id and
-- released only to whoever shows the access token derived from the same key.
CREATE TABLE passport_trousseau (
 id text PRIMARY KEY CHECK(id ~ '^[0-9a-f]{16}$'),
 token_hash bytea NOT NULL CHECK(octet_length(token_hash) = 32),
 bundle bytea NOT NULL CHECK(octet_length(bundle) BETWEEN 64 AND 65536),
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now()
);
