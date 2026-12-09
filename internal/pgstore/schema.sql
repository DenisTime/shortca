-- shortca schema, version 1. Applied by pgstore.Open under an advisory lock.
-- Each object is stored whole as the same JSON the file store writes,
-- byte for byte (bytea, not jsonb, which would re-serialise it), with the
-- columns that queries filter on alongside it.

CREATE TABLE IF NOT EXISTS schema_version (version int NOT NULL);

CREATE TABLE IF NOT EXISTS accounts (
    id         text PRIMARY KEY,
    thumbprint text NOT NULL UNIQUE,
    data       bytea NOT NULL
);

CREATE TABLE IF NOT EXISTS orders (
    id          text PRIMARY KEY,
    account_id  text NOT NULL,
    status      text NOT NULL,
    expires     timestamptz NOT NULL,
    lease_owner text NOT NULL DEFAULT '',
    lease_until timestamptz NOT NULL DEFAULT 'epoch',
    data        bytea NOT NULL
);
CREATE INDEX IF NOT EXISTS orders_account ON orders (account_id);
CREATE INDEX IF NOT EXISTS orders_processing ON orders (status) WHERE status = 'processing';

CREATE TABLE IF NOT EXISTS authzs (
    id          text PRIMARY KEY,
    account_id  text NOT NULL,
    status      text NOT NULL,
    expires     timestamptz NOT NULL,
    processing  boolean NOT NULL, -- a challenge is being validated
    lease_owner text NOT NULL DEFAULT '',
    lease_until timestamptz NOT NULL DEFAULT 'epoch',
    data        bytea NOT NULL
);
CREATE INDEX IF NOT EXISTS authzs_account ON authzs (account_id);
CREATE INDEX IF NOT EXISTS authzs_processing ON authzs (processing) WHERE processing;

CREATE TABLE IF NOT EXISTS challenges (
    id       text PRIMARY KEY,
    authz_id text NOT NULL REFERENCES authzs (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS certs (
    serial     text PRIMARY KEY,
    account_id text NOT NULL,
    not_after  timestamptz NOT NULL,
    revoked    boolean NOT NULL DEFAULT false,
    pem        bytea NOT NULL
);
CREATE INDEX IF NOT EXISTS certs_not_after ON certs (not_after);

CREATE TABLE IF NOT EXISTS nonces (
    value   text PRIMARY KEY,
    created timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS nonces_created ON nonces (created);

-- CA material (root, intermediates). Private keys are sealed with
-- AES-256-GCM under the key-encryption key before they get here.
CREATE TABLE IF NOT EXISTS ca_files (
    name   text PRIMARY KEY,
    data   bytea NOT NULL,
    sealed boolean NOT NULL
);
