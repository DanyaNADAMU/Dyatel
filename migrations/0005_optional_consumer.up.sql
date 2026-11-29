-- Allow a host whose owner is also its consumer ("no invited guest").
--
-- The v2.0 model assumed every host is a pair: a client behind NAT and an
-- invited consumer dialing in. A single-owner setup is just as real — the
-- owner runs a game server and wants the public proxer without inviting
-- anybody — and the previous CHECK made that impossible: POST /hosts
-- demanded a consumer_id and the database refused consumer_id = owner_id.
--
-- Semantics after this migration: consumer_id = owner_id means "no consumer".
-- The row stays NOT NULL, so every query that joins users (directory, audit,
-- visibility) keeps working unchanged; role resolution already prefers owner.
ALTER TABLE hosts DROP CONSTRAINT no_self_trust;

-- The old index is still used for "my chat as consumer" lookups; a partial
-- one keeps it from matching the self-consumed rows twice in such queries.
CREATE INDEX hosts_invited_consumer_idx ON hosts (consumer_id)
    WHERE consumer_id <> owner_id;