-- Runtime tokens are bound to one host and read only.
--
-- `~/.config/dyatel/env` on a client machine holds a credential that only has
-- to read one host's config and forwards. A full PAT there can mint tokens,
-- rewrite DNS and read every host of its owner, so a stolen laptop credential
-- is a full account takeover. Migration 0007 adds an explicit scope and the
-- host binding: `full` is the existing behaviour (panel, CLI, ops), while
-- `host_read` can only GET the rows of its one host.
--
-- The pairing is a CHECK constraint, not a convention: a scoped token without
-- a host and a full token with one are both meaningless and would have to be
-- special-cased in every query.
ALTER TABLE tokens ADD COLUMN scope text NOT NULL DEFAULT 'full';
ALTER TABLE tokens ADD COLUMN host_id uuid REFERENCES hosts(id) ON DELETE CASCADE;

ALTER TABLE tokens ADD CONSTRAINT tokens_scope_chk
    CHECK (scope IN ('full', 'host_read'));

ALTER TABLE tokens ADD CONSTRAINT tokens_scope_host_chk
    CHECK ((scope = 'full' AND host_id IS NULL)
        OR (scope = 'host_read' AND host_id IS NOT NULL));

-- The reconciler and host deletion look tokens up by host; index only the
-- rows that have one.
CREATE INDEX tokens_host_idx ON tokens (host_id) WHERE host_id IS NOT NULL;