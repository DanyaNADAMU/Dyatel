-- Restore the invited-consumer columns. consumer_id is NOT NULL in the old
-- schema, so backfill it with the owner ("no invitation") for every row.
ALTER TABLE hosts
    ADD COLUMN IF NOT EXISTS consumer_id uuid,
    ADD COLUMN IF NOT EXISTS consumer_wg_public_key text,
    ADD COLUMN IF NOT EXISTS consumer_tunnel_ipv4 inet,
    ADD COLUMN IF NOT EXISTS consumer_tunnel_ipv6 inet;

UPDATE hosts SET consumer_id = owner_id WHERE consumer_id IS NULL;
ALTER TABLE hosts ALTER COLUMN consumer_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS hosts_consumer_idx ON hosts (consumer_id);
CREATE INDEX IF NOT EXISTS hosts_invited_consumer_idx ON hosts (consumer_id)
    WHERE consumer_id <> owner_id;
CREATE UNIQUE INDEX IF NOT EXISTS hosts_node_consumer_ipv4_uniq
    ON hosts (node, consumer_tunnel_ipv4) WHERE consumer_tunnel_ipv4 IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS hosts_node_consumer_ipv6_uniq
    ON hosts (node, consumer_tunnel_ipv6) WHERE consumer_tunnel_ipv6 IS NOT NULL;
