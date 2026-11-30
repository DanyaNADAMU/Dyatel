-- Drop the invited-consumer concept.
--
-- The v2.0 model paired every host with an "invited consumer": a second
-- identity dialling the same tunnel. In practice the only supported path is
-- the client behind NAT serving its forwards through the proxer for the
-- public; an invited peer added a private WireGuard leg that still traversed
-- the proxer, duplicated the client's own forwards, and was read-only. The
-- column stayed behind as an optional field and the two sides drifted.
--
-- Nothing references these columns after the API, CLI and panel stop using
-- them; existing rows only ever carried consumer_id = owner_id ("no
-- invitation") or a stale invite with no live peer.

DROP INDEX IF EXISTS hosts_consumer_idx;
DROP INDEX IF EXISTS hosts_invited_consumer_idx;
DROP INDEX IF EXISTS hosts_node_consumer_ipv4_uniq;
DROP INDEX IF EXISTS hosts_node_consumer_ipv6_uniq;

ALTER TABLE hosts
    DROP COLUMN IF EXISTS consumer_id,
    DROP COLUMN IF EXISTS consumer_wg_public_key,
    DROP COLUMN IF EXISTS consumer_tunnel_ipv4,
    DROP COLUMN IF EXISTS consumer_tunnel_ipv6;
