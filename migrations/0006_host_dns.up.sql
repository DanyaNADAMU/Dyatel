-- A DNS record may belong to a host (every one of its ports) or to a single
-- forward, not only to a forward.
--
-- RFC §3.5 bound a name to one forward, so "one name for all my ports" needed
-- N names. A tunnel is reached at one IP and the port selects the service, so
-- the name belongs to the machine: gsix.nada.mu serves :25502 and :19134 from
-- the same A record. forward_id becomes nullable and host_id is added; exactly
-- one of the two owns the row.
--
-- The old inline UNIQUE(name) and the separate unique index on forward_id are
-- replaced by partial unique indexes, which are also what the upserts target.
-- Global uniqueness of the name stays: Cloudflare holds one A record per name,
-- and a second row for the same name would be a lie the reconciler cannot
-- apply.
ALTER TABLE dns_records ALTER COLUMN forward_id DROP NOT NULL;
ALTER TABLE dns_records ADD COLUMN host_id uuid REFERENCES hosts(id) ON DELETE CASCADE;

ALTER TABLE dns_records ADD CONSTRAINT dns_records_owner_chk
    CHECK ((forward_id IS NULL) <> (host_id IS NULL));

ALTER TABLE dns_records DROP CONSTRAINT dns_records_name_key;
ALTER TABLE dns_records DROP CONSTRAINT dns_records_forward_id_key;

CREATE UNIQUE INDEX dns_records_name_uniq ON dns_records (lower(name));

-- ON CONFLICT (forward_id) / (host_id) can only see a partial index when the
-- statement repeats its predicate, which both upserts do.
CREATE UNIQUE INDEX dns_records_forward_uniq ON dns_records (forward_id)
    WHERE forward_id IS NOT NULL;
CREATE UNIQUE INDEX dns_records_host_uniq ON dns_records (host_id)
    WHERE host_id IS NOT NULL;