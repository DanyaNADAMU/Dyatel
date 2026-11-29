-- Reverse of 0006. Host-owned records cannot satisfy the restored NOT NULL,
-- and inventing a forward for them would bind a name to one port without a
-- human choosing which. Refuse loudly instead of guessing.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM dns_records WHERE host_id IS NOT NULL) THEN
        RAISE EXCEPTION
            'dns_records rows are host-owned; move them to forwards or delete them before rolling back 0006';
    END IF;
END $$;

DROP INDEX IF EXISTS dns_records_host_uniq;
DROP INDEX IF EXISTS dns_records_forward_uniq;
DROP INDEX IF EXISTS dns_records_name_uniq;
ALTER TABLE dns_records DROP CONSTRAINT dns_records_owner_chk;
ALTER TABLE dns_records DROP COLUMN host_id;
ALTER TABLE dns_records ALTER COLUMN forward_id SET NOT NULL;
ALTER TABLE dns_records ADD CONSTRAINT dns_records_name_key UNIQUE (name);
ALTER TABLE dns_records ADD CONSTRAINT dns_records_forward_id_key UNIQUE (forward_id);