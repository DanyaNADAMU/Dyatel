-- Reverse of 0005. Rows created without an invited consumer cannot satisfy
-- the restored CHECK; they are not silently rewritten (that would invent an
-- invitation nobody made), so the constraint fails loudly instead. Point
-- them at a real consumer first.
DROP INDEX IF EXISTS hosts_invited_consumer_idx;
ALTER TABLE hosts ADD CONSTRAINT no_self_trust
    CHECK (owner_id <> consumer_id) NOT VALID;
-- NOT VALID: enforce on new rows, leave existing self-consumed hosts readable.