-- The governance descriptor of the retained membership epoch: a newcomer's enclave seals a set it did
-- not see being formed only with the governance key's signature over that transition's descriptor.
-- Existing rows get an empty descriptor: a join served from such a row fails closed in the newcomer's
-- enclave until the next membership change re-populates it.

BEGIN;

ALTER TABLE current_membership_bundle ADD COLUMN IF NOT EXISTS desc_op INTEGER NOT NULL DEFAULT 0;
ALTER TABLE current_membership_bundle ADD COLUMN IF NOT EXISTS desc_member_hex VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE current_membership_bundle ADD COLUMN IF NOT EXISTS descriptor_sigs_hex TEXT NOT NULL DEFAULT '';

COMMIT;
