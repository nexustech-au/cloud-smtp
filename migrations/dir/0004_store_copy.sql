-- Forward mode only: 1 = also hand a copy to the mail store, so a domain can fill its store
-- while its mail still arrives where it always did. Turn it on only once the store's
-- consumer is deployed: until then the copies wait in `edge-mail-deliver` and expire there.
ALTER TABLE domains ADD COLUMN store_copy INTEGER NOT NULL DEFAULT 0
    CHECK (store_copy IN (0, 1));
