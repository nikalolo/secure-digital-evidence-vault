-- Existing acquisition facts and terminal records are intentionally untouched.
-- This complements V3's UPDATE guard; it does not replace or relax transitions.
CREATE FUNCTION vault.guard_ingestion_initial_state() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state IS DISTINCT FROM 'STAGING' OR NEW.object_created IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'Ingestion must begin unowned and staging' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER ingestion_initial_state BEFORE INSERT ON vault.evidence_ingestion
FOR EACH ROW EXECUTE FUNCTION vault.guard_ingestion_initial_state();
