-- Separate from acquisition events: repeated reads never change acquisition/custody.
CREATE TABLE vault.evidence_read_event (
    id uuid PRIMARY KEY,
    attempt_id uuid NOT NULL,
    actor_id uuid REFERENCES vault.user_identity(id),
    case_id uuid NOT NULL,
    evidence_id uuid NOT NULL,
    operation varchar(10) NOT NULL CHECK (operation IN ('DOWNLOAD','VERIFY')),
    outcome varchar(30) NOT NULL CHECK (outcome IN
      ('AUTHORIZED','DENIED','HTTP_REJECTED','NOT_READY','BUSY','VERIFIED','MISMATCH','MISSING',
       'AUTHENTICATION_FAILED','ERROR','RELEASE_AUTHORIZED','SERVER_WRITE_COMPLETED','DELIVERY_FAILED')),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX evidence_read_event_target_idx ON vault.evidence_read_event(evidence_id,recorded_at);
-- Target IDs intentionally have no foreign keys: denied/unknown targets are auditable.
CREATE FUNCTION vault.lock_evidence_read_authorization(p_case uuid, p_actor uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,vault AS $$
BEGIN
    PERFORM m.case_id FROM vault.case_membership m JOIN vault.user_identity u ON u.id=m.user_id
    WHERE m.case_id=p_case AND m.user_id=p_actor AND m.active AND u.active
      AND ((u.role='INVESTIGATOR' AND m.responsibility IN ('MANAGER','INVESTIGATOR'))
           OR (u.role='ANALYST' AND m.responsibility='ANALYST'))
    FOR SHARE OF m,u;
    RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION vault.lock_evidence_read_authorization(uuid,uuid) FROM PUBLIC;
DO $$
DECLARE runtime_role text;
DECLARE matched_roles integer := 0;
BEGIN
    FOR runtime_role IN
        SELECT DISTINCT r.rolname FROM pg_namespace n
        CROSS JOIN LATERAL aclexplode(n.nspacl) a JOIN pg_roles r ON r.oid=a.grantee
        WHERE n.nspname='vault' AND a.privilege_type='USAGE' AND a.grantee<>n.nspowner
          AND NOT r.rolsuper AND r.rolcanlogin AND NOT has_schema_privilege(r.oid,n.oid,'CREATE')
    LOOP
        matched_roles := matched_roles + 1;
        EXECUTE format('GRANT SELECT, INSERT ON vault.evidence_read_event TO %I',runtime_role);
        EXECUTE format('GRANT EXECUTE ON FUNCTION vault.lock_evidence_read_authorization(uuid,uuid) TO %I',runtime_role);
    END LOOP;
    IF matched_roles <> 1 THEN RAISE EXCEPTION 'Expected exactly one runtime role'; END IF;
END $$;
