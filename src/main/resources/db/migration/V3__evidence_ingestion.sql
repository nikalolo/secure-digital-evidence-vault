CREATE TABLE vault.evidence (
    id uuid PRIMARY KEY,
    case_id uuid NOT NULL REFERENCES vault.investigation_case(id),
    submitted_by uuid NOT NULL REFERENCES vault.user_identity(id),
    original_filename varchar(200) NOT NULL CHECK (length(trim(original_filename)) > 0),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    byte_count bigint NOT NULL CHECK (byte_count > 0),
    sha256 varchar(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    request_id uuid NOT NULL,
    UNIQUE(submitted_by, request_id),
    UNIQUE(id, case_id, submitted_by)
);
CREATE TABLE vault.evidence_content (
    evidence_id uuid PRIMARY KEY REFERENCES vault.evidence(id),
    storage_id uuid NOT NULL UNIQUE,
    format_version integer NOT NULL CHECK (format_version = 1),
    key_id varchar(64) NOT NULL CHECK (key_id ~ '^[A-Za-z0-9_-]{1,64}$'),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    UNIQUE(key_id, nonce)
);
CREATE TABLE vault.evidence_ingestion (
    evidence_id uuid PRIMARY KEY REFERENCES vault.evidence(id),
    object_created boolean NOT NULL DEFAULT false,
    state varchar(10) NOT NULL DEFAULT 'STAGING' CHECK (state IN ('STAGING','READY','FAILED'))
);
CREATE TABLE vault.evidence_event (
    id uuid PRIMARY KEY,
    evidence_id uuid NOT NULL REFERENCES vault.evidence(id),
    case_id uuid NOT NULL REFERENCES vault.investigation_case(id),
    actor_id uuid NOT NULL REFERENCES vault.user_identity(id),
    outcome varchar(10) NOT NULL CHECK (outcome IN ('STAGING','READY','FAILED')),
    operation varchar(10) NOT NULL DEFAULT 'INGESTION' CHECK (operation IN ('INGESTION','RECOVERY')),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE(evidence_id, outcome),
    FOREIGN KEY(evidence_id,case_id,actor_id) REFERENCES vault.evidence(id,case_id,submitted_by)
);
CREATE TABLE vault.initial_custody (
    evidence_id uuid PRIMARY KEY REFERENCES vault.evidence(id),
    custodian_id uuid NOT NULL REFERENCES vault.user_identity(id),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE FUNCTION vault.guard_ingestion_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.state='STAGING' AND NEW.state='STAGING' AND NOT OLD.object_created AND NEW.object_created
       AND OLD.evidence_id=NEW.evidence_id THEN
        RETURN NEW;
    END IF;
    IF OLD.state <> 'STAGING' OR NEW.state NOT IN ('READY','FAILED') OR NEW.evidence_id <> OLD.evidence_id THEN
        RAISE EXCEPTION 'Invalid ingestion transition';
    END IF;
    IF NEW.object_created<>OLD.object_created OR (NEW.state='READY' AND NOT NEW.object_created) THEN
        RAISE EXCEPTION 'Invalid object creation state';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM vault.evidence_event WHERE evidence_id=OLD.evidence_id AND outcome=NEW.state) THEN
        RAISE EXCEPTION 'Required ingestion event missing';
    END IF;
    IF NEW.state='READY' AND NOT EXISTS (SELECT 1 FROM vault.initial_custody c JOIN vault.evidence e ON e.id=c.evidence_id WHERE e.id=OLD.evidence_id AND c.custodian_id=e.submitted_by) THEN
        RAISE EXCEPTION 'Initial custody missing';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER ingestion_transition BEFORE UPDATE ON vault.evidence_ingestion
FOR EACH ROW EXECUTE FUNCTION vault.guard_ingestion_transition();
-- Row locks require UPDATE privilege. Keep identity/membership runtime privileges
-- unchanged by exposing only this narrowly scoped, parameterized lock operation.
CREATE FUNCTION vault.lock_ingestion_authorization(p_case uuid, p_actor uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,vault AS $$
BEGIN
    PERFORM m.case_id FROM vault.case_membership m JOIN vault.user_identity u ON u.id=m.user_id
    WHERE m.case_id=p_case AND m.user_id=p_actor AND m.active AND u.active
      AND u.role='INVESTIGATOR' AND m.responsibility IN ('MANAGER','INVESTIGATOR')
    FOR SHARE OF m,u;
    RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION vault.lock_ingestion_authorization(uuid,uuid) FROM PUBLIC;
ALTER TABLE vault.security_event DROP CONSTRAINT security_event_action_check;
ALTER TABLE vault.security_event ADD CONSTRAINT security_event_action_check CHECK (action IN
('IDENTITY_PROVISIONED','CASE_CREATED','MEMBERSHIP_ASSIGNED','CASE_ACCESS_DENIED','CASE_CREATE_DENIED','MEMBERSHIP_DENIED','EVIDENCE_INGEST_DENIED'));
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
        EXECUTE format('GRANT SELECT, INSERT ON vault.evidence, vault.evidence_content, vault.evidence_ingestion, vault.evidence_event, vault.initial_custody TO %I',runtime_role);
        EXECUTE format('GRANT UPDATE(state,object_created) ON vault.evidence_ingestion TO %I',runtime_role);
        EXECUTE format('GRANT EXECUTE ON FUNCTION vault.lock_ingestion_authorization(uuid,uuid) TO %I',runtime_role);
    END LOOP;
    IF matched_roles <> 1 THEN RAISE EXCEPTION 'Expected exactly one runtime role'; END IF;
END $$;
