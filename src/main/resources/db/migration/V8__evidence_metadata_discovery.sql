CREATE INDEX evidence_case_acquisition_idx ON vault.evidence(case_id,received_at,id);

-- Separate observations: existing acquisition, read and custody history is untouched.
CREATE TABLE vault.evidence_metadata_event (
 id uuid PRIMARY KEY,
 actor_id uuid NOT NULL REFERENCES vault.user_identity(id),
 case_id uuid NOT NULL,
 evidence_id uuid,
 operation varchar(6) NOT NULL CHECK(operation IN ('LIST','DETAIL')),
 outcome varchar(10) NOT NULL CHECK(outcome IN ('ALLOWED','DENIED','NOT_FOUND','INVALID')),
 returned_count integer NOT NULL CHECK(returned_count BETWEEN 0 AND 100),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK((operation='LIST' AND evidence_id IS NULL) OR (operation='DETAIL' AND evidence_id IS NOT NULL)),
 CHECK(operation<>'DETAIL' OR returned_count<=1),
 CHECK(outcome='ALLOWED' OR returned_count=0)
);
-- Target resource IDs intentionally lack FKs: unknown/denied IDs are auditable.
CREATE FUNCTION vault.lock_evidence_metadata_authorization(c uuid,a uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,vault AS $$
DECLARE identity_active boolean; identity_role text;
DECLARE membership_active boolean; membership_role text;
BEGIN
 -- Same identity -> membership order as V7; authorize only returned locked rows.
 SELECT active,role INTO identity_active,identity_role FROM vault.user_identity WHERE id=a FOR SHARE;
 IF NOT FOUND OR NOT identity_active THEN RETURN false; END IF;
 SELECT active,responsibility INTO membership_active,membership_role
 FROM vault.case_membership WHERE case_id=c AND user_id=a FOR SHARE;
 IF NOT FOUND OR NOT membership_active THEN RETURN false; END IF;
 RETURN (identity_role='INVESTIGATOR' AND membership_role IN ('MANAGER','INVESTIGATOR')) OR
        (identity_role='ANALYST' AND membership_role='ANALYST') OR
        (identity_role='AUDITOR' AND membership_role='AUDITOR');
END $$;
REVOKE ALL ON FUNCTION vault.lock_evidence_metadata_authorization(uuid,uuid) FROM PUBLIC;
DO $$
DECLARE runtime_role text; matched integer:=0;
BEGIN
 FOR runtime_role IN SELECT DISTINCT r.rolname FROM pg_namespace n
 CROSS JOIN LATERAL aclexplode(n.nspacl) a JOIN pg_roles r ON r.oid=a.grantee
 WHERE n.nspname='vault' AND a.privilege_type='USAGE' AND a.grantee<>n.nspowner
 AND NOT r.rolsuper AND r.rolcanlogin AND NOT has_schema_privilege(r.oid,n.oid,'CREATE')
 LOOP
  matched:=matched+1;
  EXECUTE format('GRANT SELECT,INSERT ON vault.evidence_metadata_event TO %I',runtime_role);
  EXECUTE format('GRANT EXECUTE ON FUNCTION vault.lock_evidence_metadata_authorization(uuid,uuid) TO %I',runtime_role);
 END LOOP;
 IF matched<>1 THEN RAISE EXCEPTION 'Expected exactly one runtime role'; END IF;
END $$;
