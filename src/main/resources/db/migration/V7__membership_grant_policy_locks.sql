-- SELECT-only runtime cannot take row locks directly (PostgreSQL requires UPDATE).
-- This helper only locks/reads policy; it grants no policy mutation capability.
CREATE FUNCTION vault.lock_membership_grant_authorization(c uuid,a uuid,t uuid,r text)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,vault AS $$
DECLARE locked_identity record;
DECLARE actor_locked_eligible boolean:=false; target_locked_eligible boolean:=false;
DECLARE manager_active boolean; manager_responsibility text;
BEGIN
 -- After the caller's case advisory lock: identities in PostgreSQL UUID order,
 -- then the actor's case membership. SHARE conflicts with UPDATE and DELETE,
 -- including non-key role/active/responsibility edits; KEY SHARE would not.
 FOR locked_identity IN
  SELECT id,active,role FROM vault.user_identity WHERE id IN (a,t) ORDER BY id FOR SHARE
 LOOP
  IF locked_identity.id=a THEN
   actor_locked_eligible:=locked_identity.active AND locked_identity.role='INVESTIGATOR';
  END IF;
  IF locked_identity.id=t THEN
   target_locked_eligible:=coalesce(locked_identity.active AND
    locked_identity.role=CASE WHEN r='MANAGER' THEN 'INVESTIGATOR' ELSE r END,false);
  END IF;
 END LOOP;
 -- A later snapshot must never authorize an identity absent from the locked rows.
 IF NOT actor_locked_eligible THEN
  RETURN 403;
 END IF;
 SELECT active,responsibility INTO manager_active,manager_responsibility
 FROM vault.case_membership WHERE case_id=c AND user_id=a FOR SHARE;
 IF NOT FOUND OR NOT manager_active OR manager_responsibility<>'MANAGER' THEN
  RETURN 403;
 END IF;
 IF t IS NULL OR r IS NULL OR r NOT IN ('MANAGER','INVESTIGATOR','ANALYST','AUDITOR') OR
    NOT target_locked_eligible THEN
  RETURN 400;
 END IF;
 RETURN 200;
END $$;
REVOKE ALL ON FUNCTION vault.lock_membership_grant_authorization(uuid,uuid,uuid,text) FROM PUBLIC;
DO $$
DECLARE runtime_role text; matched integer:=0;
BEGIN
 FOR runtime_role IN SELECT DISTINCT r.rolname FROM pg_namespace n
 CROSS JOIN LATERAL aclexplode(n.nspacl) a JOIN pg_roles r ON r.oid=a.grantee
 WHERE n.nspname='vault' AND a.privilege_type='USAGE' AND a.grantee<>n.nspowner
 AND NOT r.rolsuper AND r.rolcanlogin AND NOT has_schema_privilege(r.oid,n.oid,'CREATE')
 LOOP
  matched:=matched+1;
  EXECUTE format('GRANT EXECUTE ON FUNCTION vault.lock_membership_grant_authorization(uuid,uuid,uuid,text) TO %I',runtime_role);
 END LOOP;
 IF matched<>1 THEN RAISE EXCEPTION 'Expected exactly one runtime role'; END IF;
END $$;
