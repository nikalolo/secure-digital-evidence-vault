-- Refuse inconsistent historical sources rather than inventing or repairing custody.
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM vault.initial_custody c JOIN vault.evidence e ON e.id=c.evidence_id
   LEFT JOIN vault.evidence_ingestion i ON i.evidence_id=e.id
   WHERE i.state IS DISTINCT FROM 'READY' OR c.custodian_id<>e.submitted_by
     OR NOT EXISTS(SELECT 1 FROM vault.evidence_event v WHERE v.evidence_id=e.id AND v.outcome='READY'))
   OR EXISTS(SELECT 1 FROM vault.evidence_ingestion i WHERE i.state='READY'
     AND NOT EXISTS(SELECT 1 FROM vault.initial_custody c WHERE c.evidence_id=i.evidence_id)) THEN
  RAISE EXCEPTION 'Invalid initial custody publication' USING ERRCODE='23514';
 END IF;
END $$;
CREATE TABLE vault.custody_state (
 evidence_id uuid PRIMARY KEY REFERENCES vault.initial_custody(evidence_id),
 custodian_id uuid NOT NULL REFERENCES vault.user_identity(id),
 version bigint NOT NULL CHECK(version>=0)
);
CREATE TABLE vault.custody_transfer (
 id uuid PRIMARY KEY,
 evidence_id uuid NOT NULL REFERENCES vault.custody_state(evidence_id),
 requester_id uuid NOT NULL REFERENCES vault.user_identity(id),
 recipient_id uuid NOT NULL REFERENCES vault.user_identity(id),
 expected_version bigint NOT NULL,
 reason varchar(1000) NOT NULL,
 expires_at timestamptz NOT NULL,
 state varchar(10) NOT NULL CHECK(state IN ('PENDING','ACCEPTED','REJECTED','CANCELLED','EXPIRED')),
 CHECK(requester_id<>recipient_id)
);
CREATE UNIQUE INDEX custody_one_pending ON vault.custody_transfer(evidence_id) WHERE state='PENDING';
CREATE TABLE vault.custody_event (
 id uuid PRIMARY KEY,
 evidence_id uuid NOT NULL REFERENCES vault.custody_state(evidence_id),
 sequence bigint NOT NULL CHECK(sequence>=0),
 action varchar(30) NOT NULL CHECK(action IN ('INGESTED','TRANSFER_REQUESTED','TRANSFER_ACCEPTED','TRANSFER_REJECTED','TRANSFER_CANCELLED','TRANSFER_EXPIRED')),
 actor_id uuid NOT NULL REFERENCES vault.user_identity(id),
 previous_custodian uuid REFERENCES vault.user_identity(id),
 proposed_custodian uuid REFERENCES vault.user_identity(id),
 custodian_id uuid NOT NULL REFERENCES vault.user_identity(id),
 transfer_id uuid REFERENCES vault.custody_transfer(id),
 correlation_id uuid NOT NULL,
 reason varchar(1000) NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(evidence_id,sequence)
);
CREATE TABLE vault.custody_audit (
 id uuid PRIMARY KEY, actor_id uuid NOT NULL REFERENCES vault.user_identity(id),
 case_id uuid NOT NULL, evidence_id uuid NOT NULL, transfer_id uuid,
 action varchar(12) NOT NULL, status integer NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE FUNCTION vault.initialize_custody() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,vault AS $$
BEGIN
 INSERT INTO vault.custody_state VALUES(NEW.evidence_id,NEW.custodian_id,0);
 INSERT INTO vault.custody_event VALUES(gen_random_uuid(),NEW.evidence_id,0,'INGESTED',NEW.custodian_id,NULL,NULL,NEW.custodian_id,NULL,gen_random_uuid(),'Initial vault responsibility',NEW.recorded_at);
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION vault.initialize_custody() FROM PUBLIC;
CREATE TRIGGER initialize_custody AFTER INSERT ON vault.initial_custody FOR EACH ROW EXECUTE FUNCTION vault.initialize_custody();
-- Publication inserts custody before READY in the same transaction. Validate final
-- committed facts, including when callers force constraints to immediate mode.
CREATE FUNCTION vault.guard_initial_custody_publication() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,vault AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM vault.initial_custody c
   JOIN vault.evidence e ON e.id=c.evidence_id
   JOIN vault.evidence_ingestion i ON i.evidence_id=e.id
   WHERE c.evidence_id=NEW.evidence_id AND c.custodian_id=e.submitted_by AND i.state='READY'
   AND EXISTS(SELECT 1 FROM vault.evidence_event v WHERE v.evidence_id=e.id AND v.outcome='READY')) THEN
  RAISE EXCEPTION 'Invalid initial custody publication' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION vault.guard_initial_custody_publication() FROM PUBLIC;
CREATE CONSTRAINT TRIGGER initial_custody_publication AFTER INSERT ON vault.initial_custody
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION vault.guard_initial_custody_publication();
INSERT INTO vault.custody_state SELECT evidence_id,custodian_id,0 FROM vault.initial_custody;
INSERT INTO vault.custody_event SELECT gen_random_uuid(),evidence_id,0,'INGESTED',custodian_id,NULL,NULL,custodian_id,NULL,gen_random_uuid(),'Initial vault responsibility',recorded_at FROM vault.initial_custody;
-- Helpers are private to the migration owner. No runtime writes, including INSERT.
CREATE FUNCTION vault.custody_result(a uuid,c uuid,e uuid,t uuid,op text,s integer,b jsonb) RETURNS jsonb
LANGUAGE plpgsql SET search_path=pg_catalog,vault AS $$
BEGIN
 INSERT INTO vault.custody_audit VALUES(gen_random_uuid(),a,c,e,t,op,s,clock_timestamp());
 RETURN jsonb_build_object('status',s,'body',b);
END $$;
CREATE FUNCTION vault.custody_eligible(c uuid,a uuid,history boolean) RETURNS boolean
LANGUAGE plpgsql SET search_path=pg_catalog,vault AS $$
BEGIN
 PERFORM m.user_id FROM vault.case_membership m JOIN vault.user_identity u ON u.id=m.user_id
 WHERE m.case_id=c AND m.user_id=a AND m.active AND u.active AND
 ((u.role='INVESTIGATOR' AND m.responsibility IN ('MANAGER','INVESTIGATOR')) OR
 (u.role='ANALYST' AND m.responsibility='ANALYST') OR
 (history AND u.role='AUDITOR' AND m.responsibility='AUDITOR')) FOR SHARE OF m,u;
 RETURN FOUND;
END $$;
CREATE FUNCTION vault.custody_operation(c uuid,e uuid,a uuid,op text,t uuid,recipient uuid,v bigint,why text,after_sequence bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,vault AS $$
DECLARE s vault.custody_state; r vault.custody_transfer;
DECLARE now_at timestamptz; target uuid; result jsonb; next_state text;
BEGIN
 -- Serialize first, then acquire policy locks. Unknown/cross-case targets are identical.
 PERFORM id FROM vault.evidence WHERE id=e AND case_id=c FOR UPDATE;
 IF NOT FOUND OR NOT vault.custody_eligible(c,a,op='HISTORY') THEN
  RETURN vault.custody_result(a,c,e,t,op,404,NULL);
 END IF;
 IF NOT EXISTS(SELECT 1 FROM vault.evidence_ingestion WHERE evidence_id=e AND state='READY') THEN
  RETURN vault.custody_result(a,c,e,t,op,409,NULL);
 END IF;
 IF op NOT IN ('HISTORY','REQUEST','ACCEPT','REJECT','CANCEL','EXPIRE') OR after_sequence IS NULL OR after_sequence < -1 THEN
  RETURN vault.custody_result(a,c,e,t,op,400,NULL);
 END IF;
 IF op<>'HISTORY' AND (t IS NULL OR v IS NULL OR v<0 OR why IS NULL OR length(btrim(why))=0 OR length(why)>1000 OR why ~ '[[:cntrl:]]') THEN
  RETURN vault.custody_result(a,c,e,t,op,400,NULL);
 END IF;
 SELECT * INTO s FROM vault.custody_state WHERE evidence_id=e;
 IF NOT FOUND THEN RAISE EXCEPTION 'Missing custody projection'; END IF;
 IF op='HISTORY' THEN
  SELECT coalesce(jsonb_agg(to_jsonb(page) ORDER BY sequence),'[]'::jsonb) INTO result FROM
   (SELECT * FROM vault.custody_event WHERE evidence_id=e AND sequence>after_sequence ORDER BY sequence LIMIT 100) page;
  RETURN vault.custody_result(a,c,e,NULL,op,200,jsonb_build_object('custodianId',s.custodian_id,'version',s.version,'events',result));
 END IF;
 SELECT * INTO r FROM vault.custody_transfer WHERE id=t;
 IF op='REQUEST' THEN
  IF r.id IS NOT NULL THEN
   IF r.evidence_id=e AND r.requester_id=a AND r.recipient_id=recipient AND r.expected_version=v AND r.reason=why THEN
    RETURN vault.custody_result(a,c,e,t,op,200,to_jsonb(r));
   END IF;
   RETURN vault.custody_result(a,c,e,t,op,409,NULL);
  END IF;
  IF s.custodian_id<>a THEN RETURN vault.custody_result(a,c,e,t,op,404,NULL); END IF;
  IF recipient IS NULL OR recipient=a THEN RETURN vault.custody_result(a,c,e,t,op,400,NULL); END IF;
  IF NOT vault.custody_eligible(c,recipient,false) THEN RETURN vault.custody_result(a,c,e,t,op,404,NULL); END IF;
  IF s.version<>v OR EXISTS(SELECT 1 FROM vault.custody_transfer WHERE evidence_id=e AND state='PENDING') THEN
   RETURN vault.custody_result(a,c,e,t,op,409,NULL);
  END IF;
  now_at=clock_timestamp();
  INSERT INTO vault.custody_transfer VALUES(t,e,a,recipient,v,why,now_at+interval '24 hours','PENDING') ON CONFLICT(id) DO NOTHING RETURNING * INTO r;
  IF NOT FOUND THEN RETURN vault.custody_result(a,c,e,t,op,409,NULL); END IF;
  next_state='REQUESTED'; target=s.custodian_id;
 ELSE
  IF r.id IS NULL OR r.evidence_id<>e THEN RETURN vault.custody_result(a,c,e,t,op,404,NULL); END IF;
  IF (op IN ('ACCEPT','REJECT') AND a<>r.recipient_id) OR (op='CANCEL' AND a<>r.requester_id) THEN
   RETURN vault.custody_result(a,c,e,t,op,404,NULL);
  END IF;
  next_state=CASE op WHEN 'ACCEPT' THEN 'ACCEPTED' WHEN 'REJECT' THEN 'REJECTED' WHEN 'CANCEL' THEN 'CANCELLED' ELSE 'EXPIRED' END;
  IF r.state=next_state THEN
   -- Expiry can be retried only by its recorded actor, like every other resolution.
   IF EXISTS(SELECT 1 FROM vault.custody_event WHERE transfer_id=t AND action='TRANSFER_'||next_state AND actor_id=a AND reason=why) THEN
    RETURN vault.custody_result(a,c,e,t,op,200,to_jsonb(r));
   END IF;
   RETURN vault.custody_result(a,c,e,t,op,409,NULL);
  END IF;
  IF r.state<>'PENDING' OR s.version<>v OR s.custodian_id<>r.requester_id THEN
   RETURN vault.custody_result(a,c,e,t,op,409,NULL);
  END IF;
  IF op='ACCEPT' AND NOT vault.custody_eligible(c,r.requester_id,false) THEN
   RETURN vault.custody_result(a,c,e,t,op,404,NULL);
  END IF;
  -- The requester policy check may wait on revocation/maintenance locks. Sample
  -- wall-clock time only after all policy locks, preserving evidence -> actor -> requester order.
  now_at=clock_timestamp();
  IF (op='EXPIRE' AND now_at<r.expires_at) OR (op<>'EXPIRE' AND now_at>=r.expires_at) THEN
   RETURN vault.custody_result(a,c,e,t,op,409,NULL);
  END IF;
  target=CASE WHEN op='ACCEPT' THEN r.recipient_id ELSE s.custodian_id END;
  UPDATE vault.custody_transfer SET state=next_state WHERE id=t RETURNING * INTO r;
 END IF;
 UPDATE vault.custody_state SET custodian_id=target,version=version+1 WHERE evidence_id=e;
 INSERT INTO vault.custody_event VALUES(gen_random_uuid(),e,s.version+1,'TRANSFER_'||next_state,a,s.custodian_id,r.recipient_id,target,t,gen_random_uuid(),why,clock_timestamp());
 RETURN vault.custody_result(a,c,e,t,op,200,to_jsonb(r));
END $$;
REVOKE ALL ON FUNCTION vault.custody_result(uuid,uuid,uuid,uuid,text,integer,jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION vault.custody_eligible(uuid,uuid,boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION vault.custody_operation(uuid,uuid,uuid,text,uuid,uuid,bigint,text,bigint) FROM PUBLIC;
DO $$
DECLARE runtime_role text; matched integer:=0;
BEGIN
 FOR runtime_role IN SELECT DISTINCT r.rolname FROM pg_namespace n
 CROSS JOIN LATERAL aclexplode(n.nspacl) a JOIN pg_roles r ON r.oid=a.grantee
 WHERE n.nspname='vault' AND a.privilege_type='USAGE' AND a.grantee<>n.nspowner
 AND NOT r.rolsuper AND r.rolcanlogin AND NOT has_schema_privilege(r.oid,n.oid,'CREATE') LOOP
  matched:=matched+1;
  EXECUTE format('GRANT SELECT ON vault.custody_state,vault.custody_transfer,vault.custody_event,vault.custody_audit TO %I',runtime_role);
  EXECUTE format('GRANT EXECUTE ON FUNCTION vault.custody_operation(uuid,uuid,uuid,text,uuid,uuid,bigint,text,bigint) TO %I',runtime_role);
 END LOOP;
 IF matched<>1 THEN RAISE EXCEPTION 'Expected exactly one runtime role'; END IF;
END $$;
