CREATE TABLE vault.user_identity (
    id uuid PRIMARY KEY,
    username varchar(100) NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9][a-z0-9._-]{2,99}$'),
    password_hash varchar(60) NOT NULL CHECK (password_hash ~ '^\$2[aby]\$12\$[./A-Za-z0-9]{53}$'),
    active boolean NOT NULL DEFAULT true,
    role varchar(20) NOT NULL CHECK (role IN ('ADMIN','INVESTIGATOR','ANALYST','AUDITOR')),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE vault.investigation_case (
    id uuid PRIMARY KEY,
    title varchar(200) NOT NULL CHECK (length(trim(title)) > 0),
    description varchar(4000) NOT NULL,
    responsible_investigator uuid NOT NULL REFERENCES vault.user_identity(id),
    created_by uuid NOT NULL REFERENCES vault.user_identity(id),
    created_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE vault.case_membership (
    case_id uuid NOT NULL REFERENCES vault.investigation_case(id),
    user_id uuid NOT NULL REFERENCES vault.user_identity(id),
    responsibility varchar(20) NOT NULL CHECK (responsibility IN ('MANAGER','INVESTIGATOR','ANALYST','AUDITOR')),
    active boolean NOT NULL DEFAULT true,
    assigned_by uuid NOT NULL REFERENCES vault.user_identity(id),
    assigned_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(case_id,user_id)
);
CREATE INDEX case_membership_user_idx ON vault.case_membership(user_id,case_id) WHERE active;
CREATE TABLE vault.security_event (
    id uuid PRIMARY KEY,
    actor_id uuid NOT NULL REFERENCES vault.user_identity(id),
    case_id uuid, -- Denial targets may identify cases that do not exist.
    action varchar(40) NOT NULL CHECK (action IN ('IDENTITY_PROVISIONED','CASE_CREATED','MEMBERSHIP_ASSIGNED','CASE_ACCESS_DENIED','CASE_CREATE_DENIED','MEMBERSHIP_DENIED')),
    target_user_id uuid NOT NULL REFERENCES vault.user_identity(id),
    recorded_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP
);
-- Bootstrap grants USAGE only to the designated runtime role. Preserve that
-- deployment-specific name without interpolating untrusted SQL placeholders.
DO $$
DECLARE runtime_role text;
DECLARE matched_roles integer := 0;
BEGIN
    FOR runtime_role IN
        SELECT DISTINCT r.rolname FROM pg_namespace n
        CROSS JOIN LATERAL aclexplode(n.nspacl) a
        JOIN pg_roles r ON r.oid=a.grantee
        WHERE n.nspname='vault' AND a.privilege_type='USAGE'
          AND a.grantee<>n.nspowner AND NOT r.rolsuper AND r.rolcanlogin
          AND NOT has_schema_privilege(r.oid,n.oid,'CREATE')
    LOOP
        matched_roles := matched_roles + 1;
        EXECUTE format('GRANT SELECT ON vault.user_identity TO %I',runtime_role);
        EXECUTE format('GRANT SELECT, INSERT ON vault.investigation_case, vault.case_membership TO %I',runtime_role);
        EXECUTE format('GRANT SELECT, INSERT ON vault.security_event TO %I',runtime_role);
    END LOOP;
    IF matched_roles <> 1 THEN
        RAISE EXCEPTION 'Expected exactly one USAGE-only login runtime role on schema vault';
    END IF;
END $$;
