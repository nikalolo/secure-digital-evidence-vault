-- Executed by psql only when initializing a new local PostgreSQL volume.
-- psql identifier/literal quoting protects externally supplied values.
\getenv runtime_user DB_USERNAME
\getenv runtime_password DB_PASSWORD
\getenv migration_user DB_MIGRATION_USERNAME
\getenv migration_password DB_MIGRATION_PASSWORD
\getenv database_name POSTGRES_DB

CREATE ROLE :"migration_user" LOGIN PASSWORD :'migration_password'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE ROLE :"runtime_user" LOGIN PASSWORD :'runtime_password'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
REVOKE ALL ON DATABASE :"database_name" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"database_name" TO :"migration_user", :"runtime_user";
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA vault AUTHORIZATION :"migration_user";
GRANT USAGE ON SCHEMA vault TO :"runtime_user";
-- Future migrations grant only the specific privileges their tables require.
