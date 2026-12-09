\set ON_ERROR_STOP on
\getenv expected_db EXPECTED_DATABASE_NAME
\getenv legacy_app_user LEGACY_APP_DB_USER
\getenv migration_user MIGRATION_DB_USER
\getenv admin_user POSTGRES_ADMIN_USER

SELECT 1 / CASE WHEN current_database() = :'expected_db' THEN 1 ELSE 0 END;
SELECT format('REASSIGN OWNED BY %I TO %I', :'legacy_app_user', :'migration_user') \gexec
SELECT format('ALTER SCHEMA public OWNER TO %I', :'migration_user') \gexec
SELECT format('ALTER DATABASE %I OWNER TO %I', current_database(), :'admin_user') \gexec
