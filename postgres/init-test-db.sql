\getenv app_user APP_DB_USER
\getenv app_password APP_DB_PASSWORD
\getenv test_db POSTGRES_TEST_DB

SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'app_user', :'app_password') \gexec
SELECT format('ALTER DATABASE %I OWNER TO %I', current_database(), :'app_user') \gexec
SELECT format('CREATE DATABASE %I OWNER %I', :'test_db', :'app_user') \gexec
