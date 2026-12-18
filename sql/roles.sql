\set ON_ERROR_STOP on
\getenv manager NETAUDIT_ADMIN
\getenv manager_password NETAUDIT_ADMIN_PASSWORD
\getenv app NETAUDIT_APP_ROLE
\getenv app_password NETAUDIT_APP_PASSWORD
\getenv reader NETAUDIT_READER
\getenv reader_password NETAUDIT_READER_PASSWORD

BEGIN;

SELECT (:'manager' <> '' AND :'app' <> '' AND :'reader' <> ''
        AND :'manager_password' <> '' AND :'app_password' <> '' AND :'reader_password' <> ''
        AND :'manager' <> :'app' AND :'manager' <> :'reader' AND :'app' <> :'reader'
        AND :'manager' <> current_user AND :'app' <> current_user AND :'reader' <> current_user
        AND NOT EXISTS (
            SELECT 1 FROM pg_roles r
            WHERE r.rolname IN (:'manager', :'app', :'reader')
              AND (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls
                   OR EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid))
        )) AS roles_valid
\gset
\if :roles_valid
\else
    DO $$ BEGIN RAISE EXCEPTION 'Проверь имена, пароли и права ролей NetAudit в .env'; END $$;
\endif

SELECT format('CREATE ROLE %I LOGIN', wanted.name)
FROM (VALUES (:'manager'), (:'app'), (:'reader')) AS wanted(name)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = wanted.name)
\gexec

ALTER ROLE :"manager" LOGIN PASSWORD :'manager_password';
ALTER ROLE :"app" LOGIN PASSWORD :'app_password';
ALTER ROLE :"reader" LOGIN PASSWORD :'reader_password';

SELECT current_database() AS database_name
\gset
ALTER DATABASE :"database_name" OWNER TO :"manager";
ALTER SCHEMA public OWNER TO :"manager";
ALTER TABLE public.users OWNER TO :"manager";
ALTER TABLE public.devices OWNER TO :"manager";
ALTER TABLE public.protocols OWNER TO :"manager";
ALTER TABLE public.rules OWNER TO :"manager";
ALTER TABLE public.audit_records OWNER TO :"manager";

REVOKE CREATE ON SCHEMA public FROM PUBLIC, :"app", :"reader";
REVOKE CREATE ON DATABASE :"database_name" FROM PUBLIC, :"app", :"reader";
REVOKE ALL ON public.users, public.devices, public.protocols, public.rules, public.audit_records
    FROM PUBLIC, :"app", :"reader";

REVOKE ALL ON SEQUENCE public.users_id_seq, public.devices_id_seq, public.audit_records_id_seq FROM PUBLIC, :"app", :"reader";

GRANT CONNECT ON DATABASE :"database_name" TO :"app", :"reader";
GRANT USAGE ON SCHEMA public TO :"app", :"reader";
GRANT SELECT, INSERT ON public.users, public.devices, public.audit_records TO :"app";
GRANT UPDATE (name) ON public.devices TO :"app";
GRANT UPDATE ON public.audit_records TO :"app";
GRANT USAGE ON SEQUENCE public.users_id_seq, public.devices_id_seq, public.audit_records_id_seq TO :"app";
GRANT SELECT ON public.devices, public.protocols, public.rules, public.audit_records TO :"reader";
GRANT SELECT ON public.protocols, public.rules TO :"app";

COMMIT;
