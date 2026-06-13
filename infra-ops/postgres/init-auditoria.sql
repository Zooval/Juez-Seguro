-- Tarea 0.4 — Inicialización de la base de AUDITORIA (instancia aislada).
--
-- Alcance de infraestructura únicamente: extensiones, esquema y un rol de
-- aplicación con privilegios mínimos. Los triggers append-only que rechazan
-- UPDATE/DELETE (SEC-21), el encadenamiento de hashes (SEC-24) y la
-- verificación de integridad (SEC-22) pertenecen a las migraciones del dominio
-- de persistencia (Jonathan), no a este script.

\set ON_ERROR_STOP on

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS auditoria;

-- Rol de aplicación con credenciales propias, distintas de las de la base de
-- fallos (regla §2: ningún usuario ni contraseña compartidos).
\getenv app_pwd PG_APP_PASSWORD

SELECT format('CREATE ROLE auditoria_app LOGIN PASSWORD %L', :'app_pwd')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auditoria_app')
\gexec

GRANT USAGE ON SCHEMA auditoria TO auditoria_app;

-- El microservicio de auditoría solo agrega registros; nunca actualiza ni
-- borra. Por eso el rol de aplicación recibe SELECT e INSERT, pero no UPDATE
-- ni DELETE (refuerzo a nivel de privilegios del invariante append-only de
-- SEC-21).
ALTER DEFAULT PRIVILEGES IN SCHEMA auditoria
  GRANT SELECT, INSERT ON TABLES TO auditoria_app;

ALTER ROLE auditoria_app SET row_security = on;
