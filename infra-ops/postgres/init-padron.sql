-- Inicialización de la base del PADRÓN (instancia aislada de identidad).
--
-- Tercera zona de datos del sistema: identidades, roles y expedientes viven
-- separados tanto de la base de FALLOS (que es anónima por diseño: un DBA de
-- fallos no puede correlacionar sentencias con personas, SEC-12) como de la de
-- AUDITORÍA (SEC-18). Credenciales y certificados propios (regla §2: ningún
-- usuario ni contraseña compartidos entre zonas).
--
-- Alcance de infraestructura: extensiones, esquema y rol de aplicación de
-- mínimo privilegio. El DDL de las tablas llega por la migración montada a
-- continuación en docker-entrypoint-initdb.d.

\set ON_ERROR_STOP on

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS padron;

\getenv app_pwd PG_APP_PASSWORD

SELECT format('CREATE ROLE padron_app LOGIN PASSWORD %L', :'app_pwd')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'padron_app')
\gexec

GRANT USAGE ON SCHEMA padron TO padron_app;

-- El gateway administra cuentas/roles/expedientes: lee, inserta y actualiza
-- (upsert de roles, cambio de estado de causas). NUNCA borra: las bajas se
-- modelan como cambios de estado auditables, no como DELETE.
ALTER DEFAULT PRIVILEGES IN SCHEMA padron
  GRANT SELECT, INSERT, UPDATE ON TABLES TO padron_app;

ALTER ROLE padron_app SET row_security = on;
