-- Tarea 0.4 — Inicialización de la base de FALLOS (instancia aislada).
--
-- Alcance de infraestructura únicamente: extensiones, esquema y un rol de
-- aplicación con privilegios mínimos. El DDL del ledger encadenado (SEC-12,
-- SEC-24) y las políticas RLS por fila pertenecen a las migraciones del dominio
-- de persistencia (Jonathan), no a este script.

\set ON_ERROR_STOP on

-- Soporte de cifrado a nivel de columna (apoyo a SEC-25 en desarrollo).
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS fallos;

-- Rol de aplicación: el microservicio se conecta con este rol, nunca con el
-- superusuario, y sus credenciales no se comparten con la base de auditoría
-- (regla §2). La contraseña se toma de la variable de entorno PG_APP_PASSWORD
-- para no incrustar secretos en el script.
\getenv app_pwd PG_APP_PASSWORD

SELECT format('CREATE ROLE fallos_app LOGIN PASSWORD %L', :'app_pwd')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fallos_app')
\gexec

GRANT USAGE ON SCHEMA fallos TO fallos_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA fallos
  GRANT SELECT, INSERT ON TABLES TO fallos_app;

-- Activa la seguridad a nivel de fila por defecto para este rol; las políticas
-- concretas se definen junto al DDL de las tablas (SEC-12).
ALTER ROLE fallos_app SET row_security = on;
