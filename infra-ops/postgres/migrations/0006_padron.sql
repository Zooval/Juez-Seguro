-- Migración 0006 — Padrón persistente: cuentas, roles y expedientes (RF-01/02,
-- SEC-06). Sustituye los almacenes en memoria del gateway: el provisioning de
-- cuentas, la asignación de roles y las causas SOBREVIVEN a los reinicios.
--
-- La identidad del juez vive AQUÍ (zona de identidad) y nunca en la base de
-- fallos (anónima, SEC-12); la relación juez↔causa es necesaria para asignar y
-- autorizar (SEC-06), pero la sentencia publicada jamás la referencia.

\set ON_ERROR_STOP on
SET search_path TO padron;

-- Identidades registradas (el Padrón que consulta /identificacion y OIDC).
CREATE TABLE IF NOT EXISTS cuentas (
    identificador TEXT        PRIMARY KEY,
    creado_en     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT identificador_no_vacio CHECK (length(identificador) > 0)
);

-- Rol vigente por sujeto (RF-01). El historial de cambios queda en la
-- auditoría (GestorRoles registra cada cambio); aquí solo el estado actual.
CREATE TABLE IF NOT EXISTS roles (
    identificador  TEXT        PRIMARY KEY,
    rol            TEXT        NOT NULL,
    actualizado_en TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT rol_no_vacio CHECK (length(rol) > 0)
);

-- Habilitación de nivel de los jueces (candidatos del sorteo y SEC-06).
-- 0=público, 1=reservado, 2=secreto.
CREATE TABLE IF NOT EXISTS jueces (
    identificador TEXT PRIMARY KEY,
    nivel         INT  NOT NULL CHECK (nivel BETWEEN 0 AND 2)
);

-- Causas penales con su asignación y nivel requerido (SEC-06).
CREATE TABLE IF NOT EXISTS expedientes (
    id            TEXT        PRIMARY KEY,
    numero        TEXT        NOT NULL,
    tipo          TEXT        NOT NULL,
    delito        TEXT        NOT NULL DEFAULT '',
    fiscalia      TEXT        NOT NULL DEFAULT '',
    procesado     TEXT        NOT NULL DEFAULT '',
    defensor      TEXT        NOT NULL DEFAULT '',
    victima       TEXT        NOT NULL DEFAULT '',
    acusacion     TEXT        NOT NULL DEFAULT '',
    hechos        TEXT        NOT NULL DEFAULT '',
    pruebas       JSONB       NOT NULL DEFAULT '[]',
    juez_asignado TEXT        NOT NULL,
    nivel         INT         NOT NULL CHECK (nivel BETWEEN 0 AND 2),
    estado        TEXT        NOT NULL,
    creado_en     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS expedientes_juez_idx ON expedientes (juez_asignado);

GRANT SELECT, INSERT, UPDATE ON padron.cuentas, padron.roles, padron.jueces, padron.expedientes TO padron_app;
