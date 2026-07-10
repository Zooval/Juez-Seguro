-- Migración 0007 — Mensajería del despacho y auditoría consultable persistente.
--
-- Ambas tablas las crea el usuario PRIVILEGIADO del padrón (initdb), NO la
-- aplicación: `padron_app` no tiene privilegio de DDL (mínimo privilegio), solo
-- se le concede DML sobre estas tablas. Antes el gateway intentaba crearlas al
-- vuelo y fallaba con "permission denied for schema padron".

\set ON_ERROR_STOP on
SET search_path TO padron;

-- Hilo de mensajería POR CAUSA (secretaría ↔ despacho del juez). El cuerpo se
-- guarda CIFRADO en reposo (AES-256-GCM); el remitente es la FUNCIÓN, no la
-- identidad (reserva del ponente).
CREATE TABLE IF NOT EXISTS mensajes (
    id            BIGSERIAL   PRIMARY KEY,
    expediente_id TEXT        NOT NULL,
    remitente     TEXT        NOT NULL,
    cuerpo        BYTEA       NOT NULL,
    creado_en     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS mensajes_expediente ON mensajes (expediente_id, id);

-- Registro de auditoría CONSULTABLE del gateway (SEC-20). Persistente: el
-- historial que ve el auditor sobrevive a los reinicios. La bitácora inmutable
-- e independiente la mantiene ms-auditoria (otra base).
CREATE TABLE IF NOT EXISTS auditoria (
    id                BIGSERIAL   PRIMARY KEY,
    marca             TIMESTAMPTZ NOT NULL,
    tipo              TEXT        NOT NULL,
    sujeto            TEXT        NOT NULL,
    estado_validacion TEXT        NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS auditoria_marca ON auditoria (marca DESC);

-- La aplicación solo hace DML (nunca DDL). Las secuencias de los BIGSERIAL
-- requieren USAGE para poder insertar.
GRANT SELECT, INSERT ON padron.mensajes, padron.auditoria TO padron_app;
GRANT USAGE ON SEQUENCE padron.mensajes_id_seq, padron.auditoria_id_seq TO padron_app;
