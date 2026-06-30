-- Migración 0003 — Registro de auditoría aislado (SEC-18 / RF-18, FAU_GEN.1).
--
-- Cada fallo validado genera un evento en esta base, FÍSICAMENTE AISLADA de la
-- base de fallos (instancia, subred, certificados y credenciales distintos;
-- regla §2). El evento contiene la marca de tiempo, el hash del documento y el
-- resultado de la validación, junto a una referencia PSEUDÓNIMA del emisor —
-- NUNCA su identidad real, cédula ni usuario (SEC-18). La estructura misma impide
-- almacenar identidad: no existe ninguna columna capaz de contenerla.
--
-- El rol de aplicación solo agrega (append-only). La inmutabilidad fuerte por
-- triggers que rechazan UPDATE/DELETE con alerta inmediata (SEC-21) y la
-- verificación periódica de integridad (SEC-22) llegan en sus propias
-- migraciones; aquí se establece el refuerzo a nivel de privilegios.

\set ON_ERROR_STOP on
SET search_path TO auditoria;

CREATE TABLE IF NOT EXISTS eventos (
    referencia     TEXT        PRIMARY KEY,            -- UUIDv7 del fallo (no identifica al juez)
    ocurrido_en    TIMESTAMPTZ NOT NULL,              -- sello inmutable del evento (SEC-23)
    hash_documento BYTEA       NOT NULL,              -- SHA-256 del documento (SEC-18/22)
    resultado      TEXT        NOT NULL,              -- ACEPTADA | RECHAZADA
    pseudonimo     TEXT        NOT NULL,              -- referencia pseudónima verificable (SEC-19), nunca identidad real
    registrado_en  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT hash_documento_sha256 CHECK (octet_length(hash_documento) = 32),
    CONSTRAINT resultado_valido      CHECK (resultado IN ('ACEPTADA', 'RECHAZADA')),
    CONSTRAINT pseudonimo_no_vacio   CHECK (length(pseudonimo) > 0)
);

-- Índice para la consulta por fecha del auditor (SEC-20) y el recorrido del job
-- de verificación de integridad (SEC-22).
CREATE INDEX IF NOT EXISTS eventos_ocurrido_en_idx ON eventos (ocurrido_en);

-- Append-only a nivel de privilegios: el rol de aplicación inserta y consulta,
-- nunca actualiza ni borra (refuerzo del invariante de inmutabilidad de SEC-21).
GRANT SELECT, INSERT ON auditoria.eventos TO auditoria_app;
