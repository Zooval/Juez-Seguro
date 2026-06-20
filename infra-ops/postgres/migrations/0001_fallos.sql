-- Migración 0001 — Tabla de fallos anónimos (SEC-12 / RF-12, FPR_ANO.1).
--
-- La anonimidad del juez emisor es ESTRUCTURAL: esta tabla no tiene ninguna
-- columna capaz de contener el nombre, la cédula, el usuario ni un identificador
-- del juez. Solo almacena el documento (cifrado en el cliente), su prueba
-- criptográfica de firma de grupo y el hash de integridad. Ni un administrador
-- con acceso directo al almacenamiento puede conocer al emisor a partir de estos
-- datos; una consulta pública solo expone documento + prueba.

\set ON_ERROR_STOP on
SET search_path TO fallos;

CREATE TABLE IF NOT EXISTS fallos (
    id                 TEXT        PRIMARY KEY,                 -- UUIDv7 (no identifica al juez)
    documento_cifrado  BYTEA       NOT NULL,                    -- cifrado en el cliente
    prueba_firma_grupo BYTEA       NOT NULL,                    -- prueba de origen sin revelar al individuo
    hash_documento     BYTEA       NOT NULL,                    -- SHA-256 del documento (integridad)
    creado_en          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT documento_no_vacio    CHECK (octet_length(documento_cifrado) > 0),
    CONSTRAINT prueba_no_vacia       CHECK (octet_length(prueba_firma_grupo) > 0),
    CONSTRAINT hash_documento_sha256 CHECK (octet_length(hash_documento) = 32)
);

-- El rol de aplicación solo lee e inserta (append-only). La inmutabilidad fuerte
-- por triggers (SEC-21), el encadenamiento de hashes (SEC-24) y el cifrado en
-- reposo (SEC-25) llegan en sus respectivas migraciones.
GRANT SELECT, INSERT ON fallos.fallos TO fallos_app;
