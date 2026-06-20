-- Migración 0002 — Ledger inmutable de fallos (SEC-24 / RF-24, FAU_STG.2).
--
-- Convierte la tabla de fallos en una cadena de hashes a nivel de aplicación:
-- cada fallo es un bloque enlazado con el anterior mediante
--   hash_bloque = SHA256(hash_documento || prueba_firma_grupo || hash_anterior).
-- Alterar cualquier registro histórico cambia su hash y rompe la continuidad de
-- toda la cadena posterior, lo que la verificación del ledger detecta. Las
-- longitudes de los hashes (32 bytes) las garantiza la capa de aplicación.

\set ON_ERROR_STOP on
SET search_path TO fallos;

ALTER TABLE fallos
  ADD COLUMN IF NOT EXISTS posicion      BIGINT,
  ADD COLUMN IF NOT EXISTS hash_anterior BYTEA,
  ADD COLUMN IF NOT EXISTS hash_bloque   BYTEA;

-- La posición ordena la cadena y debe ser única (un solo bloque por posición).
CREATE UNIQUE INDEX IF NOT EXISTS fallos_posicion_uniq ON fallos (posicion);
