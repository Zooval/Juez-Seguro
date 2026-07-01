-- Migración 0005 — Identidad cifrada para la revelación por umbral (SEC-19 / RF-19,
-- FPR_ANO.2 «anonimato reversible bajo autorización»).
--
-- Añade la columna que conserva la identidad del juez CIFRADA hacia la clave de
-- umbral de auditoría (forma en alambre C1||nonce||AEAD del módulo de
-- desanonimización). NO es texto plano ni un identificador: es un criptograma que
-- solo el quórum k-de-n de auditores puede abrir mediante la ceremonia de
-- revelación; ninguna parte del backend posee clave para descifrarlo. Se guarda
-- para que esa revelación autorizada sea posible; la referencia que se muestra al
-- auditor común es el pseudónimo verificable (columna `pseudonimo`), nunca esto.
--
-- Es opcional (NULL cuando el emisor no adjunta la identidad cifrada, p. ej. el
-- camino vivo actual mientras SEC-15 no está cableado en el cliente).
--
-- ALTER TABLE es DDL del dueño y no lo bloquean los triggers append-only de
-- SEC-21 (que solo rechazan UPDATE/DELETE/TRUNCATE de filas). Las filas previas
-- quedan con NULL. El GRANT SELECT/INSERT de la tabla ya cubre la columna nueva.

\set ON_ERROR_STOP on
SET search_path TO auditoria;

ALTER TABLE eventos
  ADD COLUMN IF NOT EXISTS cifrado_identidad BYTEA;
