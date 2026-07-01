-- Migración 0004 — Inmutabilidad fuerte del registro de auditoría (SEC-21 / RF-21,
-- FAU_STG.4 «prevención de pérdida de datos de auditoría»).
--
-- SEC-18 ya impide al ROL DE APLICACIÓN modificar o borrar (no tiene los
-- privilegios UPDATE/DELETE). SEC-21 sube el listón: rechaza a NIVEL DE BASE DE
-- DATOS cualquier UPDATE, DELETE o TRUNCATE sobre auditoria.eventos aunque lo
-- intente el DUEÑO de la tabla o un SUPERUSUARIO —el modelo de amenaza de un DBA
-- comprometido (regla §2, SEC-25)—, porque un trigger BEFORE se ejecuta para
-- todos los roles, no solo para el de aplicación.
--
-- Antes de abortar, emite una ALERTA INMEDIATA con RAISE WARNING: el mensaje
-- llega al log del servidor y al cliente en el acto y NO se revierte con la
-- transacción abortada (es un mensaje, no una fila), de modo que un colector de
-- logs / SIEM lo detecta al instante. El microservicio, además, registra esa
-- alerta si la recibe por su propia conexión (ver cmd/ms-auditoria/main.go).
--
-- Riesgo residual consciente: un superusuario podría ALTER TABLE ... DISABLE
-- TRIGGER o fijar session_replication_role = replica para saltarse el trigger.
-- Bloquear esas operaciones de gobernanza con aprobación multifirma es alcance de
-- SEC-30, no de este criterio.

\set ON_ERROR_STOP on
SET search_path TO auditoria;

-- Función de trigger: alerta y rechaza. Sirve tanto a nivel de fila (UPDATE/
-- DELETE) como de sentencia (TRUNCATE); solo usa TG_OP y current_user, nunca
-- NEW/OLD, por lo que es válida en ambos casos.
CREATE OR REPLACE FUNCTION auditoria.rechazar_modificacion()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE WARNING 'SEC-21 ALERTA: intento de % sobre auditoria.eventos por el rol "%" a las %',
        TG_OP, current_user, clock_timestamp();
    RAISE EXCEPTION 'SEC-21: el registro de auditoria es inmutable; la operacion % esta prohibida', TG_OP
        USING ERRCODE = '45000';
END;
$$;

DROP TRIGGER IF EXISTS eventos_no_modificar ON auditoria.eventos;
CREATE TRIGGER eventos_no_modificar
    BEFORE UPDATE OR DELETE ON auditoria.eventos
    FOR EACH ROW EXECUTE FUNCTION auditoria.rechazar_modificacion();

DROP TRIGGER IF EXISTS eventos_no_truncar ON auditoria.eventos;
CREATE TRIGGER eventos_no_truncar
    BEFORE TRUNCATE ON auditoria.eventos
    FOR EACH STATEMENT EXECUTE FUNCTION auditoria.rechazar_modificacion();
