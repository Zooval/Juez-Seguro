# El Juez Seguro

Sistema judicial cloud-native **zero-trust**: los fallos judiciales se emiten de
forma **anónima pero legalmente auditable** mediante firmas de grupo con
criptografía de umbral (FROST/Ed25519, k-de-n). El modelo de amenaza asume red
pública, DBAs y servidores cloud comprometidos.

Proyecto de la asignatura **Desarrollo de Software Seguro** (EPN, 2026-A).
Equipo **Lynx Core**: Emilio (cliente seguro), Carlos (tránsito/gateway), Joel
(core criptográfico), Jonathan (persistencia/inmutabilidad).

## Qué hace

1. El **juez** redacta y firma una sentencia en el cliente de escritorio
   (Tauri/Rust): saneamiento de metadatos, outbox cifrado (SQLCipher),
   transmisión con jitter.
2. El **gateway** (Go) autentica la sesión, aplica RBAC y depura metadatos de
   red; encola el fallo firmado en **NATS JetStream** (mTLS).
3. El **validador** verifica la firma de grupo (Ed25519 RFC 8032) y la
   integridad; el **servicio de persistencia** lo escribe en un **ledger
   encadenado por hash** (PostgreSQL, append-only) sin ninguna identidad del
   emisor.
4. El **servicio de auditoría** genera un registro aislado (segunda PostgreSQL,
   credenciales propias) con referencia pseudónima: inmutable por triggers y
   verificado periódicamente.
5. El **portal público** (web) lista los fallos y **verifica la firma Ed25519
   en el navegador**.

## Documentación

| Documento | Contenido |
|---|---|
| [docs/arquitectura-c4.md](docs/arquitectura-c4.md) | Diagramas C4 (contexto y contenedores) con los componentes de seguridad y el estado real de cada uno |
| [docs/EJECUCION.md](docs/EJECUCION.md) | Guía paso a paso para correr el cliente, el backend en contenedores y el flujo e2e |
| [docs/mejoras-rubrica.md](docs/mejoras-rubrica.md) | Plan de cierre frente a la rúbrica del curso |

## Requisitos de seguridad (30/30 implementados)

Los 30 criterios SEC del enunciado están implementados y probados. Mapa por dominio:

| Dominio (estudiante) | Criterios | Dónde |
|---|---|---|
| Cliente seguro — Emilio | SEC-03, 08, 09, 11, 14, 27, 29 | `cliente-magistrado/` (crates `seguridad`, `outbox-sqlcipher`, `src-tauri`) |
| Tránsito y gateway — Carlos | SEC-01, 02, 04, 05, 20, 26, 28 | `cmd/gateway`, `internal/{acceso,sesion,identidad,transito,auditoria,mensajeria}` |
| Core criptográfico — Joel | SEC-06, 07, 10, 13, 15, 16, 17 | `cmd/ms-validador`, `internal/{crypto,expedientes,suspension}`, crates `seguridad::{dkg,firma_umbral,desanonimizacion}` |
| Persistencia e inmutabilidad — Jonathan | SEC-12, 18, 19, 21, 22, 23, 24, 25, 30 | `cmd/{ms-persistencia,ms-auditoria}`, `internal/{persistencia,domain,gobernanza}`, `infra-ops/postgres/migrations/` |

Cada criterio está citado en el código (`grep -rn "SEC-NN"`) junto a sus pruebas.

## Estructura

```
cmd/gateway            Frontera HTTP: identificación, sesión HMAC, RBAC, scrubbing, gobernanza multifirma
cmd/ms-validador       Verificación de firma de grupo e integridad; rechazo de firmantes suspendidos
cmd/ms-persistencia    Ledger de fallos encadenado por hash + verificación periódica de integridad
cmd/ms-auditoria       Registro de auditoría aislado (BD propia), pseudónimos verificables
cmd/firmar             Herramienta de desarrollo: genera claves y sobres firmados
cliente-magistrado/    App de escritorio del juez (Tauri v2 + Rust + TS) y crates de seguridad
portal-consulta/       Portal público (Vite + TS): verificación Ed25519 en el navegador
internal/              Dominios puros y adaptadores compartidos (regla: lógica separada de red)
infra-ops/             docker-compose, migraciones SQL, pipeline CI, agente self-hosted
```

## Cómo correr

Guía completa en [docs/EJECUCION.md](docs/EJECUCION.md). Resumen del backend:

```bash
cd infra-ops
cp .env.example .env          # ajustar contraseñas/claves
docker compose up -d --build  # NATS + 2 PostgreSQL + gateway + validador + persistencia + auditoría + portal
```

## Stack

Tauri v2 + Rust (`frost-ed25519`, `rusqlite`+SQLCipher) · Go 1.26 (stdlib
`crypto/ed25519`) · NATS JetStream (mTLS) · PostgreSQL 18 ×2 (aisladas, TLS,
triggers append-only) · Docker (distroless) · Azure DevOps (CI con Gitleaks,
GoSec, cargo-audit, tsc).

## Estado y límites conocidos (honestidad técnica)

- La **firma de umbral k-de-n (SEC-15)** está implementada y validada con
  vectores reales Rust→Go; la app de escritorio aún firma con una clave única y
  la ceremonia DKG se ejecuta con la herramienta `ceremonia-dkg` (no está en el
  camino vivo del cliente).
- El **documento del fallo viaja en claro** (el cifrado e2e `internal/cifrado`
  existe sin cablear); el outbox local sí cifra en reposo.
- La **identificación** es por identificador institucional sin MFA (la
  autenticación fuerte es fase futura), y el mTLS cliente↔gateway efectivo
  depende de un proxy TLS en producción.
- Padrón/roles/expedientes del gateway viven **en memoria** (se siembran al
  arrancar); los fallos y la auditoría sí persisten en PostgreSQL.
