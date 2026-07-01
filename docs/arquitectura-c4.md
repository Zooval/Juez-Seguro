# Arquitectura — Modelo C4 (con componentes de seguridad)

Notación **C4** (Context + Container) en Mermaid. Cubre el entregable "diagrama de
arquitectura que incluya componentes de seguridad (UML o C4)". Marca lo
**implementado** vs. **(planeado)** / **(provisional)** para honestidad técnica.

---

## C4 Nivel 1 — Contexto del sistema

```mermaid
C4Context
    title El Juez Seguro — Diagrama de Contexto (C4-L1)

    Person(magistrado, "Magistrado / Juez", "Redacta, firma y emite fallos judiciales")
    Person(auditor, "Auditor / Público", "Consulta y verifica fallos (solo información pública)")

    System(juez, "El Juez Seguro", "Sistema judicial zero-trust: fallos anónimos pero auditables mediante firma de grupo y ledger inmutable")

    System_Ext(ots, "OpenTimestamps / Trillian", "Notarización e inmutabilidad externa (planeado)")

    Rel(magistrado, juez, "Firma y emite fallos", "App escritorio Tauri · mTLS")
    Rel(auditor, juez, "Consulta / verifica", "Portal web · HTTPS")
    Rel(juez, ots, "Sella el ledger", "(planeado)")
```

## C4 Nivel 2 — Contenedores

```mermaid
C4Container
    title El Juez Seguro — Diagrama de Contenedores (C4-L2)

    Person(magistrado, "Magistrado", "Firma fallos")
    Person(auditor, "Auditor / Público", "Consulta y verifica")

    Container_Boundary(disp, "Dispositivo del magistrado (confiable)") {
        Container(cliente, "Cliente Magistrado", "Tauri v2 · Rust · TypeScript", "Firma local FROST-ed25519 · Outbox SQLCipher · Jitter · Saneamiento de metadatos · Purga de memoria")
    }

    System_Boundary(nube, "Backend desplegado (no confiable)") {
        Container(gateway, "API Gateway", "Go", "Identificación · Sesión HMAC · RBAC · Anti-replay · Scrubbing de metadatos de red · Gobernanza multifirma")
        Container(validador, "MS Validador", "Go", "Verifica firma de grupo (Ed25519) e integridad SHA-256 · Rechaza firmantes suspendidos")
        Container(persistencia, "MS Persistencia", "Go", "Ledger encadenado por hash (append-only) · Verificación periódica de integridad")
        Container(auditoria, "MS Auditoría", "Go", "Registro de auditoría aislado · Pseudónimos verificables · Identidad cifrada k-de-n")
        Container(portal, "Portal Web", "nginx · Vite/TS", "Consulta pública · Verificación Ed25519 en el navegador")
        ContainerQueue(nats, "NATS JetStream", "NATS", "Mensajería asíncrona · mTLS")
        ContainerDb(pgf, "BD Fallos", "PostgreSQL 18", "Ledger inmutable")
        ContainerDb(pga, "BD Auditoría", "PostgreSQL 18", "Eventos de auditoría (aislada; triggers append-only)")
    }

    Rel(magistrado, cliente, "Usa")
    Rel(cliente, gateway, "POST /identificacion, /fallos", "HTTP · mTLS (Traefik planeado)")
    Rel(gateway, nats, "Publica fallos.entrada", "mTLS")
    Rel(nats, validador, "Consume fallos.entrada", "mTLS")
    Rel(validador, nats, "Publica fallos.validados", "mTLS")
    Rel(nats, persistencia, "Consume fallos.validados", "mTLS")
    Rel(nats, auditoria, "Consume fallos.validados (consumidor durable propio)", "mTLS")
    Rel(persistencia, pgf, "Inserta fallo en el ledger", "TLS")
    Rel(auditoria, pga, "Inserta evento de auditoría", "TLS")
    Rel(auditor, portal, "Consulta / verifica", "HTTPS")
    Rel(portal, persistencia, "Lee fallos (público, CORS)", "HTTP")
```

---

## Anexo — Componentes de seguridad por contenedor

| Contenedor | Componentes de seguridad | SEC / Estado |
|---|---|---|
| Cliente Tauri | Generación local de claves; entropía OsRng verificada; purga de memoria (zeroize); firma FROST-ed25519; **outbox SQLCipher** (cifrado en reposo) + clave en Credential Manager; **saneamiento de metadatos**; **jitter**; gating de acciones críticas por sesión | SEC-03/08/09/11/14/27/29 — implementado |
| API Gateway | Identificación anti-enumeración; credencial de sesión HMAC con nonce de un solo uso; lockout por intentos; RBAC con separación de funciones; **scrubbing de metadatos de red**; consulta de logs solo rol auditor; **gobernanza multifirma m-de-n de cambios críticos** | SEC-01/02/04/05/20/26/30 — implementado |
| MS Validador | Verificación de firma de grupo (Ed25519 RFC 8032); integridad SHA-256; ventana anti-replay 10 min; **rechazo de firmante suspendido**; acceso a expedientes denegado por defecto | SEC-07/10/13/16/17 — implementado; **umbral k-de-n real (SEC-15/DKG) implementado** (el validador no cambia: FROST(Ed25519)=Ed25519) |
| MS Persistencia | Ledger encadenado por hash (append-only); anonimato estructural (sin columnas de identidad); sello temporal UUIDv7 inmutable; **verificación periódica de integridad** (hash recalculado vs. original + alerta) | SEC-12/23/24/22 — implementado |
| MS Auditoría | **Registro de auditoría aislado** (BD propia, credenciales distintas); **referencia pseudónima verificable** anclada a C1 de la revelación k-de-n; identidad cifrada conservada (solo el quórum de auditores puede abrirla); idempotencia por redentrega | SEC-18/19 — implementado |
| NATS | mTLS mutuo; consumidores durables independientes (persistencia y auditoría) | SEC-28 |
| PostgreSQL (x2) | Aislamiento físico (redes/credenciales distintas); TLS con certificado de cliente; roles de mínimo privilegio (SELECT/INSERT); **triggers que rechazan UPDATE/DELETE/TRUNCATE incluso a un superusuario + alerta inmediata** | SEC-21/25 — implementado |
| Portal Web | Verificación de la firma de grupo **en el navegador** (`@noble/ed25519`) contra la clave pública del tribunal; solo datos públicos (sin identidad) | SEC-16 (verificación pública) — implementado |

## Notas de honestidad (estado real)
- **mTLS cliente↔backend:** hoy el gateway expone HTTP plano; mTLS efectivo requiere **Traefik** (planeado). El mTLS interno (NATS, PostgreSQL) sí es efectivo.
- **Firma de grupo umbral (SEC-15/DKG):** **implementada** (k-de-n real) y validada con vectores Rust→Go. La ceremonia se ejecuta con `crates/ceremonia-dkg` y la clave de grupo resultante es el `TRIBUNAL_CLAVE_PUBLICA` que verifican validador y persistencia. **Límite:** la app de escritorio aún firma con una clave única; la firma umbral no está en el camino vivo del cliente.
- **Cifrado del documento (AES-256):** existe `internal/cifrado` pero **no cableado**; el documento viaja y se publica en claro (el outbox local sí cifra en reposo).
- **Identificación:** por identificador institucional (allowlist de dominios), sin contraseña/MFA — la autenticación fuerte es fase futura.
- **Anti-replay:** ventana de 10 min implementada; **KV de NATS con TTL** pendiente.
- **Almacenes del gateway** (padrón/roles/expedientes): en memoria, sembrados al arrancar; fallos y auditoría sí persisten en PostgreSQL.
- **Notarización Trillian/OpenTimestamps:** planeada (el anclaje externo del ledger no está implementado).
- `cmd/ms-ingesta`: stub vacío — la ingesta la absorbió el camino gateway→NATS (decisión de simplificación; el directorio se conserva por el reparto documental de dominios).
