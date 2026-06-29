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
        Container(gateway, "API Gateway", "Go", "Identificación · Sesión HMAC · RBAC · Anti-replay · Scrubbing de metadatos de red")
        Container(validador, "MS Validador", "Go", "Verifica firma de grupo (Ed25519) e integridad SHA-256")
        Container(persistencia, "MS Persistencia", "Go", "Ledger encadenado por hash (append-only)")
        Container(portal, "Portal Web", "nginx · web", "Consulta y verificación pública con clave pública (planeado)")
        ContainerQueue(nats, "NATS JetStream", "NATS", "Mensajería asíncrona · mTLS")
        ContainerDb(pgf, "BD Fallos", "PostgreSQL 18 · RLS", "Ledger inmutable")
        ContainerDb(pga, "BD Auditoría", "PostgreSQL 18 · RLS", "Registros de auditoría (aislada)")
    }

    Rel(magistrado, cliente, "Usa")
    Rel(cliente, gateway, "POST /identificacion, /fallos", "HTTP · mTLS (Traefik planeado)")
    Rel(gateway, nats, "Publica fallos.entrada", "mTLS")
    Rel(nats, validador, "Consume fallos.entrada", "mTLS")
    Rel(validador, nats, "Publica fallos.validados", "mTLS")
    Rel(nats, persistencia, "Consume fallos.validados", "mTLS")
    Rel(persistencia, pgf, "Inserta fallo en el ledger", "TLS")
    Rel(auditor, portal, "Consulta / verifica", "HTTPS")
    Rel(portal, persistencia, "Lee fallos (público)", "HTTP")
```

---

## Anexo — Componentes de seguridad por contenedor

| Contenedor | Componentes de seguridad | SEC / Estado |
|---|---|---|
| Cliente Tauri | Generación local de claves; entropía OsRng verificada; purga de memoria (zeroize); firma FROST-ed25519; **outbox SQLCipher** (cifrado en reposo) + clave en Credential Manager; **saneamiento de metadatos**; **jitter** | SEC-08/09/11/10·29/27/14 — implementado |
| API Gateway | Identificación anti-enumeración; credencial de sesión HMAC con nonce de un solo uso; lockout por intentos; RBAC; **scrubbing de metadatos de red** | SEC-02/04/05/01·26 — *26 pendiente* |
| MS Validador | Verificación de firma de grupo (Ed25519 RFC 8032); integridad SHA-256; ventana anti-replay 10 min | SEC-10/13/16/17 — implementado; **umbral k-de-n real (SEC-15/DKG) implementado** (el validador no cambia: FROST(Ed25519)=Ed25519) |
| MS Persistencia | Ledger encadenado por hash (inmutabilidad); idempotencia anti-replay por nonce | SEC-12/18/19/… |
| NATS | mTLS mutuo; consumidores durables | SEC-28 |
| PostgreSQL (x2) | Aislamiento físico (subredes/credenciales distintas); RLS; TLS | SEC-21/22/… |

## Notas de honestidad (estado real)
- **mTLS cliente↔backend:** hoy el gateway expone HTTP plano; mTLS efectivo requiere **Traefik** (planeado).
- **Firma de grupo umbral (SEC-15/DKG):** **implementada** (k-de-n real). Ceremonia DKG FROST (`seguridad::dkg`), firma de umbral (`seguridad::firma_umbral`) y desanonimización por umbral (`seguridad::desanonimizacion`, ElGamal de umbral). La clave de grupo del DKG es el nuevo `TRIBUNAL_CLAVE_PUBLICA`; el validador la verifica sin cambios. Herramienta de ceremonia: `crates/ceremonia-dkg`. Detalle en [sec15-dkg-plan.md](sec15-dkg-plan.md) (§ "Estado: implementado").
- **Cifrado del documento (AES-256):** existe `internal/cifrado` pero **no cableado** en el flujo.
- **Anti-replay:** ventana de 10 min implementada; **KV de NATS con TTL** pendiente.
- **Portal web** y **notarización Trillian/OpenTimestamps:** planeados.
- `cmd/ms-ingesta` y `cmd/ms-auditoria`: stubs vacíos.
