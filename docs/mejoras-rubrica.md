# Mejoras pendientes para la rúbrica (microservicios / despliegue / observabilidad)

> Recomendaciones acordadas el 2026-06-23 para cerrar los huecos de la rúbrica de
> microservicios. Implementar **después** de cerrar las prioridades de seguridad.
> No bloquean lo ya construido; son aditivas.

## Estado actual (resumen)
- Microservicios reales: **gateway, ms-validador, ms-persistencia** (Go) + cliente Tauri.
- `cmd/ms-ingesta` y `cmd/ms-auditoria` están **vacíos** (stubs de 0 líneas).
- Infra contenerizada hoy: **solo NATS + 2 Postgres**; los microservicios corren con `go run`.
- Sin observabilidad (solo `log` a stdout). Sin Dockerfiles de los servicios. Sin K8s.

---

## 1) #7 — Contenerizar los microservicios (ALTA prioridad, esfuerzo medio)
Objetivo: "despliegue backend en contenedores".

- Crear `Dockerfile` multi-stage por servicio (`cmd/gateway`, `cmd/ms-validador`, `cmd/ms-persistencia`):
  - Etapa build: `golang:1.26` → `go build -o /svc ./cmd/<servicio>`.
  - Etapa final: `gcr.io/distroless/static` o `alpine`, usuario no root, copiar binario y certs.
- Añadir los 3 servicios al `infra-ops/docker-compose.yml`, unidos a las redes `nucleo` (NATS) y/o `almacenamiento` (Postgres) según corresponda.
- Pasar la config por variables de entorno (ya lo hacen): `NATS_URL`, `NATS_CA/CERT/KEY`, `GATEWAY_CLAVE_HMAC`, `TRIBUNAL_CLAVE_PUBLICA`, `MS_PERSISTENCIA_DSN`.
- `depends_on` con healthchecks de NATS/Postgres.
- Habilita además el ítem opcional de **Kubernetes** (#11): de estos Dockerfiles salen los manifiestos.

## 2) #8 — Observabilidad: métricas, logs y trazas (ALTA prioridad, esfuerzo medio)
Objetivo: "uso de monitoreo y logs de microservicios".

- **Métricas:** integrar `prometheus/client_golang`, exponer `/metrics` en cada servicio (contadores de fallos procesados/validados/persistidos, latencias, errores). Añadir **Prometheus + Grafana** al compose con un dashboard.
- **Trazas distribuidas (recomendado):** OpenTelemetry + **Jaeger**; propagar el `trace_id` por el flujo del fallo (gateway→NATS→validador→persistencia) para visualizar el recorrido.
- **Logs centralizados (alternativa/extra):** Loki + Promtail o stack ELK.

## 3) #6 — Frontend "contenerizado" (prioridad media, el más delicado)
Problema: el cliente **Tauri es de escritorio**, no se conteneriza como web.

- Opción recomendada: **portal web de consulta** (read-only de fallos del ledger) servido desde un contenedor **nginx**, consultando al backend por HTTP. Cubre "frontend en contenedor" sin desnaturalizar el cliente Tauri (que sigue siendo el firmante seguro de escritorio).
- Mantener el cliente Tauri como entregable de escritorio (build `npm run tauri build` → instalador).

## 4) #2 — Diagrama comparativo monolito vs microservicios (BAJA, alto retorno)
- Diagrama (UML/C4) monolito vs microservicios + explicación de la refactorización del backend Go (de un binario a gateway/validador/persistencia desacoplados por NATS).
- Reutilizable para el ítem de "diagrama de arquitectura con componentes de seguridad" de la rúbrica del proyecto final.

## 5) #11 (opcional) — Kubernetes
- Manifiestos (Deployment/Service/ConfigMap/Secret) para los 3 microservicios contenerizados.
- Secrets para claves/certs; NetworkPolicies para replicar el aislamiento de redes `nucleo`/`almacenamiento`.

---

## Orden sugerido
1. Dockerfiles + compose de microservicios (#7) → habilita #6/#11.
2. Observabilidad (#8).
3. Portal web contenerizado (#6).
4. Diagrama comparativo (#2).
5. (Opcional) K8s (#11).

---

# Entregables del proyecto final (rúbrica 2) — estado y plan

| Entregable | Estado | Acción pendiente |
|---|---|---|
| Defensa individual (30%) | Depende del equipo | Cada integrante domina sus SEC (código separado por dueño). |
| Backlog SEC ↔ Common Criteria Part 2 | Parcial (SFRs en código: FIA_UAU/UID/AFL, FDP_SDC, FMT_SMR, FPR_ANO, FPT_STM) | Consolidar **tabla de los 30 SEC ↔ SFR** en un doc. |
| Lista de procesos de negocio | Falta | Documentar: autenticación → emisión → validación → persistencia/ledger → auditoría → desanonimización por umbral. |
| Listado de componentes de seguridad | Falta consolidar | Tabla: 30 SEC + componente que lo implementa. |
| Modelo de amenazas STRIDE | **Existe** (`.tm7` TMT, DFD L0/L1, `Reporte_Proyecto.pdf` en carpeta padre) | Verificar que refleje la arquitectura actual de microservicios. |
| Diagrama UML/C4 con componentes de seguridad | Falta (hay DFD de TMT, NO es UML/C4) | Crear **diagrama C4** (contexto/contenedor) con componentes de seguridad. |
| Código documentado en repo tipo GitHub | **Hecho** (en Azure DevOps) | Espejar a **GitHub** por si exigen la plataforma literal. |
| Informe de análisis estático (SAST) | Tooling sí (GoSec/Gitleaks/cargo-audit en CI), informe no | Compilar **informe** con hallazgos y severidades. |
| Informe de pentest / DAST | **Falta** | Desplegar → atacar (OWASP ZAP/Burp/nmap) → redactar informe (ejecutivo, alcance, metodología, activos, vulnerabilidad/severidad/vector/contingencia). |
| **App desplegada accesible remotamente** | **Falta (−50% si no)** | Contenerizar backend + desplegar endpoint público + portal web accesible. **PRIORIDAD MÁXIMA.** |

---

# Decisión de arquitectura: cliente nativo vs web

**Recomendación: NO migrar el stack a web. Mantener el cliente Tauri nativo y AÑADIR un portal web contenerizado (enfoque híbrido).**

## Por qué NO mover todo a web
El modelo de seguridad del proyecto **depende** de que el cliente sea nativo. Un navegador NO puede cumplir:
- **SEC-08:** clave privada generada localmente que *nunca sale del dispositivo* (el navegador es sandbox; sin control de almacenamiento seguro real).
- **SEC-11:** purga de memoria (`zeroize`) — JS no controla la memoria.
- **SEC-29:** outbox **SQLCipher** + clave en el **almacén de credenciales del SO** — inaccesibles desde el navegador.
- **SEC-09:** verificación de salud del CSPRNG del SO; **SEC-14/27:** firma FROST y saneamiento locales.
- El **threat model asume servidor/DBA comprometidos** → la firma DEBE ocurrir en software local de confianza, no en el servidor ni en un navegador.

Migrar a web **sacrificaría justo las medidas de seguridad que se evalúan** (rúbrica #5) y rompería la tesis del proyecto.

## Enfoque híbrido (recomendado)
- **Cliente Tauri (escritorio):** sigue siendo el **firmante seguro** del magistrado (claves locales, purga, outbox cifrado, jitter). Entregable: instalador (`npm run tauri build`).
- **Portal web (contenerizado + desplegado, público):** solo lo que **no** requiere secretos del cliente:
  - **Consulta/verificación pública** de fallos (read-only): lista del ledger + verificación de firma con **clave pública** (ya existe `internal/crypto/verificacion_publica.go`). No maneja claves privadas → es legítimo en navegador.
  - Opcional: panel de auditoría/estado.
  - Stack: web (puede reutilizar vite/TS) servido por **nginx** en contenedor, consumiendo el backend por HTTP.

## Por qué el híbrido cumple la rúbrica Y fortalece la defensa
- Cubre **#6 "frontend en contenedor"** (el portal web) y contribuye a **#10 "accesible remotamente"** (URL pública).
- Narrativa de defensa fuerte: *"separamos el frontend por frontera de confianza — la firma ocurre en un cliente nativo endurecido (las claves privadas nunca tocan un navegador ni el servidor, según nuestro threat model), y la verificación/consulta pública en un portal web contenerizado"*. Es **diseño de seguridad deliberado**, no una limitación.

---

# Modelo de acceso y despliegue

| Actor | Cómo accede | Para qué |
|---|---|---|
| **Juez/magistrado** | **App de escritorio Tauri (`.msi`/`.exe`) instalada en su PC**, conectada al backend desplegado | Firmar y emitir fallos (operación segura). |
| **Público / auditores** | **Portal web** (URL pública, contenedor) | Consultar y verificar fallos (read-only, clave pública). |

- El backend (gateway/validador/persistencia + NATS + Postgres) y el portal web se **despliegan** (nube) y son remotos.
- El cliente nativo **no se navega**: se distribuye como instalador firmado (`tauri build`) por un canal controlado (descarga interna/MDM) y trae configurada la URL del backend.

## Seguridad de ingreso del magistrado (autenticación)

**Capas que YA existen** (dominio de Carlos: gateway/tránsito):
- **mTLS cliente↔backend** — solo dispositivos aprovisionados (con certificado) pueden conectar (factor "algo que tienes": el dispositivo).
- **Identificación sin revelar existencia de cuenta** (SEC-02, anti-enumeración).
- **Credencial de sesión firmada (HMAC) con nonce de un solo uso** (SEC-04, anti-replay/anti-reutilización).
- **Bloqueo por intentos fallidos** (SEC-05, anti-fuerza bruta).
- **RBAC** (SEC-01, solo rol Juez emite) y **expiración de sesión** (SEC-03).
- **Par de claves local del magistrado** registrado en el Padrón (SEC-08).

**DEBILIDAD ACTUAL (cerrar):** `/identificacion` hoy **solo comprueba que el identificador esté registrado** — no exige secreto ni prueba de posesión de la clave. Cualquiera con un identificador válido (y mTLS) obtendría sesión.

**Endurecimiento recomendado (mapea a FIA_UAU.2/3, FIA_UID):**
1. **Challenge-response con la clave del Padrón:** el gateway envía un reto (nonce); el cliente lo **firma con la clave privada del magistrado** (SEC-08) y el gateway verifica con la **clave pública registrada**. Prueba *posesión* de la clave, no solo conocer un identificador.
2. **Segundo factor (MFA):** passphrase/PIN que **desbloquea la clave privada local** (clave protegida en reposo, no efímera) y/o **TOTP**; ideal: clave en **smartcard/YubiKey/HSM**.
3. **Protección de la clave en reposo:** cifrarla con la passphrase del juez o respaldarla en hardware (hoy SEC-08 la genera efímera en memoria; para identidad persistente, protegerla con keychain+passphrase o token).

Con (1)+(2)+(3) el ingreso queda anclado en **algo que tienes** (dispositivo+cert, clave/token) y **algo que sabes** (passphrase) — autenticación fuerte real, no solo un identificador.

> Nota: este endurecimiento es del **gateway/sesión (Carlos: SEC-02/04/05)**, no del cliente de Emilio. El cliente ya tiene la clave (SEC-08) lista para el challenge-response.
