# Guía de ejecución — El Juez Seguro

Paso a paso para correr el proyecto en local. Dos modos:
- **Modo A:** solo el cliente de escritorio (rápido, sin backend).
- **Modo B:** backend completo en contenedores + flujo end-to-end del fallo.

---

## 0) Requisitos (ya instalados en la máquina de desarrollo)
- **Docker Desktop** (corriendo).
- **Go 1.26+**, **Node 22+**, **Rust (stable, MSVC)**.
- Para compilar el cliente (SQLCipher/OpenSSL desde fuente en Windows): **nasm** + **Strawberry Perl** (instalados con `choco`).

### Entorno obligatorio para compilar el cliente
OpenSSL **no compila bajo rutas con espacios**, así que se redirige el target a una ruta sin espacios. En **cada** terminal que compile el cliente:
```powershell
$env:PATH = "C:\Strawberry\c\bin;C:\Strawberry\perl\bin;C:\Program Files\NASM;" + $env:PATH
$env:CARGO_TARGET_DIR = "D:\TempUsuario\juez-target"
```
Raíz del repo (sustituir `RAIZ` por esta ruta en los comandos):
`D:\UNIVERSIDAD\8vo Semestre\Desarrollo de Software Seguro\Proyecto\CODIGO_PROYECTO\Juez%20Seguro`

---

## Modo A — Cliente de escritorio (sin backend)
```powershell
cd "RAIZ\cliente-magistrado"
npm install        # solo la primera vez
npm run tauri dev  # abre la ventana
```
Pruebas en la app:
1. **Iniciar sesión** con `juez.azul@tribunal` → genera el par de claves local (la privada nunca sale).
2. En el texto del fallo, añade líneas trampa para ver el saneamiento, p. ej.:
   ```
   Autor: Jueza Azul
   IP: 10.0.0.5
   MAC 00:1A:2B:3C:4D:5E en -0.18065, -78.46784
   RESOLUCION 042/2026: ha lugar al recurso.
   ```
3. **Revisar metadatos** (SEC-27) → muestra qué se eliminará.
4. **Emitir fallo** → SEC-29 (encola cifrado en SQLCipher) + SEC-14 (transmisión diferida con jitter). Sin backend, *Pendientes* queda en 1 (resiliencia del outbox).

---

## Modo B — Backend completo en contenedores + e2e

### B.1 — Levantar todo el backend (contenerizado)
```powershell
# Genera una pareja de claves del tribunal (dev). `firmar` imprime en stderr las
# dos líneas de exportación; cópialas y pégalas en esta misma terminal:
#   $env:TRIBUNAL_CLAVE_PUBLICA="..."   (la verifican validador y persistencia)
#   $env:TRIBUNAL_CLAVE_PRIVADA="..."   (con ella firma B.2)
cd "RAIZ"
go run ./cmd/firmar 1>$null     # muestra las exportaciones; cópialas y ejecútalas
$env:GATEWAY_CLAVE_HMAC="clave-hmac-dev"

cd "RAIZ\infra-ops"
docker compose -f docker-compose.yml -f override-test.yml up -d --build
docker compose -f docker-compose.yml -f override-test.yml ps   # todos Up / healthy
```
Servicios que quedan arriba: `nats` (mTLS), `postgres-fallos`, `postgres-auditoria`, `gateway` (:8080), `validador`, `persistencia` (:8081, API pública de consulta), `auditoria` (registro aislado SEC-18/19/21), `portal` (:8090, consulta pública con verificación Ed25519 en el navegador) y `caddy` (borde TLS :80/:443 — en despliegue es la ÚNICA entrada pública: `https://<DOMINIO_PUBLICO>/` portal, `/api` gateway, `/consulta` persistencia; los puertos directos se cierran en el firewall).

> Nota: `override-test.yml` solo remapea el **puerto host** de NATS a 24222 (Windows reserva el 4222). Internamente los servicios usan `nats:4222`. En Linux no hace falta.

Variables opcionales (ver `infra-ops/.env.example`): `DOMINIOS_PERMITIDOS` (allowlist institucional del login), `GOBERNANZA_APROBADORES`/`GOBERNANZA_UMBRAL` (multifirma SEC-30; sin ellas el endpoint responde 503), `PORTAL_API_URL` (URL de la persistencia como la ve el navegador) y `MS_PERSISTENCIA_INTEGRIDAD_INTERVALO` (periodo del job de integridad SEC-22, por defecto 1h).

### B.2 — Probar el flujo con `cmd/firmar` (reproducible, sin cliente)
```powershell
cd "RAIZ"
# Usa la TRIBUNAL_CLAVE_PRIVADA ya exportada en B.1 (no se hardcodea ninguna clave).

# 1. sobre firmado fresco
$sobre = (go run ./cmd/firmar -doc "RESOLUCION 042/2026: ha lugar." 2>$null) | ConvertFrom-Json
# 2. token de sesión del gateway
$tok = Invoke-RestMethod -Uri "http://localhost:8080/identificacion" -Method Post -ContentType "application/json" -Body (@{identificador="juez.azul@tribunal"} | ConvertTo-Json)
# 3. emitir el fallo
$body = @{ sesion=$tok; fallo=$sobre } | ConvertTo-Json -Depth 12
Invoke-RestMethod -Uri "http://localhost:8080/fallos" -Method Post -ContentType "application/json" -Body $body
# 4. verificar el ledger encadenado por hash
docker exec juez-pg-fallos psql -U fallos_admin -d fallos -c "SELECT id, posicion, encode(hash_bloque,'hex') AS hash FROM fallos.fallos ORDER BY posicion;"
# 5. verificación de integridad bajo demanda (SEC-22) y registro de auditoría aislado (SEC-18)
Invoke-RestMethod -Uri "http://localhost:8081/integridad"
docker exec juez-pg-auditoria psql -U auditoria_admin -d auditoria -c "SELECT referencia, resultado, pseudonimo FROM auditoria.eventos;"
# 6. portal público: abrir http://localhost:8090, buscar el fallo y ver la verificación en el navegador
```
Resultado esperado: `/fallos` responde `{"estado":"encolado",...}`, el ledger gana una fila nueva (posición incremental, hash encadenado), `/integridad` responde `{"integro":true,...}` y la base de auditoría tiene el evento con pseudónimo (sin identidad).

### B.3 — Probar con el cliente Tauri real (opcional)
El cliente firma con la clave de sesión del magistrado (no la del tribunal de dev), así que hay que alinear la clave:
1. Abre el cliente (`npm run tauri dev`) e inicia sesión con `juez.azul@tribunal`; **copia la clave pública** que muestra.
2. Reinicia validador y persistencia con esa clave:
   ```powershell
   $env:TRIBUNAL_CLAVE_PUBLICA="<clave-publica-del-login>"
   cd "RAIZ\infra-ops"
   docker compose -f docker-compose.yml -f override-test.yml up -d validador persistencia
   ```
3. En el cliente, **Emitir fallo** → tras el jitter (1–10 s) *Pendientes* baja a 0 y aparece una fila nueva en el ledger.

### B.4 — Apagar
```powershell
cd "RAIZ\infra-ops"
docker compose -f docker-compose.yml -f override-test.yml down
```

---

## Puertos
| Servicio | Host | Interno |
|---|---|---|
| **Caddy (borde TLS — única entrada pública en despliegue)** | 80 / 443 | 80 / 443 |
| Gateway (HTTP) | 8080 (solo local; cerrado por NSG en la nube) | 8080 |
| Persistencia (API pública de consulta) | 8081 (solo local; cerrado por NSG en la nube) | 8081 |
| Portal público (nginx) | 8090 (solo local; cerrado por NSG en la nube) | 80 |
| NATS (mTLS) | 24222 (con override) / 4222 | 4222 |
| Postgres fallos | 5433 | 5432 |
| Postgres auditoría | 5434 | 5432 |
| Postgres padrón (cuentas/roles/expedientes persistentes) | 5435 | 5432 |

## Solución de problemas
- **El cliente no compila (OpenSSL):** falta el bloque de entorno (PATH + `CARGO_TARGET_DIR` sin espacios).
- **`/fallos` da 401/firma inválida:** la `TRIBUNAL_CLAVE_PUBLICA` de los servicios no coincide con la clave que firmó el sobre. Alinéalas (B.3).
- **Persistencia no conecta a Postgres:** el DSN exige certificado de cliente (`pg_hba: clientcert=verify-ca`); ya está cableado en el compose.
