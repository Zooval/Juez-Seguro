# Agente self-hosted de Azure Pipelines (Docker)

Permite ejecutar el CI sin agentes hospedados de Microsoft (mientras llega el
*parallelism grant*). Es **aditivo**: no toca el build local ni el código; solo
provee dónde corre el pipeline.

> El **PAT es un secreto**: nunca lo subas al repo ni lo pongas en un archivo
> versionado. Se pasa solo como variable de entorno al contenedor.

## 1) Crear un PAT
Azure DevOps → (avatar) **User settings → Personal access tokens → New Token**:
- Organization: `LynxCore`
- Scopes: **Agent Pools → Read & manage**
- Copia el token (solo se muestra una vez).

## 2) Crear el pool
Project/Organization **Settings → Agent pools → Add pool**:
- Pool type: **Self-hosted**
- Name: `SelfHosted`

## 3) Construir la imagen del agente
```powershell
cd "RAIZ\infra-ops\agente"
docker build -t juez-seguro/agente:dev .
```

## 4) Levantar el agente
```powershell
docker run -d --restart unless-stopped --name juez-agente `
  -e AZP_URL="https://dev.azure.com/LynxCore" `
  -e AZP_TOKEN="<PEGA_TU_PAT_AQUI>" `
  -e AZP_POOL="SelfHosted" `
  -e AZP_AGENT_NAME="juez-docker-agente" `
  juez-seguro/agente:dev

docker logs -f juez-agente   # debe decir "Listening for Jobs"
```
Verifica en **Settings → Agent pools → SelfHosted → Agents** que aparezca **Online**.

## 5) Apuntar el pipeline al pool (cuando el agente esté Online)
En `infra-ops/azure-pipelines.yml`, reemplaza el `pool` de nivel superior:
```yaml
# Antes:
pool:
  vmImage: 'ubuntu-latest'

# Después:
pool:
  name: 'SelfHosted'
```
Con **un solo agente**, las 4 etapas corren **en secuencia** (no en paralelo) —
suficiente: el pipeline pasa, solo tarda un poco más.

## Operación
- **Detener:** `docker stop juez-agente` (se da de baja del pool solo).
- **Reanudar:** `docker start juez-agente`.
- **Quitar:** `docker rm -f juez-agente`.
- **Cuando llegue el grant de Microsoft:** revierte el `pool` a `vmImage: 'ubuntu-latest'` (o deja el self-hosted; ambos sirven).

## Notas
- El pipeline instala Go/Node/Rust por su cuenta (tareas + rustup); la imagen solo
  trae las dependencias base (curl, git, jq, ICU, toolchain C para `cargo-audit`).
- La primera ejecución descarga esas herramientas (más lenta); luego quedan en el
  contenedor mientras viva.
