#!/bin/bash
# Arranque del agente self-hosted de Azure Pipelines.
# Descarga el agente, lo registra de forma desatendida en el pool indicado y lo
# ejecuta. Al detener el contenedor, se da de baja del pool (limpieza).
#
# Variables requeridas (se pasan con `docker run -e`):
#   AZP_URL    URL de la organización (https://dev.azure.com/LynxCore)
#   AZP_TOKEN  PAT con permiso "Agent Pools (Read & manage)"
# Opcionales:
#   AZP_POOL   nombre del pool (por defecto: Default)
#   AZP_AGENT_NAME  nombre del agente (por defecto: hostname)
set -euo pipefail

if [ -z "${AZP_URL:-}" ]; then
  echo 1>&2 "error: falta AZP_URL"
  exit 1
fi
if [ -z "${AZP_TOKEN:-}" ]; then
  echo 1>&2 "error: falta AZP_TOKEN (PAT)"
  exit 1
fi

export AGENT_ALLOW_RUNASROOT="1"
AZP_POOL="${AZP_POOL:-Default}"
AZP_AGENT_NAME="${AZP_AGENT_NAME:-$(hostname)}"

cd /azp

echo "Obteniendo la última versión del agente..."
AZP_AGENT_PACKAGES=$(curl -LsS \
  -u "user:${AZP_TOKEN}" \
  -H "Accept:application/json;" \
  "${AZP_URL}/_apis/distributedtask/packages/agent?platform=linux-x64&top=1")
AZP_AGENT_PACKAGE_URL=$(echo "${AZP_AGENT_PACKAGES}" | jq -r '.value[0].downloadUrl')

if [ -z "${AZP_AGENT_PACKAGE_URL}" ] || [ "${AZP_AGENT_PACKAGE_URL}" == "null" ]; then
  echo 1>&2 "error: no se pudo obtener la URL del agente (revisa AZP_URL y el PAT)"
  exit 1
fi

curl -LsS "${AZP_AGENT_PACKAGE_URL}" | tar -xz

cleanup() {
  echo "Dando de baja el agente..."
  ./config.sh remove --unattended --auth PAT --token "${AZP_TOKEN}" || true
}
trap 'cleanup; exit 0' EXIT SIGINT SIGTERM

echo "Registrando el agente en el pool '${AZP_POOL}'..."
./config.sh --unattended \
  --agent "${AZP_AGENT_NAME}" \
  --url "${AZP_URL}" \
  --auth PAT --token "${AZP_TOKEN}" \
  --pool "${AZP_POOL}" \
  --replace --acceptTeeEula

echo "Agente registrado. Ejecutando..."
./run.sh
