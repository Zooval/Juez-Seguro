#!/usr/bin/env bash
# Respaldo de las TRES bases de datos (fallos, auditoría, padrón) y subida a
# Azure Blob Storage — fuera de la VM, para que un fallo del disco o el borrado
# de un volumen no implique pérdida de datos.
#
# Ejecuta pg_dump dentro de cada contenedor PostgreSQL (conexión local por socket
# = método `trust` del pg_hba, sin exponer contraseñas), comprime, sube a Azure y
# poda los respaldos locales antiguos. Pensado para correr por cron/systemd en la
# VM del despliegue.
#
# Requisitos en la VM: docker, y `az` CLI autenticado o una cadena de conexión.
# Variables (desde el .env de infra-ops o el entorno):
#   AZURE_STORAGE_CONNECTION_STRING  (obligatoria)  cadena de conexión del Storage
#   AZURE_BLOB_CONTAINER             (def: respaldos-juez)
#   RETENCION_DIAS                   (def: 14)       poda local
#   DEST_LOCAL                       (def: /var/backups/juez)
set -euo pipefail

DIR_INFRA="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${ENV_FILE:-$DIR_INFRA/.env}"
if [ -f "$ENV_FILE" ]; then
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
fi

: "${AZURE_STORAGE_CONNECTION_STRING:?Falta AZURE_STORAGE_CONNECTION_STRING (ponla en el .env de la VM)}"
CONTENEDOR="${AZURE_BLOB_CONTAINER:-respaldos-juez}"
RETENCION_DIAS="${RETENCION_DIAS:-14}"
DEST="${DEST_LOCAL:-/var/backups/juez}"
mkdir -p "$DEST"

marca="$(date -u +%Y%m%dT%H%M%SZ)"
subidos=0

respaldar() { # $1=contenedor  $2=usuario  $3=base
  local contenedor="$1" usuario="$2" base="$3"
  local archivo="$DEST/${base}_${marca}.sql.gz"
  echo "[backup] volcando ${base} desde ${contenedor}..."
  if ! docker exec "$contenedor" pg_dump -U "$usuario" -d "$base" | gzip -9 > "$archivo"; then
    echo "[backup] ERROR volcando ${base}" >&2
    return 1
  fi
  echo "[backup] subiendo $(basename "$archivo") a Azure Blob (${CONTENEDOR})..."
  az storage blob upload \
    --connection-string "$AZURE_STORAGE_CONNECTION_STRING" \
    --container-name "$CONTENEDOR" \
    --file "$archivo" \
    --name "$(basename "$archivo")" \
    --overwrite --only-show-errors >/dev/null
  subidos=$((subidos + 1))
}

# Crea el contenedor de blobs si no existe (idempotente).
az storage container create \
  --connection-string "$AZURE_STORAGE_CONNECTION_STRING" \
  --name "$CONTENEDOR" --only-show-errors >/dev/null || true

respaldar juez-pg-fallos     "${PG_FALLOS_USER:-fallos_admin}"       "${PG_FALLOS_DB:-fallos}"
respaldar juez-pg-auditoria  "${PG_AUDITORIA_USER:-auditoria_admin}" "${PG_AUDITORIA_DB:-auditoria}"
respaldar juez-pg-padron     "${PG_PADRON_USER:-padron_admin}"       "${PG_PADRON_DB:-padron}"

# Poda local: los respaldos viejos se conservan en Azure (aplica una política de
# ciclo de vida en el Storage si quieres poda remota).
find "$DEST" -name '*.sql.gz' -mtime "+${RETENCION_DIAS}" -delete 2>/dev/null || true

echo "[backup] listo: ${subidos}/3 bases respaldadas y subidas (${marca})."
