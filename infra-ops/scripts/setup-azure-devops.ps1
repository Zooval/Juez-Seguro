<#
.SYNOPSIS
    Aprovisiona Azure Boards y las políticas de rama del proyecto (tarea 0.1).

.DESCRIPTION
    Crea los 30 criterios SEC como work items (etiquetados por estudiante y fase),
    las 4 tareas de la Fase 0, y aplica políticas de rama en main y Develop:
    vínculo obligatorio a work item y mínimo un revisor por PR.
    Es idempotente: omite los work items y políticas que ya existen.

.NOTES
    Requisitos previos (manuales, una sola vez):
      1. Crear la organización y el proyecto en https://dev.azure.com
      2. az login  (con la cuenta correcta del curso)
      3. Extensión instalada: az extension add --name azure-devops

.EXAMPLE
    .\setup-azure-devops.ps1 -Organization "https://dev.azure.com/MiOrg" -Project "Juez-Seguro" -Repository "Juez-Seguro"
#>
param(
    [Parameter(Mandatory = $true)][string]$Organization,
    [Parameter(Mandatory = $true)][string]$Project,
    [Parameter(Mandatory = $true)][string]$Repository,
    # 'Issue' para proceso Basic; usar 'User Story' si el proyecto se creó con Agile,
    # o 'Product Backlog Item' si se creó con Scrum.
    [string]$WorkItemType = 'Issue'
)

$ErrorActionPreference = 'Stop'

az devops configure --defaults "organization=$Organization" "project=$Project"
if ($LASTEXITCODE -ne 0) { throw "No se pudo fijar organización/proyecto por defecto. Verifica az login y la URL." }

$items = @(
    @{ Id = 'TAREA-0.1'; Titulo = 'Azure DevOps: Boards y politicas de rama'; Estudiante = 'Jonathan'; Fase = 0 },
    @{ Id = 'TAREA-0.2'; Titulo = 'Pipeline CI con Gitleaks, GoSec y Cargo Audit'; Estudiante = 'Jonathan'; Fase = 0 },
    @{ Id = 'TAREA-0.3'; Titulo = 'Layout del monorepo (internal/crypto, domain, contracts)'; Estudiante = 'Carlos'; Fase = 0 },
    @{ Id = 'TAREA-0.4'; Titulo = 'docker-compose local: NATS + 2 PostgreSQL + certs mTLS'; Estudiante = 'Carlos'; Fase = 0 },

    @{ Id = 'SEC-09'; Titulo = 'Entropia criptografica OsRng con cancelacion'; Estudiante = 'Emilio'; Fase = 1 },
    @{ Id = 'SEC-08'; Titulo = 'Keygen FROST local; privada nunca sale del cliente'; Estudiante = 'Emilio'; Fase = 1 },
    @{ Id = 'SEC-11'; Titulo = 'Purga de claves en memoria (zeroize)'; Estudiante = 'Emilio'; Fase = 1 },
    @{ Id = 'SEC-17'; Titulo = 'Verificacion de integridad del documento'; Estudiante = 'Joel'; Fase = 1 },
    @{ Id = 'SEC-10'; Titulo = 'Verificacion de firma de grupo (kyber)'; Estudiante = 'Joel'; Fase = 1 },
    @{ Id = 'SEC-16'; Titulo = 'Verificacion publica de membresia del tribunal'; Estudiante = 'Joel'; Fase = 1 },
    @{ Id = 'SEC-13'; Titulo = 'Inenlazabilidad de firmas (tests de propiedad)'; Estudiante = 'Joel'; Fase = 1 },

    @{ Id = 'SEC-28'; Titulo = 'mTLS obligatorio en NATS y Traefik'; Estudiante = 'Carlos'; Fase = 2 },
    @{ Id = 'SEC-02'; Titulo = 'Identificacion sin revelar existencia de cuenta'; Estudiante = 'Carlos'; Fase = 2 },
    @{ Id = 'SEC-04'; Titulo = 'Rechazo de tokens/firmas de sesion alterados'; Estudiante = 'Carlos'; Fase = 2 },
    @{ Id = 'SEC-05'; Titulo = 'Lockout tras 5 intentos fallidos + alerta'; Estudiante = 'Carlos'; Fase = 2 },
    @{ Id = 'SEC-01'; Titulo = 'RBAC: cada rol carga solo sus funciones'; Estudiante = 'Carlos'; Fase = 2 },
    @{ Id = 'SEC-12'; Titulo = 'BD de fallos sin identificadores del emisor'; Estudiante = 'Jonathan'; Fase = 2 },
    @{ Id = 'SEC-24'; Titulo = 'Ledger con hashes encadenados'; Estudiante = 'Jonathan'; Fase = 2 },
    @{ Id = 'SEC-25'; Titulo = 'Cifrado en reposo + RLS contra DBA hostil'; Estudiante = 'Jonathan'; Fase = 2 },
    @{ Id = 'SEC-23'; Titulo = 'Timestamps inmutables consolidados'; Estudiante = 'Jonathan'; Fase = 2 },

    @{ Id = 'SEC-03'; Titulo = 'Gating de UI por autenticacion y expiracion'; Estudiante = 'Emilio'; Fase = 3 },
    @{ Id = 'SEC-29'; Titulo = 'Outbox SQLCipher; retransmision sin re-firmado'; Estudiante = 'Emilio'; Fase = 3 },
    @{ Id = 'SEC-27'; Titulo = 'Limpieza de metadatos antes de publicar'; Estudiante = 'Emilio'; Fase = 3 },
    @{ Id = 'SEC-14'; Titulo = 'Jitter aleatorio de emision'; Estudiante = 'Emilio'; Fase = 3 },
    @{ Id = 'SEC-26'; Titulo = 'Anonimizacion de metadatos de red en gateway'; Estudiante = 'Carlos'; Fase = 3 },
    @{ Id = 'SEC-20'; Titulo = 'Consulta de logs solo rol auditor, con filtros'; Estudiante = 'Carlos'; Fase = 3 },
    @{ Id = 'SEC-06'; Titulo = 'Autorizacion de expedientes por nivel'; Estudiante = 'Joel'; Fase = 3 },
    @{ Id = 'SEC-07'; Titulo = 'Rechazo criptografico por rol/suspension'; Estudiante = 'Joel'; Fase = 3 },
    @{ Id = 'SEC-15'; Titulo = 'Desanonimizacion por quorum k-de-n'; Estudiante = 'Joel'; Fase = 3 },
    @{ Id = 'SEC-18'; Titulo = 'Registro de auditoria aislado sin identidades'; Estudiante = 'Jonathan'; Fase = 3 },
    @{ Id = 'SEC-21'; Titulo = 'Triggers anti-modificacion de logs + alerta'; Estudiante = 'Jonathan'; Fase = 3 },
    @{ Id = 'SEC-19'; Titulo = 'Pseudonimos verificables para auditores'; Estudiante = 'Jonathan'; Fase = 3 },
    @{ Id = 'SEC-22'; Titulo = 'Verificacion periodica de integridad + Trillian'; Estudiante = 'Jonathan'; Fase = 3 },

    @{ Id = 'SEC-30'; Titulo = 'Multifirma para cambios criticos de configuracion'; Estudiante = 'Jonathan'; Fase = 4 }
)

Write-Host "== Creando work items en $Project =="
foreach ($item in $items) {
    $titulo = "$($item.Id): $($item.Titulo)"
    $wiql = "SELECT [System.Id] FROM WorkItems WHERE [System.TeamProject] = '$Project' AND [System.Title] CONTAINS '$($item.Id):'"
    $existentes = az boards query --wiql $wiql -o json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw "Fallo consultando work items existentes para $($item.Id)." }
    if ($existentes.Count -gt 0) {
        Write-Host "  [omitido] $titulo (ya existe)"
        continue
    }
    az boards work-item create `
        --type $WorkItemType `
        --title $titulo `
        --fields "System.Tags=$($item.Estudiante); Fase-$($item.Fase)" `
        --output none
    if ($LASTEXITCODE -ne 0) { throw "Fallo creando el work item: $titulo" }
    Write-Host "  [creado]  $titulo"
}

Write-Host "== Aplicando politicas de rama en $Repository =="
$repoId = az repos show --repository $Repository --query id --output tsv
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($repoId)) {
    throw "No se encontro el repositorio '$Repository' en el proyecto '$Project'."
}

foreach ($rama in @('main', 'Develop')) {
    $politicas = az repos policy list --repository-id $repoId --branch $rama -o json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw "Fallo listando politicas de la rama $rama." }
    $tipos = @($politicas | ForEach-Object { $_.type.displayName })

    if ($tipos -contains 'Work item linking') {
        Write-Host "  [omitido] $rama : vinculo a work item (ya existe)"
    } else {
        az repos policy work-item-linking create `
            --blocking true --enabled true `
            --branch $rama --repository-id $repoId --output none
        if ($LASTEXITCODE -ne 0) { throw "Fallo creando politica de work item en $rama." }
        Write-Host "  [creado]  $rama : PR debe vincular un work item"
    }

    if ($tipos -contains 'Minimum number of reviewers') {
        Write-Host "  [omitido] $rama : minimo de revisores (ya existe)"
    } else {
        az repos policy approver-count create `
            --blocking true --enabled true `
            --branch $rama --repository-id $repoId `
            --minimum-approver-count 1 `
            --creator-vote-counts false `
            --allow-downvotes false `
            --reset-on-source-push true --output none
        if ($LASTEXITCODE -ne 0) { throw "Fallo creando politica de revisores en $rama." }
        Write-Host "  [creado]  $rama : minimo 1 revisor, voto se reinicia con cada push"
    }
}

Write-Host "== Listo. Pasos manuales restantes =="
Write-Host "  1. Registrar el pipeline: Pipelines > New > Azure Repos Git > $Repository > Existing YAML > /infra-ops/azure-pipelines.yml"
Write-Host "  2. Anadir politica 'Build validation' en main y Develop apuntando al pipeline recien creado."
