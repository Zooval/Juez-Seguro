<#
.SYNOPSIS
    Genera la CA y los certificados mTLS de desarrollo para docker-compose
    (tarea 0.4).

.DESCRIPTION
    Crea una autoridad certificadora local y, firmados por ella, los
    certificados de servidor para NATS y las dos instancias de PostgreSQL, más
    un certificado de cliente para que los servicios (y tú, vía psql) se
    autentiquen por TLS mutuo. Todo se escribe en infra-ops/certs, carpeta
    ignorada por git: las llaves privadas NUNCA se versionan.

    Es idempotente solo si se borra la carpeta certs; por seguridad aborta si ya
    existe, para no sobrescribir una CA en uso. Usa -Forzar para regenerar.

.NOTES
    Requiere openssl en el PATH (incluido con Git para Windows en
    C:\Program Files\Git\usr\bin).

.EXAMPLE
    ./generar-certs-dev.ps1
    ./generar-certs-dev.ps1 -Forzar
#>
param(
    [switch]$Forzar
)

$ErrorActionPreference = 'Stop'

if (-not (Get-Command openssl -ErrorAction SilentlyContinue)) {
    throw "No se encontró 'openssl' en el PATH. Instálalo o usa el de Git: C:\Program Files\Git\usr\bin\openssl.exe"
}

$certDir = Join-Path $PSScriptRoot '..\certs'
if (Test-Path $certDir) {
    if (-not $Forzar) {
        throw "La carpeta '$certDir' ya existe. Usa -Forzar para regenerar (invalida los certificados actuales)."
    }
    Remove-Item $certDir -Recurse -Force
}
New-Item -ItemType Directory -Path $certDir -Force | Out-Null

$dias = 825
$caKey = Join-Path $certDir 'ca.key'
$caCrt = Join-Path $certDir 'ca.crt'

Write-Host "== Generando CA de desarrollo =="
openssl req -x509 -newkey rsa:4096 -nodes -keyout $caKey -out $caCrt -days $dias -subj "/CN=Juez Seguro Dev CA"
if ($LASTEXITCODE -ne 0) { throw "Fallo generando la CA." }

function New-Cert {
    param(
        [Parameter(Mandatory)][string]$Nombre,   # subcarpeta y CN
        [Parameter(Mandatory)][ValidateSet('server', 'client')][string]$Tipo,
        [string[]]$DnsExtra = @()
    )

    $destino = Join-Path $certDir $Nombre
    New-Item -ItemType Directory -Path $destino -Force | Out-Null

    if ($Tipo -eq 'server') {
        $base = 'server'
        $eku = 'serverAuth'
        $sanEntries = @("DNS:$Nombre", 'DNS:localhost', 'IP:127.0.0.1') + ($DnsExtra | ForEach-Object { "DNS:$_" })
        $san = $sanEntries -join ','
    } else {
        $base = 'client'
        $eku = 'clientAuth'
        $san = "DNS:$Nombre"
    }

    $key = Join-Path $destino "$base.key"
    $csr = Join-Path $destino "$base.csr"
    $crt = Join-Path $destino "$base.crt"
    $ext = Join-Path $destino 'ext.cnf'

    @"
subjectAltName=$san
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=$eku
"@ | Set-Content -Path $ext -Encoding ascii

    openssl req -newkey rsa:4096 -nodes -keyout $key -out $csr -subj "/CN=$Nombre"
    if ($LASTEXITCODE -ne 0) { throw "Fallo generando CSR de $Nombre." }

    openssl x509 -req -in $csr -CA $caCrt -CAkey $caKey -CAcreateserial -days $dias -out $crt -extfile $ext
    if ($LASTEXITCODE -ne 0) { throw "Fallo firmando el certificado de $Nombre." }

    Remove-Item $csr, $ext -Force
    Write-Host "  [ok] $Nombre ($Tipo)"
}

Write-Host "== Certificados de servidor =="
New-Cert -Nombre 'nats' -Tipo server
New-Cert -Nombre 'postgres-fallos' -Tipo server
New-Cert -Nombre 'postgres-auditoria' -Tipo server
New-Cert -Nombre 'postgres-padron' -Tipo server

Write-Host "== Certificado de cliente =="
New-Cert -Nombre 'client' -Tipo client

Write-Host ""
Write-Host "Listo. Certificados en: $certDir"
Write-Host "La CA de confianza es: $caCrt (impórtala en tus clientes NATS/psql)."
