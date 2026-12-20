<#
.SYNOPSIS
  Starts the single shared AIOps local Docker Compose integration stack (Phase 0 + ops-postgres).
#>
$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$ComposeFile = Join-Path $RepoRoot "deploy\compose\docker-compose.yml"

Write-Host "[1/3] Checking Docker daemon..."
$dockerReady = $false
for ($i = 0; $i -lt 24; $i++) {
    docker info *> $null
    if ($LASTEXITCODE -eq 0) {
        $dockerReady = $true
        break
    }
    if ($i -eq 0) {
        $ddExe = Join-Path $env:LOCALAPPDATA "Programs\DockerDesktop\Docker Desktop.exe"
        if (-not (Test-Path $ddExe)) {
            $ddExe = "C:\Program Files\Docker\Docker\Docker Desktop.exe"
        }
        if (Test-Path $ddExe) {
            Write-Host "Starting Docker Desktop ($ddExe)..."
            Start-Process -FilePath $ddExe
        }
    }
    Start-Sleep -Seconds 5
}
if (-not $dockerReady) {
    throw "Docker daemon did not become ready within 120 seconds."
}

Write-Host "[2/3] Building and booting single shared Compose stack..."
docker compose -f $ComposeFile up -d --build
if ($LASTEXITCODE -ne 0) {
    throw "docker compose up failed."
}

Write-Host "[3/3] Waiting for service readiness..."
$checks = @(
    @{ Name = "Prometheus"; Url = "http://localhost:9090/-/ready" },
    @{ Name = "Loki"; Url = "http://localhost:3100/ready" },
    @{ Name = "Tempo"; Url = "http://localhost:3200/ready" },
    @{ Name = "Availability"; Url = "http://localhost:18002/health/ready" },
    @{ Name = "Reservation"; Url = "http://localhost:18003/health/ready" },
    @{ Name = "Booking Gateway"; Url = "http://localhost:18001/health/ready" }
)

foreach ($chk in $checks) {
    $ok = $false
    for ($t = 0; $t -lt 30; $t++) {
        try {
            $r = Invoke-WebRequest -Uri $chk.Url -UseBasicParsing -TimeoutSec 2
            if ($r.StatusCode -eq 200) {
                $ok = $true
                break
            }
        } catch {
            Start-Sleep -Seconds 2
        }
    }
    if (-not $ok) {
        throw "$($chk.Name) failed readiness check at $($chk.Url)"
    }
    Write-Host "  OK: $($chk.Name) ($($chk.Url))"
}

Write-Host "`nStack Ready. Container resource snapshot:"
docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}"
