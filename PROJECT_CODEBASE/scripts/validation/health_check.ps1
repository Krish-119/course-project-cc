<#
.SYNOPSIS
  Verifies all 10 AIOps local Docker Compose containers plus live HTTP endpoints
  (booking-gateway:18001, operations-api:8000, operations-console:5173, Prom/Loki/Tempo).
#>
param(
    [switch]$RequireApiAndConsole
)

$ErrorActionPreference = "Stop"

$expectedContainers = @(
    "aiops-app-postgres",
    "aiops-ops-postgres",
    "aiops-postgres-exporter",
    "aiops-tempo",
    "aiops-loki",
    "aiops-otel-collector",
    "aiops-prometheus",
    "aiops-availability-service",
    "aiops-reservation-service",
    "aiops-booking-gateway"
)

Write-Host "=== 1. Checking 10 AIOps Compose Containers ==="
$running = docker ps --filter "name=aiops-" --format "{{.Names}}|{{.Status}}"
$statusMap = @{}
foreach ($line in $running) {
    if ($line -match "^([^|]+)\|(.+)$") {
        $statusMap[$matches[1]] = $matches[2]
    }
}

$failed = 0
foreach ($name in $expectedContainers) {
    if ($statusMap.ContainsKey($name) -and $statusMap[$name] -match "^Up ") {
        $healthy = $statusMap[$name] -notmatch "unhealthy"
        if ($healthy) {
            Write-Host "  [OK]   $name ($($statusMap[$name]))"
        } else {
            Write-Host "  [FAIL] $name ($($statusMap[$name]))"
            $failed++
        }
    } else {
        Write-Host "  [FAIL] $name (NOT RUNNING)"
        $failed++
    }
}

Write-Host "`n=== 2. Checking Core HTTP Health Endpoints ==="
$coreEndpoints = @(
    @{ Name = "Prometheus";           Url = "http://127.0.0.1:9090/-/ready";      Required = $true },
    @{ Name = "Loki";                 Url = "http://127.0.0.1:3100/ready";        Required = $true },
    @{ Name = "Tempo";                Url = "http://127.0.0.1:3200/ready";        Required = $true },
    @{ Name = "Availability Service"; Url = "http://127.0.0.1:18002/health/ready"; Required = $true },
    @{ Name = "Reservation Service";  Url = "http://127.0.0.1:18003/health/ready"; Required = $true },
    @{ Name = "Booking Gateway";      Url = "http://127.0.0.1:18001/health/ready"; Required = $true },
    @{ Name = "Operations API";       Url = "http://127.0.0.1:8000/health/ready";  Required = [bool]$RequireApiAndConsole },
    @{ Name = "Operations Console";   Url = "http://127.0.0.1:5173/login";         Required = [bool]$RequireApiAndConsole }
)

foreach ($ep in $coreEndpoints) {
    try {
        $resp = Invoke-WebRequest -Uri $ep.Url -UseBasicParsing -TimeoutSec 3
        if ($resp.StatusCode -eq 200) {
            Write-Host "  [OK]   $($ep.Name) ($($ep.Url)) -> HTTP 200"
        } else {
            Write-Host "  [FAIL] $($ep.Name) ($($ep.Url)) -> HTTP $($resp.StatusCode)"
            if ($ep.Required) { $failed++ }
        }
    } catch {
        if ($ep.Required) {
            Write-Host "  [FAIL] $($ep.Name) ($($ep.Url)) -> UNREACHABLE"
            $failed++
        } else {
            Write-Host "  [WARN] $($ep.Name) ($($ep.Url)) -> not started yet (optional without -RequireApiAndConsole)"
        }
    }
}

Write-Host "`n=== 3. Live Container Resource Snapshot ==="
docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}" $expectedContainers

if ($failed -gt 0) {
    Write-Error "Health check failed ($failed check(s) failed)."
    exit 1
}
Write-Host "`nAll required checks PASSED."
