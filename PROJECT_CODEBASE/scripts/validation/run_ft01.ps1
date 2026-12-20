<#
.SYNOPSIS
  Executes Feasibility Gate FT-01 end-to-end and saves redacted evidence under reports/evidence/ft01/.
#>
$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$EvidenceDir = Join-Path $RepoRoot "reports\evidence\ft01"
New-Item -ItemType Directory -Force -Path $EvidenceDir | Out-Null

$PythonExe = "python"

Write-Host "=== FT-01 Step 1/4: 100-Request Healthy Trace & Log Correlation ==="
& $PythonExe (Join-Path $RepoRoot "experiments\driver\load_driver.py") healthy-chain --count 100 --event-id evt-001 --output (Join-Path $EvidenceDir "healthy_100_evidence.json")
$healthyExit = $LASTEXITCODE

Write-Host "`n=== FT-01 Step 2/4: C5 Concurrent Same-Seat & Idempotency Integrity ==="
& $PythonExe (Join-Path $RepoRoot "experiments\driver\load_driver.py") c5-integrity --event-id evt-004 --seat-id S-001 --output (Join-Path $EvidenceDir "c5_evidence.json")
$c5Exit = $LASTEXITCODE

Write-Host "`n=== FT-01 Step 3/4: F1 Genuine Small-Pool Exhaustion ==="
& $PythonExe (Join-Path $RepoRoot "experiments\scenarios\f1_pool_exhaustion.py") --rps 12 --duration 22 --event-id evt-002 --output (Join-Path $EvidenceDir "f1_evidence.json")
$f1Exit = $LASTEXITCODE

Write-Host "`n=== FT-01 Step 4/4: F3 Genuine PostgreSQL Row-Lock Contention ==="
& $PythonExe (Join-Path $RepoRoot "experiments\scenarios\f3_db_lock_contention.py") --rps 8 --duration 18 --event-id evt-003 --output (Join-Path $EvidenceDir "f3_evidence.json")
$f3Exit = $LASTEXITCODE

$summary = [ordered]@{
    gate = "FT-01"
    executed_at_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    healthy_100_passed = ($healthyExit -eq 0)
    c5_integrity_passed = ($c5Exit -eq 0)
    f1_pool_exhaustion_passed = ($f1Exit -eq 0)
    f3_db_lock_contention_passed = ($f3Exit -eq 0)
    overall_passed = ($healthyExit -eq 0 -and $c5Exit -eq 0 -and $f1Exit -eq 0 -and $f3Exit -eq 0)
}
$summaryPath = Join-Path $EvidenceDir "ft01_summary.json"
$summaryJson = ($summary | ConvertTo-Json -Depth 4) + "`n"
[System.IO.File]::WriteAllText($summaryPath, $summaryJson, [System.Text.UTF8Encoding]::new($false))
Write-Host "`n=== FT-01 Summary saved to $summaryPath ==="
Get-Content $summaryPath

if (-not $summary.overall_passed) {
    exit 1
}
