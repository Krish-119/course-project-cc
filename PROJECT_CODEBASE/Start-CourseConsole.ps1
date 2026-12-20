# Start the working tree against the existing course cluster. No deployment changes.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$env:VITE_PROXY_TARGET = 'http://127.0.0.1:18760'
function Test-CourseReady {
    try { return (Invoke-RestMethod "$env:VITE_PROXY_TARGET/health/ready" -TimeoutSec 2).database -eq 'ops_db' }
    catch { return $false }
}
$forward = $null
try {
    if (!(Test-CourseReady)) {
        $forward = Start-Process kubectl -ArgumentList '--kubeconfig','tmp/aiops-course-local/kubeconfig','-n','aiops-platform','port-forward','svc/operations-console','18760:80','--address','127.0.0.1' -PassThru -WindowStyle Hidden
        foreach ($attempt in 1..15) {
            Start-Sleep -Seconds 1
            if ($forward.HasExited) { throw 'Course port forward failed. Check the cluster and port 18760.' }
            if (Test-CourseReady) { break }
        }
        if (!(Test-CourseReady)) { throw 'Course API unavailable.' }
    }
    Set-Location console
    & npm.cmd run dev -- --host 127.0.0.1 --port 5186 --strictPort
    if ($LASTEXITCODE) { throw 'Console startup failed.' }
} finally {
    if ($forward -and !$forward.HasExited) { $forward.Kill() }
    Set-Location $PSScriptRoot
}
