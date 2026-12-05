# ==============================================================================
# SafeURL - Shutdown Script (Windows PowerShell)
# Safely terminates background FastAPI (8001) and Dashboard (3000) processes
# ==============================================================================

$ErrorActionPreference = "Continue"

Write-Host ""
Write-Host "Stopping SafeURL services..." -ForegroundColor Cyan

$Ports = @(8001, 3000)
$StoppedCount = 0

foreach ($Port in $Ports) {
    $Conns = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    if ($Conns) {
        $PIDs = $Conns.OwningProcess | Select-Object -Unique
        foreach ($ProcessId in $PIDs) {
            try {
                $Proc = Get-Process -Id $ProcessId -ErrorAction Stop
                Stop-Process -Id $ProcessId -Force
                Write-Host "  * Stopped process '$($Proc.ProcessName)' (PID: $ProcessId) on port $Port." -ForegroundColor Green
                $StoppedCount++
            } catch {
                Write-Host "  ! Could not terminate PID $ProcessId on port ${Port}: $_" -ForegroundColor Yellow
            }
        }
    } else {
        Write-Host "  * No active listeners found on port $Port." -ForegroundColor Gray
    }
}

if ($StoppedCount -gt 0) {
    Write-Host "All SafeURL background services have been stopped successfully." -ForegroundColor Green
} else {
    Write-Host "No running SafeURL services were detected." -ForegroundColor Yellow
}
Write-Host ""

