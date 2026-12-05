# ==============================================================================
# SafeURL - Master Startup Script (Windows PowerShell)
# Starts FastAPI backend (port 8001) & React Dashboard (port 3000 / 8001)
# ==============================================================================

$ErrorActionPreference = "Continue"

Write-Host ""
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "   SafeURL - Intelligent Phishing URL Detection System (v2.0.0)" -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host ""

$ProjectRoot = $PSScriptRoot
$VenvPython = Join-Path $ProjectRoot "backend\venv\Scripts\python.exe"
$VenvPythonW = Join-Path $ProjectRoot "backend\venv\Scripts\pythonw.exe"
$BackendDir = Join-Path $ProjectRoot "backend"
$DashboardDir = Join-Path $ProjectRoot "dashboard"

# Determine launcher executable
$Launcher = if (Test-Path $VenvPythonW) { $VenvPythonW } else { $VenvPython }

# 1. Dependency and Environment Verification
if (-not (Test-Path $VenvPython)) {
    Write-Host "[ERROR] Virtual environment not found at backend\venv!" -ForegroundColor Red
    Write-Host "Please create it using: python -m venv backend\venv" -ForegroundColor Yellow
    Write-Host "Then install dependencies: backend\venv\Scripts\pip install -r requirements.txt" -ForegroundColor Yellow
    exit 1
}

Write-Host "[1/4] Verifying Python Virtual Environment..." -ForegroundColor Green
$VerCheck = & $VenvPython -c "import fastapi, uvicorn, lightgbm, pydantic, joblib; print('Dependencies OK')" 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "[ERROR] Missing critical Python dependencies in backend\venv:" -ForegroundColor Red
    Write-Host $VerCheck -ForegroundColor Yellow
    Write-Host "Please install them via: backend\venv\Scripts\pip install -r requirements.txt" -ForegroundColor Yellow
    exit 1
}
Write-Host "      Dependencies verified successfully." -ForegroundColor Gray

# 2. Check and Start FastAPI Backend on Port 8001
Write-Host "[2/4] Checking Backend Port (8001)..." -ForegroundColor Green
$BackendConn = Get-NetTCPConnection -LocalPort 8001 -State Listen -ErrorAction SilentlyContinue

if ($BackendConn) {
    $BackendPID = $BackendConn.OwningProcess | Select-Object -First 1
    Write-Host "      Backend is ALREADY RUNNING on http://127.0.0.1:8001 (PID: $BackendPID)." -ForegroundColor Yellow
} else {
    Write-Host "      Launching FastAPI Backend on http://127.0.0.1:8001..." -ForegroundColor Gray
    $BackendLog = Join-Path $ProjectRoot "backend.log"
    $BackendErr = Join-Path $ProjectRoot "backend_err.log"
    $BackendProc = Start-Process -FilePath $VenvPython `
        -ArgumentList "-m uvicorn backend.api:app --host 127.0.0.1 --port 8001" `
        -WorkingDirectory $ProjectRoot `
        -RedirectStandardOutput $BackendLog `
        -RedirectStandardError $BackendErr `
        -WindowStyle Hidden `
        -PassThru
    Start-Sleep -Seconds 2
    Write-Host "      Backend started successfully (PID: $($BackendProc.Id))." -ForegroundColor Gray
}

# 3. Check and Start Standalone Dashboard Server on Port 3000
Write-Host "[3/4] Checking Dashboard Server (Port 3000)..." -ForegroundColor Green
$DashConn = Get-NetTCPConnection -LocalPort 3000 -State Listen -ErrorAction SilentlyContinue

if ($DashConn) {
    $DashPID = $DashConn.OwningProcess | Select-Object -First 1
    Write-Host "      Dashboard standalone server is ALREADY RUNNING on port 3000 (PID: $DashPID)." -ForegroundColor Yellow
} else {
    Write-Host "      Launching Standalone Dashboard on http://127.0.0.1:3000..." -ForegroundColor Gray
    $DashLog = Join-Path $ProjectRoot "dashboard.log"
    $DashErr = Join-Path $ProjectRoot "dashboard_err.log"
    $DashProc = Start-Process -FilePath $VenvPython `
        -ArgumentList "-m http.server 3000 -b 127.0.0.1 --directory `"$DashboardDir`"" `
        -WorkingDirectory $ProjectRoot `
        -RedirectStandardOutput $DashLog `
        -RedirectStandardError $DashErr `
        -WindowStyle Hidden `
        -PassThru
    Start-Sleep -Seconds 1
    Write-Host "      Standalone Dashboard started (PID: $($DashProc.Id))." -ForegroundColor Gray
}

# 4. Display Status & Active URLs
Write-Host ""
Write-Host "[4/4] SafeURL System Services are Active!" -ForegroundColor Green
Write-Host "------------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  * React Dashboard (Integrated): " -NoNewline -ForegroundColor White
Write-Host "http://127.0.0.1:8001/dashboard" -ForegroundColor Cyan
Write-Host "  * React Dashboard (Standalone): " -NoNewline -ForegroundColor White
Write-Host "http://127.0.0.1:3000" -ForegroundColor Cyan
Write-Host "  * Backend API Root:            " -NoNewline -ForegroundColor White
Write-Host "http://127.0.0.1:8001" -ForegroundColor Cyan
Write-Host "  * Swagger API Documentation:   " -NoNewline -ForegroundColor White
Write-Host "http://127.0.0.1:8001/docs" -ForegroundColor Cyan
Write-Host "  * API Health Telemetry:        " -NoNewline -ForegroundColor White
Write-Host "http://127.0.0.1:8001/health" -ForegroundColor Cyan
Write-Host "------------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "  * Chrome Extension Location:   " -NoNewline -ForegroundColor White
Write-Host (Join-Path $ProjectRoot "extension") -ForegroundColor Yellow
Write-Host "    (Load via chrome://extensions -> 'Developer mode' -> 'Load unpacked')" -ForegroundColor DarkGray
Write-Host "------------------------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "To safely stop all services, run: .\stop_safeurl.ps1" -ForegroundColor Gray
Write-Host ""
