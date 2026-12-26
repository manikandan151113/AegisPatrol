# Start the AegisPatrol backend (127.0.0.1:8000) and dashboard (127.0.0.1:5173) for local development.
# Usage, from the repository root:  powershell -ExecutionPolicy Bypass -File scripts\run-dev.ps1
# Both servers bind to loopback only. Press Ctrl+C to stop the dashboard; the backend window closes with it.

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root ".venv\Scripts\python.exe"

if (-not (Test-Path $python)) {
    Write-Host "No .venv found. Set it up first:" -ForegroundColor Yellow
    Write-Host "  python -m venv .venv"
    Write-Host "  .venv\Scripts\pip install -r requirements.txt -r backend\investigation\requirements.txt -r backend\orchestration\requirements.txt"
    Write-Host "  .venv\Scripts\python -m playwright install chromium"
    exit 1
}
if (-not (Test-Path (Join-Path $root "frontend\node_modules"))) {
    Write-Host "Installing dashboard dependencies..."
    Push-Location (Join-Path $root "frontend"); npm ci; Pop-Location
}

$backend = Start-Process -FilePath $python -WorkingDirectory $root -PassThru -NoNewWindow `
    -ArgumentList "-m", "uvicorn", "backend.orchestration.app:app", "--host", "127.0.0.1", "--port", "8000"
try {
    Write-Host "Backend:   http://127.0.0.1:8000/docs"
    Write-Host "Dashboard: http://127.0.0.1:5173"
    Push-Location (Join-Path $root "frontend")
    npm run dev
}
finally {
    Pop-Location
    if (-not $backend.HasExited) { Stop-Process -Id $backend.Id }
}
