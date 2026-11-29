# OfferTrust — Windows 11 Single-Command Local Startup Script
param(
    [switch]$SeedDemo = $true,
    [int]$Port = 8000
)

$ErrorActionPreference = "Stop"
Write-Host "=== OfferTrust — Verified Recruitment Intelligence ===" -ForegroundColor Green

# 1. Check Python 3
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Host "[ERROR] Python 3.10+ is required. Install from https://www.python.org/downloads/ and add to PATH." -ForegroundColor Red
    exit 1
}

$pyVer = python --version
Write-Host "[OK] Found $pyVer" -ForegroundColor Cyan

# 2. Setup virtual environment if missing
if (-not (Test-Path ".venv")) {
    Write-Host "[INFO] Creating Python virtual environment (.venv)..." -ForegroundColor Yellow
    python -m venv .venv
}

$venvPy = ".\.venv\Scripts\python.exe"
$venvPip = ".\.venv\Scripts\pip.exe"

Write-Host "[INFO] Installing/verifying Python dependencies..." -ForegroundColor Yellow
& $venvPip install -q -r requirements.txt

# 3. Copy .env.example if .env does not exist
if (-not (Test-Path ".env") -and (Test-Path ".env.example")) {
    Copy-Item ".env.example" ".env"
    Write-Host "[OK] Created local .env from .env.example" -ForegroundColor Cyan
}

# 4. Run database migrations & optional synthetic demo seeding
$env:PYTHONPATH = "$PWD\backend"
$env:OFFERTRUST_PORT = "$Port"
$env:OFFERTRUST_PUBLIC_URL = "http://127.0.0.1:$Port"
$env:OFFERTRUST_AUTO_SEED = if ($SeedDemo) { "1" } else { "0" }

Write-Host "[INFO] Running database migrations..." -ForegroundColor Yellow
& $venvPy -c "from app.core.migrations import run_migrations; print('Migrations:', run_migrations())"

if ($SeedDemo) {
    Write-Host "[INFO] Initializing clearly labelled synthetic demo data..." -ForegroundColor Yellow
    & $venvPy -c "from app.services.seed_demo import seed_demo_data; print('Demo Seed:', seed_demo_data())"
}

Write-Host ""
Write-Host "OfferTrust is starting locally (bound to 127.0.0.1 only):" -ForegroundColor Green
Write-Host "  Frontend Web App : http://127.0.0.1:$Port" -ForegroundColor White
Write-Host "  Backend API Base : http://127.0.0.1:$Port/api/v1" -ForegroundColor White
Write-Host "  Swagger API Docs : http://127.0.0.1:$Port/docs" -ForegroundColor White
Write-Host ""

& $venvPy -m uvicorn app.main:app --host 127.0.0.1 --port $Port --app-dir backend
