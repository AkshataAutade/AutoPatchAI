# AutoPatch AI - Quick Start Script
# Starts both the Python API backend and Vite React frontend
# Usage: Right-click -> Run with PowerShell, OR: powershell -ExecutionPolicy Bypass -File start.ps1

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

Write-Host ""
Write-Host "=====================================================" -ForegroundColor Cyan
Write-Host "  AutoPatch AI - Starting Development Servers" -ForegroundColor Cyan
Write-Host "=====================================================" -ForegroundColor Cyan
Write-Host ""

# Start Python API server in a new window
Write-Host "[1/2] Starting Python API server on http://localhost:8765 ..." -ForegroundColor Yellow
$apiProc = Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$Root'; python -m autopatch --serve --port 8765" -PassThru

Start-Sleep 2

# Start Vite dev server in a new window
Write-Host "[2/2] Starting React Vite dev server on http://localhost:5173 ..." -ForegroundColor Yellow
$viteProc = Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$Root'; npm --prefix web run dev" -PassThru

Start-Sleep 3

Write-Host ""
Write-Host "=====================================================" -ForegroundColor Green
Write-Host "  READY! Open your browser:" -ForegroundColor Green
Write-Host ""
Write-Host "  Dashboard:   http://localhost:5173" -ForegroundColor White
Write-Host "  API Backend: http://localhost:8765/api/health" -ForegroundColor White
Write-Host ""
Write-Host "  Press Enter here to stop both servers..." -ForegroundColor Gray
Write-Host "=====================================================" -ForegroundColor Green

# Open browser
Start-Sleep 2
Start-Process "http://localhost:5173"

Read-Host

# Cleanup
Write-Host "Stopping servers..." -ForegroundColor Yellow
Stop-Process -Id $apiProc.Id -Force -ErrorAction SilentlyContinue
Stop-Process -Id $viteProc.Id -Force -ErrorAction SilentlyContinue
Write-Host "Done." -ForegroundColor Green

