# Lance tout le projet depuis PowerShell :  .\run_all.ps1   (ou  .\run_all.ps1 demo)
# Si l'execution de scripts est bloquee :  Set-ExecutionPolicy -Scope Process Bypass
Set-Location $PSScriptRoot
if (-not (Test-Path .venv)) { python -m venv .venv }
& .\.venv\Scripts\python.exe -m pip install -q -r requirements.txt
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installation des dependances echouee : verifie que requirements.txt est dans CE dossier." -ForegroundColor Red
    exit 1
}
& .\.venv\Scripts\python.exe run_all.py @args
