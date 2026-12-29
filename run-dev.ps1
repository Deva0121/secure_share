# Create the venv, install, run tests, then start the dev portal on http://127.0.0.1:8080
$ErrorActionPreference = "Stop"
if (-not (Test-Path .venv)) { py -3.10 -m venv .venv }
.\.venv\Scripts\python -m pip install -q -e .[dev]
.\.venv\Scripts\python -m pytest
if ($LASTEXITCODE -ne 0) { Write-Error "Tests failed; not starting the portal." }
$env:PYTHONPATH = "$PWD\backend"
$env:SSD_PORTAL_CONFIG = "$PWD\config\portal-dev.toml"
$env:SSD_ALLOW_DEV_LOGIN = "1"
.\.venv\Scripts\python -m ssd.portal
