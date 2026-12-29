# Set up .venv, install, run the tests, then start the dev portal on http://127.0.0.1:8080
# If .venv points to a Python that was moved or removed, it is rebuilt automatically.
# Add -SkipTests to start faster once the tests have passed.
param([switch]$SkipTests)
Set-Location $PSScriptRoot
$check = "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
$venvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"

function Test-Python([string]$Exe, [string[]]$Pre = @()) {
    if (-not (Get-Command $Exe -ErrorAction SilentlyContinue)) { return $false }
    try { & $Exe @Pre -c $check 2>&1 | Out-Null; return ($LASTEXITCODE -eq 0) } catch { return $false }
}

function Stop-WithMessage([string]$Text) {
    Write-Host ""
    Write-Host $Text -ForegroundColor Red
    exit 1
}

if (-not (Test-Python $venvPython)) {
    $exe = $null; $pre = @()
    if (Test-Python "py" @("-3")) { $exe = "py"; $pre = @("-3") }
    elseif (Test-Python "python") { $exe = "python" }
    elseif ($env:LOCALAPPDATA) {
        $found = Get-ChildItem (Join-Path $env:LOCALAPPDATA "Programs\Python\Python3*\python.exe") -ErrorAction SilentlyContinue |
            Where-Object { Test-Python $_.FullName } | Select-Object -Last 1
        if ($found) { $exe = $found.FullName }
    }
    if (-not $exe) {
        Stop-WithMessage "Python 3.10 or newer was not found. Install it from https://www.python.org/downloads/ and run this script again."
    }
    Write-Host "Setting up .venv with: $exe $pre"
    & $exe @pre -m venv --clear .venv
    if ($LASTEXITCODE -ne 0 -or -not (Test-Python $venvPython)) {
        Stop-WithMessage "Could not create .venv. Close any program using that folder, then run this script again."
    }
}

Write-Host "Installing packages (the first run can take a few minutes)..."
& $venvPython -m pip install -q --disable-pip-version-check -e ".[dev]"
if ($LASTEXITCODE -ne 0) { Stop-WithMessage "Package installation failed. The reason is shown above." }

if (-not $SkipTests) {
    Write-Host "Running tests..."
    & $venvPython -m pytest
    if ($LASTEXITCODE -ne 0) { Stop-WithMessage "Tests failed; not starting the portal." }
}

$env:PYTHONPATH = Join-Path $PSScriptRoot "backend"
$env:SSD_PORTAL_CONFIG = Join-Path $PSScriptRoot "config\portal-dev.toml"
$env:SSD_ALLOW_DEV_LOGIN = "1"
Write-Host "Starting Secure Share at http://127.0.0.1:8080 (press Ctrl+C to stop)" -ForegroundColor Green
& $venvPython -m ssd.portal
