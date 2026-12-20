<#
.SYNOPSIS
    Bootstraps the Starcy workspace on Windows (runtimes, Python sidecars, release build, and tool doctor).
.PARAMETER SkipPython
    Skip installing Python dependencies from requirements.txt.
.PARAMETER SkipBuild
    Skip running `cargo build --release`.
.PARAMETER InstallCliTools
    Also install optional CLI tools via winget (Gitleaks, Graphviz, Syft, OSV-Scanner, Rizin).
#>
[CmdletBinding()]
param(
    [switch]$SkipPython,
    [switch]$SkipBuild,
    [switch]$InstallCliTools
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

function Write-Step($Title) {
    Write-Host "`n==> $Title" -ForegroundColor Cyan
}

function Write-Ok($Msg) {
    Write-Host "  [ OK ] $Msg" -ForegroundColor Green
}

function Write-Warn($Msg) {
    Write-Host "  [WARN] $Msg" -ForegroundColor Yellow
}

function Write-Fail($Msg) {
    Write-Host "  [FAIL] $Msg" -ForegroundColor Red
}

Write-Host "Starcy Windows Setup" -ForegroundColor White
Write-Host "Workspace: $RepoRoot"

# 1. Check required runtimes
Write-Step "Checking required runtimes"

$hasCargo = [bool](Get-Command cargo -ErrorAction SilentlyContinue)
if ($hasCargo) {
    $rustcVer = (rustc --version 2>&1)
    Write-Ok "Rust toolchain: $rustcVer"
} else {
    Write-Fail "cargo not found. Install Rust from https://rustup.rs/ and re-run setup.ps1."
    exit 1
}

$hasPython = [bool](Get-Command python -ErrorAction SilentlyContinue)
if ($hasPython) {
    $pyVer = (python --version 2>&1)
    Write-Ok "Python: $pyVer"
} else {
    Write-Warn "python not found. Install Python 3.10+ for sidecars (androguard, lief, quark, semgrep)."
}

$hasJava = [bool](Get-Command java -ErrorAction SilentlyContinue)
if ($hasJava) {
    $javaVer = ((java -version 2>&1) | Select-Object -First 1)
    Write-Ok "Java: $javaVer"
} else {
    Write-Warn "java not found. Install OpenJDK 17+ (e.g. winget install EclipseAdoptium.Temurin.21.JDK) for jadx/apktool/apksigner."
}

# 2. Install Python dependencies
if (-not $SkipPython -and $hasPython) {
    Write-Step "Installing Python dependencies from requirements.txt"
    python -m pip install --upgrade pip --quiet
    python -m pip install -r (Join-Path $RepoRoot "requirements.txt")
    if ($LASTEXITCODE -eq 0) {
        Write-Ok "Python packages installed."
    } else {
        Write-Warn "pip install exited with code $LASTEXITCODE; continuing."
    }

    if (Get-Command freshquark -ErrorAction SilentlyContinue) {
        Write-Step "Downloading Quark Engine rules (freshquark)"
        freshquark
        if ($LASTEXITCODE -eq 0) {
            Write-Ok "Quark rules updated."
        } else {
            Write-Warn "freshquark exited with code $LASTEXITCODE; continuing."
        }
    }
} elseif ($SkipPython) {
    Write-Step "Skipping Python dependencies (-SkipPython)"
}

# 3. Optional winget CLI tools
if ($InstallCliTools) {
    Write-Step "Installing optional CLI tools via winget"
    $wingetPkgs = @(
        "Gitleaks.Gitleaks",
        "Graphviz.Graphviz",
        "Anchore.Syft",
        "Google.OSVScanner",
        "Rizin.Rizin"
    )
    foreach ($pkg in $wingetPkgs) {
        Write-Host "  Installing $pkg..."
        winget install --id $pkg -e --accept-package-agreements --accept-source-agreements --silent
        if ($LASTEXITCODE -eq 0) {
            Write-Ok "$pkg installed (or already up to date)."
        } else {
            Write-Warn "$pkg returned exit code $LASTEXITCODE."
        }
    }
}

# 4. Build Starcy release binary
$ExePath = Join-Path $RepoRoot "target\release\starcy.exe"
if (-not $SkipBuild) {
    Write-Step "Building Starcy release binary (cargo build --release)"
    cargo build --release
    if ($LASTEXITCODE -ne 0) {
        Write-Fail "cargo build --release failed."
        exit 1
    }
    if (Test-Path $ExePath) {
        $sizeMb = [math]::Round((Get-Item $ExePath).Length / 1MB, 1)
        Write-Ok "Built $ExePath ($sizeMb MB)"
    }
} elseif (Test-Path $ExePath) {
    Write-Step "Skipping build (-SkipBuild); using existing $ExePath"
} else {
    Write-Fail "No binary at $ExePath and -SkipBuild was passed."
    exit 1
}

# 5. Run starcy doctor
Write-Step "Running tool check (starcy.exe doctor)"
& $ExePath doctor
$doctorExit = $LASTEXITCODE

Write-Host "`n============================================================" -ForegroundColor Cyan
Write-Host "Setup complete (doctor exit code: $doctorExit)" -ForegroundColor White
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host @"

How to scan an APK:
  .\target\release\starcy.exe scan "C:\path\to\app.apk" --out out\my-scan

Fast scan (skips heavy decompilers):
  .\target\release\starcy.exe scan "C:\path\to\app.apk" --out out\my-scan --profile quick

Deep scan (adds FlowDroid + Ghidra/Rizin):
  .\target\release\starcy.exe scan "C:\path\to\app.apk" --out out\my-scan --deep

View the report:
  Start-Process out\my-scan\report.html          # offline report
  .\target\release\starcy.exe serve out\my-scan  # interactive local server (127.0.0.1)

Optional JADX protocol handler (no admin required):
  .\target\release\starcy.exe register-protocol
"@
