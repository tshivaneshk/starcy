<#
  Starcy Windows setup. Safe to run again; it skips what is already present.
  -InstallPrereqs : install Git, Python, JDK, Rust, CMake, Ninja, VS Build Tools and CLI tools with winget
  -SkipBlutter    : skip Flutter support
  -SkipBuild      : skip cargo build
#>
[CmdletBinding()]
param([switch]$InstallPrereqs, [switch]$SkipBlutter, [switch]$SkipBuild)

$ErrorActionPreference = "Continue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Root  = Split-Path -Parent $MyInvocation.MyCommand.Path
$Tools = Join-Path $Root "tools"
Set-Location $Root
New-Item -ItemType Directory -Force $Tools | Out-Null
$Problems = New-Object System.Collections.Generic.List[string]

function Step($t) { Write-Host "`n==> $t" -ForegroundColor Cyan }
function Has($c)  { [bool](Get-Command $c -ErrorAction SilentlyContinue) }
function Problem($m) { $Problems.Add($m); Write-Host "  [!] $m" -ForegroundColor Yellow }

function Winget-Install($id, $extra) {
    if (-not (Has winget)) { Problem "winget not found; install $id by hand"; return }
    $a = @("install","--id",$id,"-e","--accept-package-agreements","--accept-source-agreements")
    if ($extra) { $a += $extra }
    & winget @a
}

function Get-ReleaseAsset($repo, $pattern, $dest) {
    try {
        $rel = Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest" -Headers @{ "User-Agent" = "starcy-setup" }
        $asset = $rel.assets | Where-Object { $_.name -match $pattern } | Select-Object -First 1
        if (-not $asset) { Problem "No release file matching $pattern in $repo"; return $false }
        Invoke-WebRequest $asset.browser_download_url -OutFile $dest -UseBasicParsing
        return $true
    } catch { Problem "Download from $repo failed: $_"; return $false }
}

if ($InstallPrereqs) {
    Step "Installing prerequisites"
    if (-not (Has git))    { Winget-Install "Git.Git" }
    if (-not (Has python)) { Winget-Install "Python.Python.3.13" }
    if (-not (Has java))   { Winget-Install "EclipseAdoptium.Temurin.21.JDK" }
    if (-not (Has cargo))  { Winget-Install "Rustlang.Rustup" }
    if (-not (Has gitleaks))    { Winget-Install "Gitleaks.Gitleaks" }
    if (-not (Has syft))        { Winget-Install "Anchore.Syft" }
    if (-not (Has osv-scanner)) { Winget-Install "Google.OSVScanner" }
    if (-not (Has dot))         { Winget-Install "Graphviz.Graphviz" }
    if (-not $SkipBlutter) {
        if (-not (Has cmake)) { Winget-Install "Kitware.CMake" }
        if (-not (Has ninja)) { Winget-Install "Ninja-build.Ninja" }
        Winget-Install "Microsoft.VisualStudio.2022.BuildTools" @("--override", "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended")
    }
    Write-Host "Open a NEW terminal and run setup.ps1 again if a command below is reported missing." -ForegroundColor Yellow
}

Step "Checking runtimes"
foreach ($c in "git","python","java","cargo") { if (-not (Has $c)) { Problem "$c is not on PATH" } }
if (-not (Has python)) { Write-Host "Python is required. Stopping." -ForegroundColor Red; exit 1 }

Step "Python packages"
python -m pip install -r (Join-Path $Root "requirements.txt")
if ($LASTEXITCODE -ne 0) { Problem "pip install failed" }

Step "JADX"
if (-not (Test-Path (Join-Path $Tools "jadx\bin\jadx.bat"))) {
    $zip = Join-Path $env:TEMP "jadx.zip"
    if (Get-ReleaseAsset "skylot/jadx" '^jadx-[\d\.]+\.zip$' $zip) {
        Expand-Archive $zip (Join-Path $Tools "jadx") -Force
    }
}

Step "Apktool"
$apkDir = Join-Path $Tools "apktool"
if (-not (Test-Path (Join-Path $apkDir "*.jar"))) {
    New-Item -ItemType Directory -Force $apkDir | Out-Null
    if (Get-ReleaseAsset "iBotPeaches/Apktool" '^apktool_[\d\.]+\.jar$' (Join-Path $apkDir "apktool.jar")) {
        Set-Content (Join-Path $apkDir "apktool.bat") '@java -jar "%~dp0apktool.jar" %*' -Encoding ASCII
    }
}

Step "apkleaks Windows quoting fix"
$patch = @'
import os, shutil, apkleaks.apkleaks as m
p = m.__file__
s = open(p, encoding="utf-8").read()
new = "os.system('\"' + comm + '\"' if os.name == \"nt\" else comm)"
if new in s:
    print("already patched")
elif s.count("os.system(comm)") == 1:
    shutil.copyfile(p, p + ".bak")
    open(p, "w", encoding="utf-8", newline="").write(s.replace("os.system(comm)", new))
    print("patched", p)
else:
    raise SystemExit("unexpected apkleaks source; not patched")
'@
$tmp = Join-Path $env:TEMP "starcy_patch_apkleaks.py"
Set-Content $tmp $patch -Encoding ASCII
python $tmp
if ($LASTEXITCODE -ne 0) { Problem "apkleaks was not patched" }

if (Has freshquark) { Step "Quark rules"; freshquark }

if (-not $SkipBlutter) {
    Step "Blutter (Flutter apps), pinned to upstream PR 229 commit acc71f6"
    $bl = Join-Path $Tools "blutter"
    if (-not (Test-Path (Join-Path $bl "blutter.py"))) {
        git clone https://github.com/worawit/blutter.git $bl
        git -C $bl fetch origin pull/229/head
        git -C $bl checkout --detach acc71f6
    }
    $head = git -C $bl rev-parse --short=7 HEAD
    if ($head -ne "acc71f6") {
        Problem "tools\blutter is at '$head', not acc71f6. Rename that folder and run setup again."
    } else {
        Push-Location $bl
        python scripts\init_env_win.py
        if ($LASTEXITCODE -ne 0) { Problem "Blutter init failed" }
        Pop-Location
    }
}

Step "Launcher starcy.cmd"
$cmd = @'
@echo off
setlocal
if defined VSCMD_VER goto run
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto run
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if defined VSDIR call "%VSDIR%\VC\Auxiliary\Build\vcvars64.bat" >nul
:run
pushd "%~dp0"
"%~dp0target\release\starcy.exe" %*
set "RC=%ERRORLEVEL%"
popd
exit /b %RC%
'@
Set-Content (Join-Path $Root "starcy.cmd") $cmd -Encoding ASCII

if (-not $SkipBuild) {
    Step "Building"
    cargo build --release
    if ($LASTEXITCODE -ne 0) { Problem "cargo build failed" }
}

Step "Tool check"
if (Test-Path "target\release\starcy.exe") { & ".\starcy.cmd" doctor }

if ($Problems.Count) {
    Write-Host "`nFinished with problems:" -ForegroundColor Yellow
    $Problems | ForEach-Object { Write-Host " - $_" }
    exit 1
}
Write-Host "`nReady. Scan with:  .\starcy.cmd scan `"C:\full\path\app.apk`" --out out --config starcy.toml" -ForegroundColor Green
