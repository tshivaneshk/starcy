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

function Get-PinnedAsset([string]$Url, [string]$ExpectedSha256, [string]$Dest) {
    $tmp = "$Dest.download.tmp"
    try {
        if (-not $Url.StartsWith("https://")) {
            Problem "Refusing non-HTTPS tool URL: $Url"
            return $false
        }
        if ($ExpectedSha256 -notmatch '^[a-fA-F0-9]{64}$') {
            Problem "Refusing download without valid 64-hex SHA-256 digest: $Url"
            return $false
        }
        Invoke-WebRequest -Uri $Url -OutFile $tmp -UseBasicParsing
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $tmp).Hash.ToLowerInvariant()
        $expected = $ExpectedSha256.ToLowerInvariant()
        if ($actual -ne $expected) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
            Problem "SHA-256 mismatch for $Url (expected $expected, got $actual)"
            return $false
        }
        Move-Item -LiteralPath $tmp -Destination $Dest -Force
        return $true
    } catch {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        Problem "Download from $Url failed: $_"
        return $false
    }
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

Step "JADX (pinned 1.5.7)"
if (-not (Test-Path (Join-Path $Tools "jadx\bin\jadx.bat"))) {
    $zip = Join-Path $env:TEMP "starcy_jadx_1.5.7.zip"
    if (Get-PinnedAsset "https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip" "1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3" $zip) {
        Expand-Archive -LiteralPath $zip -DestinationPath (Join-Path $Tools "jadx") -Force
        Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
    }
}

Step "Apktool (pinned 3.0.3)"
$apkDir = Join-Path $Tools "apktool"
if (-not (Test-Path (Join-Path $apkDir "*.jar"))) {
    New-Item -ItemType Directory -Force $apkDir | Out-Null
    if (Get-PinnedAsset "https://github.com/iBotPeaches/Apktool/releases/download/v3.0.3/apktool_3.0.3.jar" "dbf930b076c6b9be08d57c449cacefc3bdd6b71ebd59b3066fc0e1f5b14f9423" (Join-Path $apkDir "apktool.jar")) {
        Set-Content (Join-Path $apkDir "apktool.bat") '@java -jar "%~dp0apktool.jar" %*' -Encoding ASCII
    }
}

Step "apkleaks safe subprocess.run patch (fixes command injection)"
$patch = @'
import re, shutil, apkleaks.apkleaks as m
p = m.__file__
s = open(p, encoding="utf-8").read()
safe_call = "import subprocess\n\t\tsubprocess.run(args, check=False)"
if "subprocess.run(args, check=False)" in s:
    print("already patched safely")
else:
    old_block = re.compile(
        r'comm\s*=\s*"%s"\s*%\s*\(" "\.join\(quote\(arg\)\s*for\s*arg\s*in\s*args\)\)\s*'
        r'comm\s*=\s*comm\.replace\([^)]+\)\s*'
        r'os\.system\([^\n]+\)',
        re.MULTILINE,
    )
    if old_block.search(s):
        shutil.copyfile(p, p + ".bak")
        s_new = old_block.sub(safe_call, s, count=1)
        open(p, "w", encoding="utf-8", newline="").write(s_new)
        print("patched safely", p)
    elif s.count("os.system(comm)") == 1:
        shutil.copyfile(p, p + ".bak")
        open(p, "w", encoding="utf-8", newline="").write(s.replace("os.system(comm)", "import subprocess; subprocess.run(args, check=False)"))
        print("patched safely", p)
    else:
        raise SystemExit("unexpected apkleaks source; not patched")
'@
$tmp = Join-Path $env:TEMP "starcy_patch_apkleaks.py"
Set-Content $tmp $patch -Encoding ASCII
python $tmp
Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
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
