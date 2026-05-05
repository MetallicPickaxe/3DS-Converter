#requires -Version 5.1
<#
.SYNOPSIS
  Publish a self-contained Native AOT build of 3ds2cia plus the run.ps1 wrapper
  into <repoRoot>/publish/.

.DESCRIPTION
  Output layout (single shippable folder):
    <repoRoot>/publish/3ds2cia.exe   single self-contained native exe (~few MB)
    <repoRoot>/publish/run.ps1       wrapper script (auto-detects this layout)
    <repoRoot>/publish/README.md     (copied if present at repo root)
    <repoRoot>/publish/LICENSE       (copied if present at repo root)

  The .exe needs no .NET runtime on the target machine. Drop boot9.bin /
  seeddb.bin under <publish>/Resource/Key/<console-name>/ and you have a
  portable converter.

.PARAMETER Rid
  RuntimeIdentifier passed to dotnet publish. Defaults to win-x64. Override for
  cross-publish (e.g. linux-x64 / osx-arm64); Native AOT cross-compile from
  Windows is limited though, so usually you want to publish from the target OS.

.EXAMPLE
  pwsh .\scripts\publish.ps1
  pwsh .\scripts\publish.ps1 -Rid linux-x64
#>
[CmdletBinding()]
param(
    [string] $Rid = 'win-x64',

    # Force a specific publish mode. Default 'Auto' tries Native AOT first and
    # falls back to self-contained single-file if the AOT toolchain (MSVC link.exe
    # via vswhere.exe) isn't available on the PATH.
    [ValidateSet('Auto', 'Aot', 'SelfContained')]
    [string] $Mode = 'Auto'
)

$ErrorActionPreference = 'Stop'

$scriptDir   = $PSScriptRoot                            # /3DS Converter/scripts
$projectDir  = Split-Path -LiteralPath $scriptDir       # /3DS Converter
$repoRoot    = Split-Path -LiteralPath $projectDir      # repo root
$publishDir  = Join-Path $repoRoot 'publish'
$csproj      = Join-Path $projectDir '3DS Converter.csproj'

if (Test-Path -LiteralPath $publishDir) {
    Write-Host "[INFO] Cleaning previous publish output: $publishDir" -ForegroundColor DarkGray
    Remove-Item -LiteralPath $publishDir -Recurse -Force
}
New-Item -ItemType Directory -Path $publishDir | Out-Null

function Invoke-AotPublish {
    # Out-Host streams dotnet's stdout to the console without bleeding into the
    # function's return-value stream (otherwise PowerShell boxes each printed
    # build line and the caller ends up comparing an array against an int).
    # $publishArgs avoids shadowing the $args automatic variable.
    $publishArgs = @(
        'publish', $script:csproj,
        '-c', 'Release',
        '-r', $script:Rid,
        '--self-contained', 'true',
        '-p:PublishAot=true',
        '-p:StripSymbols=true',
        '-o', $script:publishDir,
        '--nologo'
    )
    & dotnet @publishArgs | Out-Host
    return $LASTEXITCODE
}

function Invoke-SelfContainedPublish {
    # Non-AOT fallback: still self-contained (no .NET runtime needed on the
    # target), but JIT-based and ~10x larger than the AOT exe. Works without
    # MSVC link.exe / vswhere.exe on the PATH.
    $publishArgs = @(
        'publish', $script:csproj,
        '-c', 'Release',
        '-r', $script:Rid,
        '--self-contained', 'true',
        '-p:PublishAot=false',
        '-p:PublishSingleFile=true',
        '-p:IncludeNativeLibrariesForSelfExtract=true',
        '-p:DebugType=embedded',
        '-o', $script:publishDir,
        '--nologo'
    )
    & dotnet @publishArgs | Out-Host
    return $LASTEXITCODE
}

$sw = [Diagnostics.Stopwatch]::StartNew()
$mode = $Mode

if ($mode -eq 'Auto' -or $mode -eq 'Aot') {
    Write-Host "[INFO] Native AOT publish ($Rid) ..." -ForegroundColor Cyan
    $rc = Invoke-AotPublish
    if ($rc -ne 0 -and $mode -eq 'Auto') {
        Write-Host ''
        Write-Host '[WARN] Native AOT failed (commonly: MSVC linker not found via vswhere.exe).' -ForegroundColor Yellow
        Write-Host '       Falling back to self-contained single-file publish.' -ForegroundColor Yellow
        Write-Host '       To force AOT, install Visual Studio "Desktop development with C++"' -ForegroundColor Yellow
        Write-Host '       and ensure C:\Program Files (x86)\Microsoft Visual Studio\Installer is on PATH,' -ForegroundColor Yellow
        Write-Host '       then run: pwsh .\publish.ps1 -Mode Aot' -ForegroundColor Yellow
        Write-Host ''
        # Wipe partial AOT output before retrying.
        Remove-Item -LiteralPath $publishDir -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Path $publishDir | Out-Null
        $mode = 'SelfContained'
    } elseif ($rc -ne 0) {
        Write-Host '[ERROR] Native AOT publish failed (and -Mode Aot was forced).' -ForegroundColor Red
        exit $rc
    } else {
        $mode = 'Aot'   # success
    }
}

if ($mode -eq 'SelfContained') {
    Write-Host "[INFO] Self-contained single-file publish ($Rid) ..." -ForegroundColor Cyan
    $rc = Invoke-SelfContainedPublish
    if ($rc -ne 0) {
        Write-Host '[ERROR] Self-contained publish failed.' -ForegroundColor Red
        exit $rc
    }
}

$sw.Stop()

# Drop the wrapper next to the exe so users can run it from the bundle directly.
Copy-Item -LiteralPath (Join-Path $scriptDir 'run.ps1') -Destination (Join-Path $publishDir 'run.ps1')

# Copy README / LICENSE if they exist at the repo root (best-effort, optional).
foreach ($name in @('README.md', 'LICENSE')) {
    $src = Join-Path $repoRoot $name
    if (Test-Path -LiteralPath $src) {
        Copy-Item -LiteralPath $src -Destination (Join-Path $publishDir $name)
    }
}

# Trim the noise: AOT publish leaves a .pdb (debug symbols, ~tens of MB) and
# sometimes a .deps.json / .runtimeconfig.json. The exe is fully self-contained
# so these aren't needed for distribution. We keep the .pdb optional in case a
# user wants stack traces from a crash dump, but compress it.
$exe = Join-Path $publishDir '3ds2cia.exe'
if (-not (Test-Path -LiteralPath $exe)) {
    Write-Host "[ERROR] expected $exe not produced by publish." -ForegroundColor Red
    exit 1
}
$exeSize = (Get-Item -LiteralPath $exe).Length

Write-Host ''
Write-Host '=== Publish summary ===' -ForegroundColor Cyan
Write-Host (" Output : {0}" -f $publishDir)
Write-Host (" Mode   : {0}" -f $mode)
Write-Host (" Exe    : {0:N0} bytes ({1:N1} MiB)" -f $exeSize, ($exeSize / 1MB))
Write-Host (" RID    : {0}" -f $Rid)
Write-Host (" Took   : {0:N1}s" -f $sw.Elapsed.TotalSeconds)
Write-Host ''
Get-ChildItem -LiteralPath $publishDir -File | Sort-Object Name | Format-Table Name, Length -AutoSize | Out-String | Write-Host
