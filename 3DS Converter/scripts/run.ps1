#requires -Version 5.1
<#
.SYNOPSIS
  Wrapper for 3ds2cia. Two modes:
    * No args      -> BATCH: convert every .3ds under Resource\3DS\ (recursive)
                      into Resource\CIA-Output\<basename>.cia.
    * <input.3ds>  -> SINGLE: convert that one file (drag-drop friendly).

.EXAMPLE
  pwsh .\run.ps1                       # batch convert everything under Resource\3DS\
  Drag a .3ds file onto this script    # single convert
  pwsh .\run.ps1 .\Pokemon.3ds         # single convert (explicit input)
  pwsh .\run.ps1 .\Pokemon.3ds .\out.cia  # single, explicit output

.NOTES
  Local-only -- gitignored. Knows where the private boot9.bin / seeddb.bin live.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string] $InputPath,

    [Parameter(Position = 1)]
    [string] $OutputPath,

    # Skip files whose output already exists (incremental batch reruns).
    [switch] $SkipExisting,

    # Explicit path overrides. By default we auto-discover under Resource\Key\
    # (recursively), which lets you keep dumps from different physical consoles
    # in their own subfolders (e.g. "Resource\Key\New 2DS LL\..."). Pass these
    # to disambiguate when more than one match is present.
    [string] $Key,
    [string] $SeedDb
)

$ErrorActionPreference = 'Stop'

# Path resolution. The script supports two layouts:
#
#   1) DEV layout (running from a checkout):
#         <repoRoot>/3DS Converter/scripts/run.ps1   <- $PSScriptRoot
#         <repoRoot>/3DS Converter/                  <- project (csproj here)
#         <repoRoot>/Resource/                       <- input/output/keys
#         <repoRoot>/publish/3ds2cia.exe (after running publish.ps1)
#
#   2) PUBLISHED layout (script bundled next to the AOT exe):
#         <bundle>/3ds2cia.exe
#         <bundle>/run.ps1
#         <bundle>/Resource/  (user creates this for keys/inputs)
#
# Detection: if 3ds2cia.exe sits next to the script, we're in mode 2; otherwise
# walk up to the repo root.
$projectRoot = Split-Path -LiteralPath $PSScriptRoot   # /3DS Converter
$repoRoot    = Split-Path -LiteralPath $projectRoot    # repo root

$published = Test-Path -LiteralPath (Join-Path $PSScriptRoot '3ds2cia.exe')
if ($published) {
    $base = $PSScriptRoot
    $exePublish = Join-Path $PSScriptRoot '3ds2cia.exe'
    $exeBuild   = $null
} else {
    $base = $repoRoot
    Set-Location -LiteralPath $repoRoot
    $exePublish = Join-Path $repoRoot 'publish\3ds2cia.exe'
    $exeBuild   = Join-Path $projectRoot 'bin\Release\net11.0\win-x64\3ds2cia.exe'
}

$keyRoot    = Join-Path $base 'Resource\Key'
$inputRoot  = Join-Path $base 'Resource\3DS'
$outputRoot = Join-Path $base 'Resource\CIA-Output'

# ---- First-run scaffolding ---------------------------------------------------
# Create the Resource\... directory tree (and a small README in Resource\Key)
# if they don't exist yet, so a fresh user dropping the published bundle on
# their machine can see exactly where to drop their boot9.bin / seeddb.bin /
# .3ds files. The directories themselves are harmless to materialize.
function Ensure-Dir([string] $Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
}
Ensure-Dir $keyRoot
Ensure-Dir $inputRoot
Ensure-Dir $outputRoot
$keyReadme = Join-Path $keyRoot 'README.txt'
if (-not (Test-Path -LiteralPath $keyReadme)) {
    @"
Drop your console key dumps in this folder. Each physical console gets its own
subfolder so multi-console setups don't mix:

    Resource\Key\<console-name>\
        boot9.bin       (required; 64 KB ARM9 boot ROM, e.g. via GodMode9)
        seeddb.bin      (optional; needed for SeedCrypto titles)

The wrapper script auto-discovers any *boot9*.bin and seeddb.bin under this
folder recursively. Pass -Key / -SeedDb to disambiguate when more than one
console's dump is present.
"@ | Set-Content -LiteralPath $keyReadme -Encoding ascii
}

# ---- Auto-discover key material under Resource\Key\ (recursive) --------------
# Boot9 lives wherever the user dumped it. We match `*boot9*.bin` to handle
# both the GodMode9 naming (e.g. NJE10044804_boot9_00.bin) and the bare name.
function Find-OneFile {
    param([string] $Root, [string] $Filter)
    if (-not (Test-Path -LiteralPath $Root)) { return $null }
    $hits = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Filter $Filter -ErrorAction SilentlyContinue |
              Sort-Object FullName)
    return ($hits | Select-Object -First 1)
}

if (-not $Key) {
    $boot9 = Find-OneFile -Root $keyRoot -Filter '*boot9*.bin'
    if ($boot9) { $Key = $boot9.FullName }
}
if (-not $SeedDb) {
    $seed = Find-OneFile -Root $keyRoot -Filter 'seeddb.bin'
    if ($seed) { $SeedDb = $seed.FullName }
}

$keyPath = $Key
$seedDbPath = $SeedDb

function Pause-IfInteractive {
    if ([Console]::IsInputRedirected) { return }
    if ($Host.Name -ne 'ConsoleHost') { return }
    Write-Host ''
    Write-Host 'Press any key to close.' -ForegroundColor DarkGray
    $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')
}

# ---- Sanity checks shared by both modes ----------------------------------------
if (-not $keyPath -or -not (Test-Path -LiteralPath $keyPath)) {
    Write-Host "[ERROR] No boot9.bin / common-key file found." -ForegroundColor Red
    Write-Host "        Expected one under: $keyRoot (recursive). Pass -Key <path> to override." -ForegroundColor Red
    Write-Host "        Each physical console's dumps belong in its own subfolder, e.g." -ForegroundColor Red
    Write-Host "          Resource\Key\New 2DS LL\NJE10044804_boot9_00.bin" -ForegroundColor Red
    Pause-IfInteractive
    exit 1
}

# Pick existing exe; otherwise invoke publish.ps1 to build a Native AOT release.
$exe = $null
if (Test-Path -LiteralPath $exePublish)              { $exe = $exePublish }
elseif ($exeBuild -and (Test-Path -LiteralPath $exeBuild)) { $exe = $exeBuild }
elseif (-not $published) {
    Write-Host '[INFO] First run: invoking publish.ps1 (Native AOT build) ...' -ForegroundColor Cyan
    & (Join-Path $PSScriptRoot 'publish.ps1')
    if ($LASTEXITCODE -ne 0) {
        Write-Host '[ERROR] Build failed.' -ForegroundColor Red
        Pause-IfInteractive
        exit 1
    }
    if (Test-Path -LiteralPath $exePublish) { $exe = $exePublish }
}
if (-not $exe) {
    Write-Host '[ERROR] 3ds2cia.exe not found.' -ForegroundColor Red
    if ($published) {
        Write-Host '        Expected next to this script in the published bundle.' -ForegroundColor Red
    } else {
        Write-Host "        Expected at: $exePublish" -ForegroundColor Red
        Write-Host '        Run scripts/publish.ps1 to produce it.' -ForegroundColor Red
    }
    Pause-IfInteractive
    exit 1
}

# Common --key / --seeddb suffix args
# It is safe to pass --seeddb unconditionally: the converter only consults the
# seed table for NCCHs that flip the SeedCrypto flag (0x20) in their header.
# Plain titles never look at it, so attaching seeddb costs nothing for them.
$keyArgs = @('--key', $keyPath)
$seedNote = ''
$seedAttached = $false
if ($seedDbPath -and (Test-Path -LiteralPath $seedDbPath)) {
    $keyArgs += @('--seeddb', $seedDbPath)
    $seedNote = $seedDbPath
    $seedAttached = $true
} else {
    $seedNote = '(not found -- SeedCrypto titles, if any, will be flagged)'
}

# ---- Convert one file ----------------------------------------------------------
function Convert-OneFile {
    param(
        [string] $InPath,
        [string] $OutPath,
        [switch] $Quiet,
        # When set, captures stderr/stdout instead of streaming to host. Used by
        # batch mode to classify per-file failures (e.g. SeedCrypto-needs-seed).
        [switch] $CaptureStderr
    )
    # Split-Path: -LiteralPath alone returns the parent (default behavior).
    # Combining with -Parent causes a parameter-set conflict in older PS.
    $outDir = Split-Path -LiteralPath $OutPath
    if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
        New-Item -ItemType Directory -Path $outDir | Out-Null
    }
    $exeArgs = @($InPath, $OutPath) + $keyArgs
    if ($Quiet) { $exeArgs += '--quiet' }

    if ($CaptureStderr) {
        $combined = & $exe @exeArgs 2>&1
        return @{ Code = $LASTEXITCODE; Output = ($combined -join "`n") }
    } else {
        # | Out-Host streams stdout straight to console without capturing it as
        # a return value -- otherwise PowerShell boxes each printed line and
        # `$rc -eq 0` would compare an array against an int.
        & $exe @exeArgs | Out-Host
        return @{ Code = $LASTEXITCODE; Output = '' }
    }
}

# Categorize a failure based on captured output so we can give a meaningful
# pointer in the batch summary. Cheap pattern matching, deliberately broad.
function Classify-Failure {
    param([string] $Output)
    if ($Output -match 'SeedCrypto.*no seeddb') { return 'NeedSeeddb' }
    if ($Output -match 'no seed for programId') { return 'SeedMissing' }
    if ($Output -match 'Seed.*checksum mismatch')  { return 'SeedWrong' }
    if ($Output -match 'Array dimensions exceeded') { return 'TooLarge' }
    if ($Output -match 'FixedCryptoKey')           { return 'FixedKey' }
    return 'Other'
}

# ============================ MODE: SINGLE FILE ================================
if ($InputPath) {
    if (-not $OutputPath) {
        if (-not (Test-Path -LiteralPath $outputRoot)) {
            New-Item -ItemType Directory -Path $outputRoot | Out-Null
        }
        $baseName = [IO.Path]::GetFileNameWithoutExtension($InputPath)
        $OutputPath = Join-Path $outputRoot "$baseName.cia"
    }

    Write-Host ''
    Write-Host " Input  : $InputPath"
    Write-Host " Output : $OutputPath"
    Write-Host " Key    : $keyPath"
    Write-Host " Seed   : $seedNote"
    Write-Host ''

    $r = Convert-OneFile -InPath $InputPath -OutPath $OutputPath
    Write-Host ''
    if ($r.Code -eq 0) {
        Write-Host '[OK] Conversion succeeded.' -ForegroundColor Green
    } else {
        Write-Host "[FAIL] Conversion failed with exit code $($r.Code)." -ForegroundColor Red
    }
    Pause-IfInteractive
    exit $r.Code
}

# ============================ MODE: BATCH ======================================
if (-not (Test-Path -LiteralPath $inputRoot)) {
    Write-Host "[ERROR] Input root not found: $inputRoot" -ForegroundColor Red
    Pause-IfInteractive
    exit 1
}
if (-not (Test-Path -LiteralPath $outputRoot)) {
    New-Item -ItemType Directory -Path $outputRoot | Out-Null
}

$files = @(Get-ChildItem -LiteralPath $inputRoot -Recurse -Filter '*.3ds' -File | Sort-Object FullName)
if ($files.Count -eq 0) {
    Write-Host "[INFO] No .3ds files found under $inputRoot" -ForegroundColor Yellow
    Pause-IfInteractive
    exit 0
}

Write-Host ''
Write-Host "Batch mode: $($files.Count) .3ds file(s) under $inputRoot" -ForegroundColor Cyan
Write-Host " Output : $outputRoot"
Write-Host " Key    : $keyPath"
Write-Host " Seed   : $seedNote"
if ($SkipExisting) { Write-Host " Mode   : skip already-converted (-SkipExisting)" }
Write-Host ''

$results = New-Object System.Collections.Generic.List[object]
$idx = 0
foreach ($f in $files) {
    $idx++
    $baseName = [IO.Path]::GetFileNameWithoutExtension($f.Name)
    $outPath  = Join-Path $outputRoot "$baseName.cia"
    $sizeMB   = [Math]::Round($f.Length / 1MB, 1)

    $prefix = "[{0}/{1}]" -f $idx, $files.Count
    Write-Host ("{0,-7} {1} ({2} MiB)" -f $prefix, $f.Name, $sizeMB)

    if ($SkipExisting -and (Test-Path -LiteralPath $outPath)) {
        Write-Host "        SKIP (already exists)" -ForegroundColor DarkGray
        $results.Add([pscustomobject]@{ File = $f.Name; Result = 'SKIP'; Note = '' })
        continue
    }

    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $r = Convert-OneFile -InPath $f.FullName -OutPath $outPath -Quiet -CaptureStderr
    } catch {
        $r = @{ Code = 1; Output = $_.Exception.Message }
    }
    $sw.Stop()

    if ($r.Code -eq 0) {
        Write-Host ("        OK   {0:N0} bytes in {1:N1}s" -f (Get-Item $outPath).Length, $sw.Elapsed.TotalSeconds) -ForegroundColor Green
        $results.Add([pscustomobject]@{ File = $f.Name; Result = 'OK'; Reason = ''; Note = "{0:N1}s" -f $sw.Elapsed.TotalSeconds })
    } else {
        $reason = Classify-Failure $r.Output
        $hint = switch ($reason) {
            'NeedSeeddb'  { 'requires seeddb.bin (place under Resource\Key\ and rerun)' }
            'SeedMissing' { 'seeddb has no entry for this title (try a console that has it registered)' }
            'SeedWrong'   { 'seeddb entry checksum failed (wrong console seed?)' }
            'TooLarge'    { 'partition exceeds .NET array limit (should not happen now -- report)' }
            'FixedKey'    { 'system app with FixedCryptoKey -- not supported' }
            default       { 'see error above' }
        }
        Write-Host ("        FAIL exit=$($r.Code) [$reason] $hint") -ForegroundColor Red
        # Show the raw error line (the exe writes one Error: line per failure)
        $errLine = ($r.Output -split "`n" | Where-Object { $_ -match '^Error:' } | Select-Object -First 1)
        if ($errLine) { Write-Host "        $errLine" -ForegroundColor DarkRed }
        $results.Add([pscustomobject]@{ File = $f.Name; Result = "FAIL($($r.Code))"; Reason = $reason; Note = '' })
        # Don't keep the half-written output around -- it would mislead --SkipExisting
        if (Test-Path -LiteralPath $outPath) { Remove-Item -LiteralPath $outPath -ErrorAction SilentlyContinue }
    }
}

# ---- Summary ------------------------------------------------------------------
$ok   = ($results | Where-Object { $_.Result -eq 'OK'   }).Count
$skip = ($results | Where-Object { $_.Result -eq 'SKIP' }).Count
$fail = ($results | Where-Object { $_.Result -like 'FAIL*' }).Count

Write-Host ''
Write-Host '=== Batch summary ===' -ForegroundColor Cyan
Write-Host (" OK:    {0}" -f $ok)
if ($skip) { Write-Host (" SKIP:  {0}" -f $skip) }
if ($fail) { Write-Host (" FAIL:  {0}" -f $fail) -ForegroundColor Red }
Write-Host (" TOTAL: {0}" -f $files.Count)
Write-Host ''
$results | Format-Table -AutoSize File, Result, Reason, Note | Out-String | Write-Host

# Seed-related failures get their own callout so the user knows exactly what's
# missing and where to put it.
$seedFailures = @($results | Where-Object { $_.Reason -in 'NeedSeeddb','SeedMissing','SeedWrong' })
if ($seedFailures.Count -gt 0) {
    Write-Host '--- SeedCrypto-related failures ---' -ForegroundColor Yellow
    foreach ($sf in $seedFailures) {
        Write-Host ("  * {0}  [{1}]" -f $sf.File, $sf.Reason) -ForegroundColor Yellow
    }
    if (-not $seedAttached) {
        Write-Host ''
        Write-Host '  No seeddb.bin was attached. Drop your console dump under' -ForegroundColor Yellow
        Write-Host "    $keyRoot\<console-name>\seeddb.bin" -ForegroundColor Yellow
        Write-Host '  (find it on the console SD: Nintendo 3DS\{ID0}\{ID1}\dbs\seeddb.bin) and rerun.' -ForegroundColor Yellow
    } else {
        Write-Host ''
        Write-Host '  seeddb.bin was attached but did not contain the seed for these titles.' -ForegroundColor Yellow
        Write-Host '  Either the title was never downloaded on the source console (no seed' -ForegroundColor Yellow
        Write-Host '  registered yet), or the seeddb.bin came from a different console. Use a' -ForegroundColor Yellow
        Write-Host '  seeddb.bin dumped from a console that has the title registered/installed.' -ForegroundColor Yellow
    }
    Write-Host ''
}

Pause-IfInteractive
if ($fail -gt 0) { exit 1 } else { exit 0 }
