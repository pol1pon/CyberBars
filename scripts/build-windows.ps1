param(
    [string]$Runtime = "win-x64",
    [string]$Version = "1.0.0",
    [switch]$SelfContained = $true,
    [switch]$BuildInstaller = $true,
    [string]$OutputDir = ""
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $RepoRoot "publish\$Runtime"
}
$InstallerOutDir = Join-Path $RepoRoot "publish\installers"

function Resolve-DotNet8 {
    $candidates = @("dotnet", "C:\Program Files\dotnet\dotnet.exe", "C:\Program Files (x86)\dotnet\dotnet.exe")
    foreach ($cand in $candidates) {
        $cmd = Get-Command $cand -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        $sdks = & $cmd.Source --list-sdks 2>$null
        if ($sdks -match "^8\.") {
            return $cmd.Source
        }
    }
    throw ".NET 8 SDK was not found. Install .NET 8 SDK and try again."
}

$DotNet = Resolve-DotNet8
$ProjectPath = Join-Path $RepoRoot "src\CyberBars.Desktop\CyberBars.Desktop.csproj"
$SelfContainedFlag = if ($SelfContained.IsPresent) { "true" } else { "false" }

Write-Host "Publishing CyberBars ($Runtime, self-contained=$SelfContainedFlag) using $DotNet..." -ForegroundColor Cyan
& $DotNet publish $ProjectPath `
    -c Release `
    -r $Runtime `
    --self-contained $SelfContainedFlag `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:Version=$Version `
    -o $OutputDir

if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed with exit code $LASTEXITCODE"
}

foreach ($bin in @("sing-box.exe", "xray.exe")) {
    $dstBin = Join-Path $OutputDir $bin
    $srcCandidates = @(
        (Join-Path $RepoRoot $bin),
        (Join-Path $RepoRoot "publish\$bin")
    )
    foreach ($srcBin in $srcCandidates) {
        if ((Test-Path $srcBin) -and -not (Test-Path $dstBin)) {
            Copy-Item -Path $srcBin -Destination $dstBin -Force
            Write-Host "Bundled $bin from $srcBin" -ForegroundColor Cyan
            break
        }
    }
}

Write-Host "Portable build complete: $(Join-Path $OutputDir 'CyberBars.exe')" -ForegroundColor Green

if ($BuildInstaller.IsPresent) {
    $isccCandidates = @(
        (Get-Command iscc -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue),
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe"
    ) | Where-Object { $_ -and (Test-Path $_) }

    $iscc = $isccCandidates | Select-Object -First 1
    if (-not $iscc) {
        Write-Warning "Inno Setup 6 (ISCC.exe) not found. Skipping Windows installer build."
        Write-Warning "Install via: winget install JRSoftware.InnoSetup"
    } else {
        New-Item -ItemType Directory -Force -Path $InstallerOutDir | Out-Null
        $issPath = Join-Path $RepoRoot "installer\windows\CyberBars.iss"
        Write-Host "Building Windows installer with Inno Setup ($iscc)..." -ForegroundColor Cyan
        & $iscc "/DAppVersion=$Version" "/DRuntimeId=$Runtime" "/DSourceDir=$OutputDir" "/DOutputDir=$InstallerOutDir" $issPath
        if ($LASTEXITCODE -ne 0) {
            throw "ISCC failed with exit code $LASTEXITCODE"
        }
        $setupExe = Join-Path $InstallerOutDir "CyberBars-Setup-$Version-$Runtime.exe"
        Write-Host "Windows installer complete: $setupExe" -ForegroundColor Green
    }
}
