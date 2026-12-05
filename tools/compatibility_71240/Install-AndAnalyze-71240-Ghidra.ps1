# R185 owner-approved, user-local, checksum-pinned static analysis bootstrap.
# No admin, no game launch, no network to game services, no client/vault writes.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$WowExe,
    [Parameter(Mandatory=$true)][string]$BuildInfo,
    [ValidateRange(1,10000)][int]$MaxFunctions = 256,
    [ValidateRange(1,3600)][int]$MaxSeconds = 600
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$exeSha = '706ddd955877fec3befb6e0e026503638ee3843f6995d54f537956a37b75f132'
$buildSha = 'd3fc3611ede614ab7888562e7995ae2fd38bac3ed5f975466c0866e9ae5b91b7'
$exe = (Resolve-Path -LiteralPath $WowExe).Path
$build = (Resolve-Path -LiteralPath $BuildInfo).Path
if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant() -ne $exeSha) { throw 'Not the pinned original 71240 Wow.exe' }
if ((Get-FileHash -LiteralPath $build -Algorithm SHA256).Hash.ToLowerInvariant() -ne $buildSha) { throw 'Not the pinned original 71240 .build.info' }
$scriptDir = Join-Path $PSScriptRoot 'ghidra'
if (-not (Test-Path -LiteralPath (Join-Path $scriptDir 'R185GhidraCases.java') -PathType Leaf)) { throw 'Pinned R185 Ghidra source is missing; use complete repository checkout' }
$root = Join-Path $env:LOCALAPPDATA 'FoxWilder\WoW71240Analysis'
$downloads = Join-Path $root 'downloads'
$tools = Join-Path $root 'tools'
$session = Join-Path $root ('evidence-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $downloads,$tools,$session | Out-Null
function Install-VerifiedZip([string]$Name,[string]$Uri,[string]$Sha,[string]$Directory) {
    $archive = Join-Path $downloads $Name
    if (-not (Test-Path -LiteralPath $archive)) {
        $temporary = $archive + '.partial-' + [Guid]::NewGuid().ToString('N')
        try {
            Invoke-WebRequest -Uri $Uri -OutFile $temporary -UseBasicParsing
            if ((Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Sha) { throw 'Official download checksum mismatch' }
            Move-Item -LiteralPath $temporary -Destination $archive
        } finally {
            if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force }
        }
    }
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Sha) { throw 'Cached tool checksum mismatch' }
    # Extract from a verified archive to this run's unique directory, never trust old loose binaries.
    $destination = Join-Path $session $Directory
    Expand-Archive -LiteralPath $archive -DestinationPath $destination
    return $destination
}
$jdk = Install-VerifiedZip 'OpenJDK25U-jdk_x64_windows_hotspot_25.0.5.1_2.zip' 'https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_x64_windows_hotspot_25.0.5.1_2.zip' '849d380ab0a64d9098e7d3a2de28beb73841c3b255c8284f019ccd8748c5eb5b' 'jdk'
$ghidra = Install-VerifiedZip 'ghidra_12.2_PUBLIC_20261016.zip' 'https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip' '2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67' 'ghidra'
$java = @(Get-ChildItem -LiteralPath $jdk -Directory | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'bin\java.exe') })
$headless = @(Get-ChildItem -LiteralPath $ghidra -Recurse -Filter 'analyzeHeadless.bat' -File)
if ($java.Count -ne 1 -or $headless.Count -ne 1) { throw 'Unexpected extracted tool layout' }
$oldJava = $env:JAVA_HOME
$oldPath = $env:PATH
try {
    $env:JAVA_HOME = $java[0].FullName
    $env:PATH = (Join-Path $env:JAVA_HOME 'bin') + ';' + $oldPath
    & (Join-Path $env:JAVA_HOME 'bin\java.exe') -version
    if ($LASTEXITCODE -ne 0) { throw 'Verified JDK failed startup' }
    $project = Join-Path $session 'project'
    New-Item -ItemType Directory -Path $project | Out-Null
    $report = Join-Path $session 'report.json'
    & $headless[0].FullName $project original71240 -import $exe -analysisTimeoutPerFile 1800 -scriptPath $scriptDir -postScript R185GhidraCases.java $report original $exeSha $MaxFunctions $MaxSeconds -deleteProject
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $report)) { throw 'No genuine Ghidra report was produced' }
    $result = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
    if ($result.fixture -or $result.input_sha256 -ne $exeSha -or $result.schema -ne 'tc-retail-71240-ghidra-direct-case-v1') { throw 'Unexpected report provenance' }
    if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant() -ne $exeSha -or (Get-FileHash -LiteralPath $build -Algorithm SHA256).Hash.ToLowerInvariant() -ne $buildSha) { throw 'Original client files changed unexpectedly' }
    Write-Output ('R185_ORIGINAL_STATIC_CANDIDATE_COUNT=' + $result.case_count)
    Write-Output ('R185_ORIGINAL_DECOMPILE_COMPLETED=' + $result.decompile_completed)
    Write-Output 'R185_ORIGINAL_FILE_HASHES_UNCHANGED=TRUE'
    Write-Output ('Private report: ' + $report)
    Write-Output 'Candidates are NOT verified network opcodes; no build auth key was recovered.'
} finally {
    $env:JAVA_HOME = $oldJava
    $env:PATH = $oldPath
}
