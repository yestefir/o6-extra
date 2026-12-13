param([switch]$Prepare, [switch]$NoBuild)

$ErrorActionPreference = 'Stop'
$rootDir = Split-Path -Parent $PSScriptRoot
Set-Location $rootDir

$envFile = Join-Path $rootDir '.env'
$exampleFile = Join-Path $rootDir '.env.example'
if (-not (Test-Path -LiteralPath $envFile)) {
    Copy-Item -LiteralPath $exampleFile -Destination $envFile
}
$lines = [System.Collections.Generic.List[string]]::new()
foreach ($line in [System.IO.File]::ReadAllLines($envFile)) { $lines.Add($line) }

function Get-Setting([string]$name) {
    $processValue = [Environment]::GetEnvironmentVariable($name, 'Process')
    if (-not [string]::IsNullOrWhiteSpace($processValue)) { return $processValue }
    foreach ($line in $lines) {
        if ($line.StartsWith("$name=")) { return $line.Substring($name.Length + 1) }
    }
    return ''
}

function Set-Setting([string]$name, [string]$value) {
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i].StartsWith("$name=")) {
            $lines[$i] = "$name=$value"
            return
        }
    }
    $lines.Add("$name=$value")
}

function New-HexSecret([int]$byteCount) {
    $bytes = New-Object byte[] $byteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return ([BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
}

$accessKey = Get-Setting 'WAF_ACCESS_KEY'
$secretKey = Get-Setting 'WAF_SECRET_KEY'
$sessionPassword = Get-Setting 'NUXT_SESSION_PASSWORD'
$consoleEnabled = (Get-Setting 'console_enabled').ToLowerInvariant()
$consoleHost = Get-Setting 'CONSOLE_HOST'
$legacyVersion = Get-Setting 'WEBXTRA_VERSION'
$imageVersion = Get-Setting 'O6_EXTRA_VERSION'
$upstreamUrl = Get-Setting 'WAF_UPSTREAM_URL'
$wafBind = Get-Setting 'WAF_BIND'
$wafPort = Get-Setting 'WAF_PORT'
if ([string]::IsNullOrWhiteSpace($accessKey)) { $accessKey = "o6_extra_$(New-HexSecret 24)" }
if ([string]::IsNullOrWhiteSpace($secretKey)) { $secretKey = New-HexSecret 32 }
if ([string]::IsNullOrWhiteSpace($sessionPassword)) { $sessionPassword = New-HexSecret 32 }
if ([string]::IsNullOrWhiteSpace($consoleEnabled)) { $consoleEnabled = 'true' }
if ([string]::IsNullOrWhiteSpace($consoleHost)) { $consoleHost = 'console.localhost' }
if ([string]::IsNullOrWhiteSpace($imageVersion)) { $imageVersion = 'local' }
if ([string]::IsNullOrWhiteSpace($upstreamUrl)) { $upstreamUrl = 'http://host.docker.internal:3000' }
if ([string]::IsNullOrWhiteSpace($wafBind)) { $wafBind = '127.0.0.1' }
if ([string]::IsNullOrWhiteSpace($wafPort)) { $wafPort = '8080' }

if ($accessKey -notmatch '^[A-Za-z0-9_-]{16,128}$') { throw 'Invalid WAF_ACCESS_KEY format.' }
if ($secretKey -notmatch '^[A-Za-z0-9_-]{32,256}$') { throw 'WAF_SECRET_KEY must be 32-256 URL-safe characters.' }
if ($sessionPassword -notmatch '^[A-Za-z0-9_-]{32,256}$') { throw 'NUXT_SESSION_PASSWORD must be 32-256 URL-safe characters.' }
if ($consoleEnabled -notin @('true', 'false')) { throw 'CONSOLE_ENABLED must be true or false.' }
if ($consoleHost -notmatch '^[A-Za-z0-9.-]+$') { throw 'CONSOLE_HOST must be a hostname without a port.' }
if ($wafPort -notmatch '^[0-9]{1,5}$' -or [int]$wafPort -lt 1 -or [int]$wafPort -gt 65535) { throw 'WAF_PORT must be 1-65535.' }

Set-Setting 'WAF_ACCESS_KEY' $accessKey
Set-Setting 'WAF_SECRET_KEY' $secretKey
Set-Setting 'NUXT_SESSION_PASSWORD' $sessionPassword
Set-Setting 'CONSOLE_HOST' $consoleHost
Set-Setting 'console_enabled' $consoleEnabled
Set-Setting 'O6_EXTRA_VERSION' $imageVersion
if ([string]::IsNullOrWhiteSpace((Get-Setting 'COMPOSE_PROJECT_NAME'))) {
    $legacyVolume = & docker volume ls --quiet --filter 'name=^webxtra_waf-state$'
    if ($LASTEXITCODE -ne 0) { throw 'Unable to inspect Docker volumes.' }
    if ($legacyVersion -or ($legacyVolume -contains 'webxtra_waf-state')) {
        Set-Setting 'COMPOSE_PROJECT_NAME' 'webxtra'
    }
}
Set-Setting 'WAF_UPSTREAM_URL' $upstreamUrl
Set-Setting 'WAF_BIND' $wafBind
Set-Setting 'WAF_PORT' $wafPort
[System.IO.File]::WriteAllLines($envFile, $lines.ToArray(), [System.Text.UTF8Encoding]::new($false))

& docker compose --env-file $envFile --profile console config --quiet
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if ($Prepare) {
    Write-Host 'Prepared .env and validated Compose configuration. No services changed.'
    return
}
$buildOptions = @('--build')
if ($NoBuild) { $buildOptions = @('--no-build', '--pull', 'never') }
if ($consoleEnabled -eq 'true') {
    & docker compose --env-file $envFile --profile console up @buildOptions --wait -d waf console
} else {
    & docker compose --env-file $envFile up @buildOptions --wait -d waf
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & docker compose --env-file $envFile --profile console rm --stop --force console
}
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "o6-extra WAF: http://localhost:$wafPort"
if ($consoleEnabled -eq 'true') { Write-Host "o6-extra Console: http://$consoleHost`:$wafPort" }
else { Write-Host 'o6-extra Console: disabled' }
Write-Host 'Credentials are saved in .env.'
