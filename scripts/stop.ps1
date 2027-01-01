<#
.SYNOPSIS
    Stop the local KubeService Report development stack (Windows 11).

.DESCRIPTION
    Stops the host processes started by scripts/dev.ps1 (Next.js
    frontend dev server and, in -HostApi mode, the `go run` API)
    using the PID files in .local\, then stops the Docker services
    (PostgreSQL, API, Keycloak, collector and, if running, the AWS
    Emulator).

    Local DATABASE DATA IS KEPT by default (named Docker volume
    survives `docker compose down`). The AWS Emulator's resources
    are in-memory upstream and are ALWAYS lost when it stops --
    dev.ps1 reseeds the pool/user on the next start.

.PARAMETER Volumes
    Also delete the PostgreSQL and Keycloak named volumes (destroys
    the local database and resets the Keycloak realm; dev.ps1 will
    recreate both and reapply migrations / re-import the realm).
    Asks for confirmation unless -Force is given.

.PARAMETER Force
    Do not prompt before deleting volumes with -Volumes.

.EXAMPLE
    .\scripts\stop.ps1

.EXAMPLE
    .\scripts\stop.ps1 -Volumes
#>
[CmdletBinding()]
param(
    [switch]$Volumes,
    [switch]$Force
)

$ErrorActionPreference = 'Continue'
$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $repoRoot

function Stop-PidFile([string]$Path, [string]$Label, [string]$ExpectedPattern) {
    if (!(Test-Path -LiteralPath $Path)) { return }
    $pidText = (Get-Content -LiteralPath $Path -Raw).Trim()
    if ($pidText -match '^\d+$') {
        # Verify the recorded PID still belongs to this stack before
        # killing its tree (PIDs can be reused after a crash/reboot).
        $proc = Get-CimInstance Win32_Process -Filter "ProcessId = $pidText" -ErrorAction SilentlyContinue
        if ($proc -and [string]$proc.CommandLine -notmatch $ExpectedPattern) {
            Write-Host "$Label PID $pidText ($($proc.Name)) does not look like this stack; refusing to stop it. Remove the stale PID file manually if needed: $Path" -ForegroundColor Yellow
            Remove-Item -LiteralPath $Path -ErrorAction SilentlyContinue
            return
        }
        # taskkill /T kills the process tree (cmd.exe -> npm -> node).
        & taskkill.exe /PID $pidText /T /F *> $null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "Stopped $Label (PID $pidText)" -ForegroundColor Green
        } else {
            Write-Host "$Label process $pidText not running (already stopped)" -ForegroundColor Yellow
        }
    }
    Remove-Item -LiteralPath $Path -ErrorAction SilentlyContinue
}

Stop-PidFile -Path (Join-Path $repoRoot '.local\frontend.pid') -Label 'Frontend dev server' -ExpectedPattern 'npm run dev|next dev'
Stop-PidFile -Path (Join-Path $repoRoot '.local\api-host.pid') -Label 'Host API (go run)' -ExpectedPattern 'services/api/cmd/server|go run'

$downArgs = @('compose', '-f', 'docker-compose.yml', '-f', 'compose.local.yml', '--profile', 'emulator')
if ($Volumes) {
    if (!$Force) {
        $answer = Read-Host 'Delete the local PostgreSQL and Keycloak volumes? This DESTROYS local database data and resets the Keycloak realm. Type YES to continue'
        if ($answer -ne 'YES') {
            Write-Host 'Aborting volume deletion; stopping containers only.'
            $Volumes = $false
        }
    }
    if ($Volumes) { $downArgs += 'down'; $downArgs += '-v' }
    else { $downArgs += 'down' }
} else {
    $downArgs += 'down'
}

if (Get-Command docker -ErrorAction SilentlyContinue) {
    Write-Host 'Stopping Docker services (postgres, api, keycloak, collector, aws-emulator if running)...' -ForegroundColor Cyan
    & docker @downArgs
    if ($LASTEXITCODE -eq 0) {
        Write-Host 'Docker services stopped.' -ForegroundColor Green
    } else {
        Write-Host 'docker compose down reported an error (see above). Containers may already be stopped.' -ForegroundColor Yellow
    }
} else {
    Write-Host 'docker not found; skipped container shutdown.' -ForegroundColor Yellow
}

Write-Host ''
Write-Host 'Local stack stopped.'
Write-Host '  - Frontend/API host processes: stopped (PID files removed).'
Write-Host '  - Containers: stopped.'
if ($Volumes) {
    Write-Host '  - PostgreSQL volume: DELETED (local data gone; next dev.ps1 run recreates + migrates).'
    Write-Host '  - Keycloak volume: DELETED (realm/users gone; next dev.ps1 run re-imports the local realm).'
} else {
    Write-Host '  - PostgreSQL volume: kept (data preserved). Add -Volumes to wipe local DB data.'
    Write-Host '  - Keycloak volume: kept (realm and users preserved).'
}
Write-Host '  - AWS Emulator resources: always lost on stop (in-memory upstream); dev.ps1 reseeds on start.'
Write-Host 'Restart anytime: .\scripts\dev.ps1'
