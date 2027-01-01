<#
.SYNOPSIS
    One-command local development startup for KubeService Report (Windows 11).

.DESCRIPTION
    Prepares and starts the whole local stack at zero cost:
      * PostgreSQL 16 (Docker, compose service "postgres")
      * Local Keycloak OIDC (Docker, compose service "keycloak",
        127.0.0.1:8180 only, pinned image) with realm
        kubeservice-local, public PKCE client and three demo users
      * Go API (Docker by default; see -HostApi for host mode)
      * Collector is opt-in via the Compose "collector" profile
      * AWS Emulator (Docker, profile "emulator", 127.0.0.1:9297 only;
        optional and separate from dashboard login)
      * Next.js frontend dev server on http://localhost:3000 (host)

    On first run it creates a gitignored .env from .env.example with
    freshly generated LOCAL-ONLY passwords (PostgreSQL + Keycloak
    admin + demo users), applies pending up migrations as the admin
    user (tracked in a local-only table so re-runs are safe), seeds
    the synthetic local demo tenant, waits for the Keycloak realm,
    writes the OIDC configuration the dashboard/API need, and
    verifies the /healthz and frontend responses.

    Security posture is unchanged by this script: the Docker API
    still connects as the restricted kubeservice_app role. Dashboard
    login is real: the browser authenticates at the local Keycloak,
    the frontend exchanges the code (PKCE S256, state, nonce) and
    stores the access token in an HttpOnly cookie, and the API
    verifies that token (signature, issuer, audience, expiry, tenant
    claims) exactly as in CI. No fake authentication and no
    verification bypass is introduced. Emulator-issued tokens still
    fail closed (no tenant claims; aws/aws-emulator issue #324) --
    see docs/local-development.md.

.PARAMETER HostApi
    Run the Go API on the host with `go run` instead of in Docker,
    wired to the local Keycloak (OIDC_* from .env.local; JWKS over
    http://localhost:8180, so no certificate-store changes are
    needed). Demo-user logins then work end-to-end in host mode
    exactly as in Docker mode.

.PARAMETER SkipFrontend
    Do not install dependencies or start the Next.js dev server.

.PARAMETER SkipEmulator
    Do not start the AWS Emulator service.

.PARAMETER SkipMigrations
    Do not apply database migrations (the DB routes then fail
    closed with 503 until migrations are applied manually).

.PARAMETER EmulatorPort
    Host port for the AWS Emulator (default 9297, localhost only).

.PARAMETER Region
    Emulator region for the seeded Cognito pool (default us-east-1).

.EXAMPLE
    .\scripts\dev.ps1

.EXAMPLE
    .\scripts\dev.ps1 -HostApi

.NOTES
    LOCAL DEVELOPMENT ONLY. Never use these credentials, ports or
    the emulator outside your own machine. Stop with:
        .\scripts\stop.ps1
#>
[CmdletBinding()]
param(
    [switch]$HostApi,
    [switch]$SkipFrontend,
    [switch]$SkipEmulator,
    [switch]$SkipMigrations,
    [int]$EmulatorPort = 9297,
    [string]$Region = 'us-east-1'
)

$ErrorActionPreference = 'Continue'
# Ensure SQL piped to psql.exe keeps UTF-8 (PowerShell 5.1 defaults
# native-command input encoding to ASCII).
$OutputEncoding = [System.Text.Encoding]::UTF8
$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $repoRoot

$script:FatalProblems = @()
$script:Warnings = @()

function Write-Step([string]$Message) { Write-Host "==> $Message" -ForegroundColor Cyan }
function Write-Ok([string]$Message) { Write-Host "    [OK] $Message" -ForegroundColor Green }
function Write-Warn2([string]$Message) {
    Write-Host "    [WARN] $Message" -ForegroundColor Yellow
    $script:Warnings += $Message
}
function Write-Fatal([string]$Message) {
    Write-Host "    [FAIL] $Message" -ForegroundColor Red
    $script:FatalProblems += $Message
}

function Test-Command([string]$Name) {
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

function New-LocalPassword([int]$Length = 24) {
    # Alphanumeric only, so the value is always safe to interpolate
    # into the DATABASE_URL connection string. Bias-free rejection
    # sampling from the OS CSPRNG.
    $chars = (48..57) + (65..90) + (97..122)   # 0-9 A-Z a-z (62 symbols)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $sb = New-Object System.Text.StringBuilder
        $buf = New-Object byte[] 1
        for ($i = 0; $i -lt $Length; $i++) {
            do { $rng.GetBytes($buf) } while ($buf[0] -ge 248)  # 248 = 62*4
            $index = [int]($buf[0] % 62)
            [void]$sb.Append([char]$chars[$index])
        }
        return $sb.ToString()
    } finally { $rng.Dispose() }
}

function New-EmulatorPassword {
    # Satisfies Cognito's default complexity policy: upper, lower,
    # digit and symbol, comfortably over the 8-character minimum.
    return 'KubeLocal1!' + (New-LocalPassword -Length 14)
}

function Get-DotEnvValue([string]$Path, [string]$Key) {
    if (!(Test-Path -LiteralPath $Path)) { return $null }
    foreach ($line in (Get-Content -LiteralPath $Path)) {
        if ($line -match ('^' + [regex]::Escape($Key) + '=(.*)$')) {
            return $Matches[1].Trim()
        }
    }
    return $null
}

function Set-DotEnvValue([string]$Path, [string]$Key, [string]$Value) {
    $lines = @()
    if (Test-Path -LiteralPath $Path) { $lines = @(Get-Content -LiteralPath $Path) }
    $found = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match ('^' + [regex]::Escape($Key) + '=')) {
            $lines[$i] = "$Key=$Value"
            $found = $true
        }
    }
    if (!$found) { $lines += "$Key=$Value" }
    Set-Content -LiteralPath $Path -Value $lines -Encoding ascii
}

function Wait-HttpOk([string]$Url, [int]$TimeoutSeconds, [int]$CurlMaxTime = 5) {
    # curl.exe ships with Windows 11; use it because it also works
    # against the emulator's self-signed HTTPS certificate.
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-Command 'curl.exe') {
            & curl.exe -s -o NUL -w '%{http_code}' --max-time $CurlMaxTime $Url 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { return $true }
        } else {
            try {
                $r = Invoke-WebRequest -UseBasicParsing -Uri $Url -TimeoutSec $CurlMaxTime
                if ($r.StatusCode -ge 200 -and $r.StatusCode -lt 500) { return $true }
            } catch { }
        }
        Start-Sleep -Seconds 2
    }
    return $false
}

function Stop-ManagedFrontendIfRunning {
    # Stop a previous frontend started by this script (PID file in
    # .local\frontend.pid) so the new process loads the freshly
    # written app/.env.local settings. Only kills the recorded PID
    # tree when its command line still looks like this project's
    # frontend (cmd.exe -> npm -> next); anything else is refused.
    $pidPath = Join-Path $repoRoot '.local\frontend.pid'
    if (!(Test-Path -LiteralPath $pidPath)) { return $true }
    $pidText = (Get-Content -LiteralPath $pidPath -Raw).Trim()
    if ($pidText -notmatch '^\d+$') {
        Remove-Item -LiteralPath $pidPath -ErrorAction SilentlyContinue
        return $true
    }
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId = $pidText" -ErrorAction SilentlyContinue
    if (!$proc) {
        Remove-Item -LiteralPath $pidPath -ErrorAction SilentlyContinue
        return $true
    }
    $cmd = [string]$proc.CommandLine
    if ($cmd -match 'npm run dev' -or $cmd -match 'next dev' -or $proc.Name -in @('node.exe', 'npm.exe')) {
        & taskkill.exe /PID $pidText /T /F *> $null
        Write-Ok "Stopped previous managed frontend (PID $pidText) so fresh settings are loaded"
        Start-Sleep -Seconds 2
    } else {
        Write-Fatal "PID file .local\frontend.pid points to PID $pidText ($($proc.Name)), which does not look like this project's frontend; refusing to kill it. Inspect and remove the stale PID file if needed."
        return $false
    }
    Remove-Item -LiteralPath $pidPath -ErrorAction SilentlyContinue
    return $true
}

function Test-Port3000Available {
    # The frontend must listen on 3000 exactly (auth redirects are
    # built for that origin). If anything else owns the port, fail
    # loudly instead of letting Next.js silently pick another port
    # while a stale process keeps serving old settings on 3000.
    for ($attempt = 0; $attempt -lt 6; $attempt++) {
        $conn = Get-NetTCPConnection -LocalPort 3000 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
        if (!$conn) { return $true }
        if ($attempt -lt 5) { Start-Sleep -Seconds 2 }
    }
    $ownerName = 'unknown'
    $owner = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
    if ($owner) { $ownerName = $owner.ProcessName }
    Write-Fatal "Port 3000 is already in use by PID $($conn.OwningProcess) ($ownerName), which this script did not stop. Stop that process (or run .\scripts\stop.ps1 if it is a previous dev.ps1 frontend) and rerun; the frontend is never silently moved to another port."
    return $false
}

function Test-FrontendOidcLoaded {
    # Confirm the just-started frontend actually loaded the OIDC
    # settings from app/.env.local: /api/auth/login must redirect
    # to the local Keycloak authorization endpoint, not bounce
    # back with error=not-configured (stale process / stale env).
    $redirect = ''
    if (Test-Command 'curl.exe') {
        $redirect = (& curl.exe -s -o NUL -w '%{http_code} %{redirect_url}' --max-time 10 'http://localhost:3000/api/auth/login' 2>$null)
    }
    if ($redirect -match '8180/realms/kubeservice-local/protocol/openid-connect/auth') {
        Write-Ok 'Frontend OIDC configuration loaded (login redirects to local Keycloak)'
        return $true
    }
    if ($redirect -match 'not-configured') {
        Write-Fatal 'Frontend is up but login still reports not-configured: the running process did not load app/.env.local. Ensure no other frontend owns port 3000 (see above) and rerun.'
        return $false
    }
    Write-Warn2 "Could not confirm frontend OIDC configuration from the login redirect (probe: '$redirect'). If sign-in says not-configured, check app/.env.local and .local\logs\frontend.*.log"
    return $true
}

# ---------------------------------------------------------------------------
# 1. Tool checks (Docker + Node are required for the default path;
#    Go only for -HostApi; AWS CLI only for emulator seeding)
# ---------------------------------------------------------------------------
Write-Step 'Checking local tools'
$dockerOk = Test-Command 'docker'
if ($dockerOk) {
    $dockerVer = (& docker --version 2>$null | Select-Object -First 1)
    Write-Ok "docker: $dockerVer"
    & docker info *> $null
    if ($LASTEXITCODE -ne 0) {
        Write-Fatal 'Docker daemon is not reachable. Start Docker Desktop and wait for the whale icon, then rerun.'
        $dockerOk = $false
    }
} else {
    Write-Fatal 'docker not found. Install Docker Desktop for Windows (WSL 2 backend): https://docs.docker.com/desktop/setup/install/windows-install/'
}
if (Test-Command 'git') { Write-Ok "git: $((& git --version 2>$null | Select-Object -First 1))" }
else { Write-Warn2 'git not found (only needed to pull updates: https://git-scm.com/download/win).' }

$nodeOk = $true
if (!$SkipFrontend) {
    if (Test-Command 'node') { Write-Ok "node: $(& node --version 2>$null)" }
    else { $nodeOk = $false; Write-Fatal 'node not found. Install Node.js 20+ LTS: https://nodejs.org/' }
    if (Test-Command 'npm') { Write-Ok "npm: $(& npm --version 2>$null)" }
    else { $nodeOk = $false; Write-Fatal 'npm not found (it ships with Node.js). Reinstall Node.js LTS.' }
}
if ($HostApi) {
    if (Test-Command 'go') { Write-Ok "go: $(& go version 2>$null)" }
    else { Write-Fatal 'go not found (required for -HostApi). Install Go (see go.mod at repo root): https://go.dev/dl/' }
}
$awsOk = Test-Command 'aws'
if ($awsOk) {
    $awsVer = (& aws --version 2>&1 | Select-Object -First 1)
    Write-Ok "aws: $awsVer"
} else {
    Write-Warn2 'aws CLI not found: emulator will start but the Cognito pool/user will NOT be seeded. Install AWS CLI v2: https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html'
}
if ($script:FatalProblems.Count -gt 0) {
    Write-Host ''
    Write-Host 'Fix the tool problems above, then rerun .\scripts\dev.ps1' -ForegroundColor Red
    exit 1
}

# ---------------------------------------------------------------------------
# 2. Local .env (gitignored) with generated local-only passwords
# ---------------------------------------------------------------------------
Write-Step 'Ensuring local .env (gitignored, never committed)'
if (!(Test-Path -LiteralPath '.env')) {
    Copy-Item -LiteralPath '.env.example' -Destination '.env'
    Write-Ok 'Created .env from .env.example'
}
foreach ($key in @('POSTGRES_PASSWORD', 'KUBESERVICE_APP_PASSWORD', 'KEYCLOAK_ADMIN_PASSWORD', 'KEYCLOAK_DEMO_PROVIDER_ADMIN_PASSWORD', 'KEYCLOAK_DEMO_PROVIDER_OPERATOR_PASSWORD', 'KEYCLOAK_DEMO_CUSTOMER_VIEWER_PASSWORD')) {
    $val = Get-DotEnvValue -Path '.env' -Key $key
    if ([string]::IsNullOrWhiteSpace($val)) {
        Set-DotEnvValue -Path '.env' -Key $key -Value (New-LocalPassword)
        Write-Ok "Generated a local-only $key in .env"
    }
}
$appPw = Get-DotEnvValue -Path '.env' -Key 'KUBESERVICE_APP_PASSWORD'
$postgresHostPort = Get-DotEnvValue -Path '.env' -Key 'POSTGRES_HOST_PORT'
if ([string]::IsNullOrWhiteSpace($postgresHostPort)) { $postgresHostPort = '55000' }

# ---------------------------------------------------------------------------
# 3. Docker stack: postgres (+ emulator) always; api+collector unless -HostApi
# ---------------------------------------------------------------------------
$composeArgs = @('compose', '-f', 'docker-compose.yml', '-f', 'compose.local.yml')
if (!$SkipEmulator) { $composeArgs += @('--profile', 'emulator') }

Write-Step 'Starting Docker services (first run builds images and can take a few minutes)'
if ($HostApi) {
    $upArgs = @('up', '-d', 'postgres', 'keycloak')
    if (!$SkipEmulator) { $upArgs += 'aws-emulator' }
    & docker @composeArgs @upArgs
} else {
    & docker @composeArgs up -d --build
}
if ($LASTEXITCODE -ne 0) {
    Write-Fatal 'docker compose up failed. See output above; common causes: Docker Desktop not ready, ports 5432/8080/8180/9297 already in use.'
    Write-Host ''
    Write-Host 'Rerun .\scripts\dev.ps1 after fixing the above.' -ForegroundColor Red
    exit 1
}
Write-Ok 'Docker services starting'

$pgReady = $false
for ($i = 0; $i -lt 30; $i++) {
    & docker @composeArgs exec -T postgres pg_isready -U kubeservice -d kubeservice *> $null
    if ($LASTEXITCODE -eq 0) { $pgReady = $true; break }
    Start-Sleep -Seconds 2
}
if ($pgReady) { Write-Ok 'PostgreSQL is accepting connections (pg_isready)' }
else { Write-Fatal 'PostgreSQL did not become ready within 60s. Check: docker compose -f docker-compose.yml -f compose.local.yml logs postgres' }

# ---------------------------------------------------------------------------
# 3b. Local Keycloak: wait for realm readiness, write OIDC config
# ---------------------------------------------------------------------------
$keycloakReady = $false
Write-Step 'Waiting for local Keycloak realm kubeservice-local (http://localhost:8180)'
$kcDeadline = (Get-Date).AddSeconds(180)
while ((Get-Date) -lt $kcDeadline -and !$keycloakReady) {
    try {
        $r = Invoke-WebRequest -UseBasicParsing -Uri 'http://localhost:8180/realms/kubeservice-local/.well-known/openid-configuration' -TimeoutSec 5
        if ($r.StatusCode -eq 200 -and $r.Content -match 'kubeservice-local') { $keycloakReady = $true }
    } catch { }
    if (!$keycloakReady) { Start-Sleep -Seconds 3 }
}
if ($keycloakReady) { Write-Ok 'Keycloak discovery endpoint is serving realm kubeservice-local' }
else { Write-Warn2 'Keycloak did not become ready within 180s. Logs: docker compose -f docker-compose.yml -f compose.local.yml logs keycloak' }

if (!(Test-Path -LiteralPath '.env.local')) {
    Set-Content -LiteralPath '.env.local' -Value '# Local development only -- generated by scripts/dev.ps1. Gitignored; never commit.' -Encoding ascii
}
Set-DotEnvValue -Path '.env.local' -Key 'OIDC_ISSUER' -Value 'http://localhost:8180/realms/kubeservice-local'
Set-DotEnvValue -Path '.env.local' -Key 'OIDC_AUDIENCE' -Value 'kubeservice-api'
Set-DotEnvValue -Path '.env.local' -Key 'OIDC_JWKS_URL' -Value 'http://localhost:8180/realms/kubeservice-local/protocol/openid-connect/certs'
Set-DotEnvValue -Path '.env.local' -Key 'OIDC_ALLOWED_ALGS' -Value 'RS256'
Write-Ok 'Wrote local Keycloak OIDC_* values to gitignored .env.local (host API mode)'

function Invoke-Psql([string]$Sql, [switch]$Capture) {
    $out = $Sql | & docker @composeArgs exec -T postgres psql -U kubeservice -d kubeservice -v ON_ERROR_STOP=1 -q -t -A 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "psql failed (exit $LASTEXITCODE): $out"
    }
    if ($Capture) { return (($out | Out-String).Trim()) }
    return $out
}

# ---------------------------------------------------------------------------
# 4. Migrations as admin (idempotent via a local-only tracking table)
# ---------------------------------------------------------------------------
if (!$SkipMigrations -and $pgReady) {
    Write-Step 'Applying pending database migrations (admin user, tracked locally)'
    try {
        Invoke-Psql -Sql 'CREATE TABLE IF NOT EXISTS public.local_dev_schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());' | Out-Null
        $tracked = [int](Invoke-Psql -Capture -Sql 'SELECT count(*) FROM public.local_dev_schema_migrations;')
        $providersExists = (Invoke-Psql -Capture -Sql "SELECT CASE WHEN to_regclass('public.providers') IS NULL THEN 'no' ELSE 'yes' END;")
        $migrationFiles = @(Get-ChildItem -LiteralPath 'db\migrations' -Filter '*.up.sql' | Sort-Object Name)
        if ($tracked -eq 0 -and $providersExists -eq 'yes') {
            $baseline = Invoke-Psql -Capture -Sql "SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = to_regclass('public.audit_log') AND conname = 'audit_log_actor_user_id_provider_id_fkey' AND confdeltype = 'r') THEN 'yes' ELSE 'no' END;"
            if ($baseline -ne 'yes') {
                throw 'Existing database has no migration tracking and does not match the known 000008 schema baseline. Preserving it; inspect db/README.md and migrate or back it up before retrying.'
            }
            Write-Warn2 'Found an untracked database matching the verified 000008 baseline. Recording only verified baseline migrations; later migrations will still be applied.'
            foreach ($f in $migrationFiles) {
                $v = $f.Name -replace '\.up\.sql$', ''
                if ($v -lt '000009') {
                    Invoke-Psql -Sql "INSERT INTO public.local_dev_schema_migrations (version) VALUES ('$v') ON CONFLICT (version) DO NOTHING;" | Out-Null
                }
            }
            $moduleTables = Invoke-Psql -Capture -Sql "SELECT CASE WHEN to_regclass('public.cluster_health_snapshots') IS NOT NULL AND to_regclass('public.configuration_drift') IS NOT NULL AND to_regclass('public.upgrade_readiness') IS NOT NULL AND to_regclass('public.security_findings') IS NOT NULL AND to_regclass('public.remediation_items') IS NOT NULL THEN 'yes' ELSE 'no' END;"
            if ($moduleTables -eq 'yes' -and ($migrationFiles.Name -contains '000009_module_data.up.sql')) {
                Invoke-Psql -Sql "INSERT INTO public.local_dev_schema_migrations (version) VALUES ('000009_module_data') ON CONFLICT (version) DO NOTHING;" | Out-Null
            }
            $collectorSchema = Invoke-Psql -Capture -Sql "SELECT CASE WHEN to_regclass('public.collector_credentials') IS NOT NULL AND to_regclass('public.collector_credential_secrets') IS NOT NULL AND (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'cluster_health_snapshots' AND column_name IN ('collection_id', 'schema_version', 'collector_version')) = 3 AND EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' AND p.proname = 'authenticate_collector_credential') THEN 'yes' ELSE 'no' END;"
            if ($collectorSchema -eq 'yes' -and ($migrationFiles.Name -contains '000010_collector_persistence.up.sql')) {
                Invoke-Psql -Sql "INSERT INTO public.local_dev_schema_migrations (version) VALUES ('000010_collector_persistence') ON CONFLICT (version) DO NOTHING;" | Out-Null
            }
            $driftSchema = Invoke-Psql -Capture -Sql "SELECT CASE WHEN to_regclass('public.configuration_baselines') IS NOT NULL AND (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'configuration_drift' AND column_name IN ('finding_key', 'baseline_revision', 'expected', 'observed', 'status', 'last_seen_at', 'reopen_count')) = 7 THEN 'yes' ELSE 'no' END;"
            if ($driftSchema -eq 'yes' -and ($migrationFiles.Name -contains '000011_configuration_drift.up.sql')) {
                Invoke-Psql -Sql "INSERT INTO public.local_dev_schema_migrations (version) VALUES ('000011_configuration_drift') ON CONFLICT (version) DO NOTHING;" | Out-Null
            }
            $upgradeSchema = Invoke-Psql -Capture -Sql "SELECT CASE WHEN (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'upgrade_readiness' AND column_name IN ('current_version', 'dataset_version', 'snapshot_collection_id', 'snapshot_collected_at', 'findings', 'evidence')) = 6 THEN 'yes' ELSE 'no' END;"
            if ($upgradeSchema -eq 'yes' -and ($migrationFiles.Name -contains '000012_upgrade_readiness.up.sql')) {
                Invoke-Psql -Sql "INSERT INTO public.local_dev_schema_migrations (version) VALUES ('000012_upgrade_readiness') ON CONFLICT (version) DO NOTHING;" | Out-Null
            }
        }
        $applied = 0; $skipped = 0
        foreach ($f in $migrationFiles) {
            $v = $f.Name -replace '\.up\.sql$', ''
            $seen = (Invoke-Psql -Capture -Sql "SELECT 1 FROM public.local_dev_schema_migrations WHERE version = '$v';")
            if ($seen -eq '1') { $skipped++; continue }
            # Pipe the migration file to psql inside the postgres container.
            Get-Content -Raw -LiteralPath $f.FullName | & docker @composeArgs exec -T postgres psql -U kubeservice -d kubeservice -v ON_ERROR_STOP=1 -q 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "Migration $v failed. To reset the local database and retry: .\scripts\stop.ps1 -Volumes, then rerun .\scripts\dev.ps1"
            }
            Invoke-Psql -Sql "INSERT INTO public.local_dev_schema_migrations (version) VALUES ('$v') ON CONFLICT (version) DO NOTHING;" | Out-Null
            $applied++
            Write-Ok "Applied $v"
        }
        Write-Ok "Migrations done ($applied applied, $skipped already recorded)"
    } catch {
        Write-Fatal $_.Exception.Message
    }
}

# ---------------------------------------------------------------------------
# 4b. Local demo tenant seed (synthetic; repeatable; no clusters)
#     Provisioned users rows must match the Keycloak demo users'
#     (provider_id, oidc_subject, role, customer) or tenanttx fails
#     closed -- see db/seeds/local_demo_tenant.sql.
# ---------------------------------------------------------------------------
if ($pgReady) {
    Write-Step 'Seeding local demo tenant (synthetic only; repeatable)'
    try {
        Get-Content -Raw -LiteralPath 'db\seeds\local_demo_tenant.sql' | & docker @composeArgs exec -T postgres psql -U kubeservice -d kubeservice -v ON_ERROR_STOP=1 -q 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw 'Demo tenant seed failed. If migrations were skipped, rerun without -SkipMigrations once. See docs/local-development.md.'
        }
        Write-Ok 'Local demo tenant present (synthetic provider/customer + 3 demo users; no clusters seeded)'
    } catch {
        Write-Warn2 $_.Exception.Message
    }
}

# ---------------------------------------------------------------------------
# 5. AWS Emulator: health check + seed Cognito pool/client/dev user
#    (skipped entirely with -SkipEmulator; seeding skipped without aws CLI)
# ---------------------------------------------------------------------------
$emuCa = Join-Path $repoRoot ".aws-emulator\$EmulatorPort\ca.pem"
$emuCreds = Join-Path $repoRoot ".aws-emulator\$EmulatorPort\emulator_credentials"
$emuConfig = Join-Path $repoRoot ".aws-emulator\$EmulatorPort\config"
$endpoint = "https://127.0.0.1:$EmulatorPort"
$seeded = $false

function Invoke-AwsCognito([string[]]$CognitoArgs) {
    $raw = (& aws --endpoint-url $endpoint cognito-idp @CognitoArgs 2>$null | Out-String)
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($raw)) { return $null }
    try { return ($raw | ConvertFrom-Json) } catch { return $null }
}

if (!$SkipEmulator) {
    Write-Step "Waiting for AWS Emulator health ($endpoint/__admin/health)"
    # The emulator generates its CA/credentials files on first start
    # into the shared, gitignored .\.aws-emulator folder.
    $caDeadline = (Get-Date).AddSeconds(60)
    while (!(Test-Path -LiteralPath $emuCa) -and (Get-Date) -lt $caDeadline) { Start-Sleep -Seconds 2 }
    if (Test-Path -LiteralPath $emuCa) {
        $emuHealthy = $false
        $deadline = (Get-Date).AddSeconds(30)
        while ((Get-Date) -lt $deadline -and !$emuHealthy) {
            $body = & curl.exe -s --cacert $emuCa --max-time 5 "$endpoint/__admin/health" 2>$null
            if ($LASTEXITCODE -eq 0 -and $body -match 'ok') { $emuHealthy = $true }
            else { Start-Sleep -Seconds 2 }
        }
        if ($emuHealthy) { Write-Ok 'AWS Emulator health endpoint returned ok' }
        else { Write-Warn2 "Emulator health check did not return ok within 30s. Logs: docker compose -f docker-compose.yml -f compose.local.yml --profile emulator logs aws-emulator" }
    } else {
        Write-Warn2 'Emulator CA file not found yet (.aws-emulator\<port>\ca.pem). The container may still be starting; seeding was skipped this run -- rerun the script.'
    }

    if ($awsOk -and (Test-Path -LiteralPath $emuCreds) -and (Test-Path -LiteralPath $emuConfig)) {
        Write-Step 'Seeding local Cognito pool in the AWS Emulator (idempotent; no AWS account involved)'
        $savedEnv = @{}
        foreach ($k in @('AWS_SHARED_CREDENTIALS_FILE','AWS_CONFIG_FILE','AWS_CA_BUNDLE','AWS_EC2_METADATA_DISABLED','AWS_DISABLE_HOST_PREFIX_INJECTION','AWS_REGION','AWS_DEFAULT_REGION','AWS_ACCESS_KEY_ID','AWS_SECRET_ACCESS_KEY','AWS_SESSION_TOKEN','AWS_PROFILE')) {
            $savedEnv[$k] = [Environment]::GetEnvironmentVariable($k, 'Process')
        }
        try {
            $env:AWS_SHARED_CREDENTIALS_FILE = $emuCreds
            $env:AWS_CONFIG_FILE = $emuConfig
            $env:AWS_CA_BUNDLE = $emuCa
            $env:AWS_EC2_METADATA_DISABLED = 'true'
            $env:AWS_DISABLE_HOST_PREFIX_INJECTION = 'true'
            $env:AWS_REGION = $Region
            $env:AWS_DEFAULT_REGION = $Region
            Remove-Item Env:AWS_ACCESS_KEY_ID -ErrorAction SilentlyContinue
            Remove-Item Env:AWS_SECRET_ACCESS_KEY -ErrorAction SilentlyContinue
            Remove-Item Env:AWS_SESSION_TOKEN -ErrorAction SilentlyContinue
            Remove-Item Env:AWS_PROFILE -ErrorAction SilentlyContinue

            $poolName = 'kubeservice-local'
            $pools = Invoke-AwsCognito @('list-user-pools', '--max-results', '60')
            $pool = $null
            if ($pools -and $pools.UserPools) {
                $pool = @($pools.UserPools | Where-Object { $_.Name -eq $poolName }) | Select-Object -First 1
            }
            if (!$pool) {
                $created = Invoke-AwsCognito @('create-user-pool', '--pool-name', $poolName)
                if ($created -and $created.UserPool) { $pool = $created.UserPool }
            }
            if (!$pool) { throw 'Could not create/find the local Cognito user pool in the emulator.' }
            $poolId = $pool.Id

            $clients = Invoke-AwsCognito @('list-user-pool-clients', '--user-pool-id', $poolId, '--max-results', '60')
            $clientId = $null
            if ($clients -and $clients.UserPoolClients -and $clients.UserPoolClients.Count -gt 0) {
                $clientId = $clients.UserPoolClients[0].ClientId
            }
            if (!$clientId) {
                $c = Invoke-AwsCognito @('create-user-pool-client', '--user-pool-id', $poolId, '--client-name', 'kubeservice-local-api', '--explicit-auth-flows', 'USER_PASSWORD_AUTH')
                if ($c) { $clientId = $c.UserPoolClient.ClientId }
            }
            if (!$clientId) { throw 'Could not create/find the local Cognito app client.' }

            $devUser = Get-DotEnvValue -Path '.env.local' -Key 'EMULATOR_DEV_USERNAME'
            if ([string]::IsNullOrWhiteSpace($devUser)) { $devUser = 'dev-operator@example.test' }
            $devPass = Get-DotEnvValue -Path '.env.local' -Key 'EMULATOR_DEV_PASSWORD'
            if ([string]::IsNullOrWhiteSpace($devPass)) { $devPass = New-EmulatorPassword }

            $existing = Invoke-AwsCognito @('admin-get-user', '--user-pool-id', $poolId, '--username', $devUser)
            if (!$existing) {
                Invoke-AwsCognito @('admin-create-user', '--user-pool-id', $poolId, '--username', $devUser, '--message-action', 'SUPPRESS') | Out-Null
            }
            $pwResult = Invoke-AwsCognito @('admin-set-user-password', '--user-pool-id', $poolId, '--username', $devUser, '--password', $devPass, '--permanent')
            if ($null -eq $pwResult) { throw 'admin-set-user-password failed in the emulator.' }

            # Persist emulator values only (all gitignored). OIDC_*
            # in .env.local belongs to local Keycloak (step 3b) and
            # is deliberately not overwritten here: dashboard login
            # uses Keycloak; emulator tokens have no tenant claims.
            if (!(Test-Path -LiteralPath '.env.local')) {
                Set-Content -LiteralPath '.env.local' -Value '# Local development only -- generated by scripts/dev.ps1. Gitignored; never commit.' -Encoding ascii
            }
            Set-DotEnvValue -Path '.env.local' -Key 'EMULATOR_DEV_USERNAME' -Value $devUser
            Set-DotEnvValue -Path '.env.local' -Key 'EMULATOR_DEV_PASSWORD' -Value $devPass
            Set-DotEnvValue -Path '.env.local' -Key 'EMULATOR_REGION' -Value $Region
            $seeded = $true
            Write-Ok "Seeded pool $poolId, client $clientId, user $devUser (values in gitignored .env.local)"

            # Smoke sign-in so account/pool problems surface now, not later.
            $auth = Invoke-AwsCognito @('initiate-auth', '--client-id', $clientId, '--auth-flow', 'USER_PASSWORD_AUTH', '--auth-parameters', "USERNAME=$devUser,PASSWORD=$devPass")
            if ($auth -and $auth.AuthenticationResult -and $auth.AuthenticationResult.AccessToken) {
                Write-Ok 'Emulator sign-in smoke test returned an access token'
                $parts = $auth.AuthenticationResult.AccessToken.Split('.')
                if ($parts.Count -ge 2) {
                    $payloadB64 = $parts[1].Replace('-', '+').Replace('_', '/')
                    while ($payloadB64.Length % 4) { $payloadB64 += '=' }
                    $payloadJson = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payloadB64))
                    $payload = $payloadJson | ConvertFrom-Json
                    Write-Host "      token iss=$($payload.iss) token_use=$($payload.token_use) aud/client_id=$($payload.client_id)"
                    Write-Host '      NOTE: provider_id/role/customer_id custom claims are ABSENT from emulator tokens (known' -ForegroundColor Yellow
                    Write-Host '      aws/aws-emulator#324 limitation). The API correctly fails closed for such tokens.' -ForegroundColor Yellow
                }
            } else {
                Write-Warn2 'Emulator sign-in smoke test did not return an access token (pool/client/user exist, but USER_PASSWORD_AUTH may need attention). See docs/local-development.md troubleshooting.'
            }
        } catch {
            Write-Warn2 ("Emulator seeding failed: " + $_.Exception.Message)
        } finally {
            foreach ($k in $savedEnv.Keys) {
                if ($null -eq $savedEnv[$k]) { Remove-Item ("Env:" + $k) -ErrorAction SilentlyContinue }
                else { [Environment]::SetEnvironmentVariable($k, $savedEnv[$k], 'Process') }
            }
        }
    } elseif ($awsOk) {
        Write-Warn2 'AWS CLI present but emulator credential files not found yet; seeding skipped this run -- rerun the script.'
    }
}

# ---------------------------------------------------------------------------
# 6. API: Docker (default, fail-closed without OIDC) or host `go run`
# ---------------------------------------------------------------------------
$localLogDir = Join-Path $repoRoot '.local\logs'
New-Item -ItemType Directory -Force -Path $localLogDir | Out-Null

if ($HostApi) {
    Write-Step 'Starting Go API on the host (emulator OIDC) via go run'
    $env:DATABASE_URL = "postgres://kubeservice_app:$appPw@localhost:$postgresHostPort/kubeservice?sslmode=disable"
    $env:API_PORT = '8080'
    foreach ($k in @('OIDC_ISSUER','OIDC_AUDIENCE','OIDC_JWKS_URL','OIDC_ALLOWED_ALGS')) {
        $v = Get-DotEnvValue -Path '.env.local' -Key $k
        if ($v) { [Environment]::SetEnvironmentVariable($k, $v, 'Process') }
    }
    if ($keycloakReady) {
        Write-Ok 'Host API will verify local Keycloak tokens (OIDC_* from .env.local; JWKS over http://localhost:8180)'
    } else {
        Write-Warn2 'Local Keycloak did not become ready: host API will start without OIDC_* and fail closed (401) by design.'
        Remove-Item Env:OIDC_ISSUER -ErrorAction SilentlyContinue
        Remove-Item Env:OIDC_AUDIENCE -ErrorAction SilentlyContinue
        Remove-Item Env:OIDC_JWKS_URL -ErrorAction SilentlyContinue
        Remove-Item Env:OIDC_ALLOWED_ALGS -ErrorAction SilentlyContinue
    }
    $apiProc = Start-Process -FilePath 'go' -ArgumentList @('run', './services/api/cmd/server') `
        -WorkingDirectory $repoRoot -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $localLogDir 'api-host.out.log') `
        -RedirectStandardError (Join-Path $localLogDir 'api-host.err.log')
    Set-Content -LiteralPath (Join-Path $repoRoot '.local\api-host.pid') -Value $apiProc.Id -Encoding ascii
    Write-Ok "Host API starting (PID $($apiProc.Id), logs in .local\logs\api-host.*.log)"
} else {
    Write-Step 'API runs in Docker (verifies local Keycloak tokens via compose.local.yml OIDC_*)'
}

Write-Step 'Verifying API health endpoint http://localhost:8080/healthz'
if (Wait-HttpOk -Url 'http://localhost:8080/healthz' -TimeoutSeconds 45) {
    Write-Ok 'GET /healthz responded (unauthenticated by design; see docs for expected body)'
} else {
    Write-Fatal 'API /healthz did not respond within 45s. Docker logs: docker compose -f docker-compose.yml -f compose.local.yml logs api'
}

# ---------------------------------------------------------------------------
# 7. Next.js frontend dev server (host; dashboard/OIDC scaffolding)
# ---------------------------------------------------------------------------
if (!$SkipFrontend) {
    Write-Step 'Starting Next.js frontend dev server (http://localhost:3000)'
    if (!(Test-Path -LiteralPath 'app\node_modules')) {
        Push-Location 'app'
        & npm install
        $npmExit = $LASTEXITCODE
        Pop-Location
        if ($npmExit -ne 0) { Write-Fatal 'npm install failed in app/ (see output above).' }
        else { Write-Ok 'npm install completed in app/' }
    }
    $appEnvPath = Join-Path $repoRoot 'app\.env.local'
    if (!(Test-Path -LiteralPath $appEnvPath)) {
        Set-Content -LiteralPath $appEnvPath -Value 'API_BASE_URL=http://localhost:8080' -Encoding ascii
        Write-Ok 'Created app\.env.local (gitignored) pointing the frontend at the local API'
    } else {
        $appEnv = [System.IO.File]::ReadAllText($appEnvPath)
        $hasApiBase = [regex]::IsMatch($appEnv, '(?m)^API_BASE_URL=')
        $legacyMatches = [regex]::Matches($appEnv, '(?m)^NEXT_PUBLIC_API_BASE_URL=([^\r\n]*)')
        $updatedAppEnv = [regex]::Replace($appEnv, '(?m)^NEXT_PUBLIC_API_BASE_URL=[^\r\n]*(?:\r?\n|$)', '')
        if (!$hasApiBase) {
            $apiBase = 'http://localhost:8080'
            if ($legacyMatches.Count -gt 0) { $apiBase = $legacyMatches[0].Groups[1].Value }
            if ($updatedAppEnv.Length -gt 0 -and !$updatedAppEnv.EndsWith("`n")) { $updatedAppEnv += [Environment]::NewLine }
            $updatedAppEnv += "API_BASE_URL=$apiBase$([Environment]::NewLine)"
        }
        if ($updatedAppEnv -cne $appEnv) {
            $utf8NoBom = New-Object System.Text.UTF8Encoding -ArgumentList $false
            [System.IO.File]::WriteAllText($appEnvPath, $updatedAppEnv, $utf8NoBom)
            Write-Ok 'Updated app\.env.local to use server-only API_BASE_URL; other settings were preserved'
        }
    }
    foreach ($kv in @(
        @{ K = 'APP_BASE_URL'; V = 'http://localhost:3000' },
        @{ K = 'OIDC_AUTHORIZATION_ENDPOINT'; V = 'http://localhost:8180/realms/kubeservice-local/protocol/openid-connect/auth' },
        @{ K = 'OIDC_TOKEN_ENDPOINT'; V = 'http://localhost:8180/realms/kubeservice-local/protocol/openid-connect/token' },
        @{ K = 'OIDC_ISSUER'; V = 'http://localhost:8180/realms/kubeservice-local' },
        @{ K = 'OIDC_JWKS_URI'; V = 'http://localhost:8180/realms/kubeservice-local/protocol/openid-connect/certs' },
        @{ K = 'OIDC_CLIENT_ID'; V = 'kubeservice-local-app' }
    )) {
        Set-DotEnvValue -Path $appEnvPath -Key $kv.K -Value $kv.V
    }
    Write-Ok 'Configured app/.env.local for local Keycloak login (server-only OIDC settings; public client, no secret)'
    if ($script:FatalProblems.Count -eq 0) {
        $frontendPreflightOk = Stop-ManagedFrontendIfRunning
        if ($frontendPreflightOk) { $frontendPreflightOk = Test-Port3000Available }
        if ($frontendPreflightOk) {
            $feProc = Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', 'npm run dev') `
                -WorkingDirectory (Join-Path $repoRoot 'app') -PassThru -WindowStyle Hidden `
                -RedirectStandardOutput (Join-Path $localLogDir 'frontend.out.log') `
                -RedirectStandardError (Join-Path $localLogDir 'frontend.err.log')
            Set-Content -LiteralPath (Join-Path $repoRoot '.local\frontend.pid') -Value $feProc.Id -Encoding ascii
            Write-Ok "Frontend starting (PID $($feProc.Id), logs in .local\logs\frontend.*.log)"
            if (Wait-HttpOk -Url 'http://localhost:3000' -TimeoutSeconds 90) {
                Write-Ok 'Frontend responded at http://localhost:3000'
                Test-FrontendOidcLoaded | Out-Null
            } else {
                Write-Fatal 'Frontend did not respond within 90s. Check .local\logs\frontend.err.log'
            }
        }
    }
}

# ---------------------------------------------------------------------------
# 8. Summary
# ---------------------------------------------------------------------------
Write-Host ''
Write-Host 'Local stack summary' -ForegroundColor Cyan
Write-Host '  Frontend : http://localhost:3000   (sign in with a local Keycloak demo user)'
Write-Host '  Keycloak : http://localhost:8180/realms/kubeservice-local/   (admin console: http://localhost:8180/admin/)'
Write-Host '             demo users: admin@kubeservice.local (provider_admin), operator@kubeservice.local (provider_operator),'
Write-Host '             viewer@kubeservice.local (customer_viewer); passwords in gitignored .env (KEYCLOAK_DEMO_*)'
Write-Host '  API      : http://localhost:8080/healthz'
Write-Host '  API auth : ' -NoNewline
if ($HostApi) { Write-Host 'host go run + local Keycloak verification (JWKS http://localhost:8180)' }
else { Write-Host 'Docker + local Keycloak verification (JWKS internal keycloak:8080)' }
if (!$SkipEmulator) { Write-Host "  Emulator : https://127.0.0.1:$EmulatorPort/__admin/health (optional; not used for login; state resets on stop)" }
Write-Host "  Postgres : localhost:$postgresHostPort (admin kubeservice / runtime kubeservice_app; passwords in gitignored .env)"
Write-Host ''
Write-Host 'Stop everything:  .\scripts\stop.ps1' -ForegroundColor Cyan
Write-Host 'Full guide:       docs\local-development.md' -ForegroundColor Cyan

if ($script:Warnings.Count -gt 0) {
    Write-Host ''
    Write-Host "Completed with $($script:Warnings.Count) warning(s) -- see [WARN] lines above and docs\local-development.md." -ForegroundColor Yellow
}
if ($script:FatalProblems.Count -gt 0) {
    Write-Host ''
    Write-Host "FAILED with $($script:FatalProblems.Count) problem(s):" -ForegroundColor Red
    foreach ($p in $script:FatalProblems) { Write-Host "  - $p" -ForegroundColor Red }
    exit 1
}
exit 0
