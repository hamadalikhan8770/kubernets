<#
.SYNOPSIS
    One-command local development startup for KubeService Report (Windows 11).

.DESCRIPTION
    Prepares and starts the whole local stack at zero cost:
      * PostgreSQL 16 (Docker, compose service "postgres")
      * Go API (Docker by default; see -HostApi for host mode)
      * Collector in groundwork mode (Docker; no cluster access)
      * AWS Emulator (Docker, profile "emulator", 127.0.0.1:9297 only)
        with a seeded local Cognito pool / app client / dev user
      * Next.js frontend dev server on http://localhost:3000 (host)

    On first run it creates a gitignored .env from .env.example with
    freshly generated LOCAL-ONLY passwords, applies db/migrations
    000001-000008 as the admin user (tracked in a local-only table
    so re-runs are safe), seeds the emulator, and verifies the
    /healthz and frontend responses.

    Security posture is unchanged by this script: the Docker API
    still connects as the restricted kubeservice_app role and runs
    fail-closed without OIDC_* (401 on protected routes). No fake
    authentication and no verification bypass is introduced. The
    AWS Emulator drops Cognito PreTokenGeneration V2_0 custom
    claims (aws/aws-emulator issue #324), so an emulator-issued
    token has no provider_id/role/customer_id claims and the API
    correctly fails closed for it -- see docs/local-development.md.

.PARAMETER HostApi
    Run the Go API on the host with `go run` instead of in Docker,
    wired to the emulator (OIDC_* from .env.local + the emulator
    CA). On Windows this imports the emulator CA into the current
    user's root store so Go's Windows verifier can fetch JWKS over
    HTTPS (remove it afterwards; instructions are printed). Use
    this mode only to smoke-test token verification locally;
    emulator tokens still fail closed at the tenant/role layer.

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
            [void]$sb.Append([char]$chars[int]$buf[0] % 62)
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
foreach ($key in @('POSTGRES_PASSWORD', 'KUBESERVICE_APP_PASSWORD')) {
    $val = Get-DotEnvValue -Path '.env' -Key $key
    if ([string]::IsNullOrWhiteSpace($val)) {
        Set-DotEnvValue -Path '.env' -Key $key -Value (New-LocalPassword)
        Write-Ok "Generated a local-only $key in .env"
    }
}
$appPw = Get-DotEnvValue -Path '.env' -Key 'KUBESERVICE_APP_PASSWORD'

# ---------------------------------------------------------------------------
# 3. Docker stack: postgres (+ emulator) always; api+collector unless -HostApi
# ---------------------------------------------------------------------------
$composeArgs = @('compose', '-f', 'docker-compose.yml', '-f', 'compose.local.yml')
if (!$SkipEmulator) { $composeArgs += @('--profile', 'emulator') }

Write-Step 'Starting Docker services (first run builds images and can take a few minutes)'
if ($HostApi) {
    $upArgs = @('up', '-d', 'postgres')
    if (!$SkipEmulator) { $upArgs += 'aws-emulator' }
    & docker @composeArgs @upArgs
} else {
    & docker @composeArgs up -d --build
}
if ($LASTEXITCODE -ne 0) {
    Write-Fatal 'docker compose up failed. See output above; common causes: Docker Desktop not ready, ports 5432/8080/9297 already in use.'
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

function Invoke-Psql([string]$Sql, [switch]$Capture) {
    $out = $Sql | & docker @composeArgs exec -T postgres psql -U kubeservice -d kubeservice -v ON_ERROR_STOP=1 -q -t -A 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "psql failed (exit $LASTEXITCODE): $out"
    }
    if ($Capture) { return (($out | Out-String).Trim()) }
    return $out
}

# ---------------------------------------------------------------------------
# 4. Migrations 000001-000008 as admin (idempotent via a local-only
#    tracking table; the migration files themselves are unchanged)
# ---------------------------------------------------------------------------
if (!$SkipMigrations -and $pgReady) {
    Write-Step 'Applying database migrations (000001-000008, admin user, tracked locally)'
    try {
        Invoke-Psql -Sql 'CREATE TABLE IF NOT EXISTS public.local_dev_schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());' | Out-Null
        $tracked = [int](Invoke-Psql -Capture -Sql 'SELECT count(*) FROM public.local_dev_schema_migrations;')
        $providersExists = (Invoke-Psql -Capture -Sql "SELECT CASE WHEN to_regclass('public.providers') IS NULL THEN 'no' ELSE 'yes' END;")
        $migrationFiles = @(Get-ChildItem -LiteralPath 'db\migrations' -Filter '*.up.sql' | Sort-Object Name)
        if ($tracked -eq 0 -and $providersExists -eq 'yes') {
            Write-Warn2 'Found an existing schema with no local tracking rows (migrations were probably applied manually per db/README.md). Recording all current migrations as applied; if your schema is only PARTIALLY migrated, reset with .\scripts\stop.ps1 -Volumes and rerun.'
            foreach ($f in $migrationFiles) {
                $v = $f.Name -replace '\.up\.sql$', ''
                Invoke-Psql -Sql "INSERT INTO public.local_dev_schema_migrations (version) VALUES ('$v') ON CONFLICT (version) DO NOTHING;" | Out-Null
            }
            $tracked = $migrationFiles.Count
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

            # Persist the values this machine needs (all gitignored).
            $issuer = "https://cognito-idp.$Region.amazonaws.com/$poolId"
            $jwksUrl = "https://127.0.0.1:$EmulatorPort/$poolId/.well-known/jwks.json"
            $localLines = @(
                '# Local development only -- generated by scripts/dev.ps1. Gitignored; never commit.',
                'EMULATOR_DEV_USERNAME=' + $devUser,
                'EMULATOR_DEV_PASSWORD=' + $devPass,
                "EMULATOR_REGION=$Region",
                "OIDC_ISSUER=$issuer",
                "OIDC_AUDIENCE=$clientId",
                "OIDC_JWKS_URL=$jwksUrl",
                'OIDC_ALLOWED_ALGS=RS256,ES256'
            )
            Set-Content -LiteralPath '.env.local' -Value $localLines -Encoding ascii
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
    $env:DATABASE_URL = "postgres://kubeservice_app:$appPw@localhost:5432/kubeservice?sslmode=disable"
    $env:API_PORT = '8080'
    foreach ($k in @('OIDC_ISSUER','OIDC_AUDIENCE','OIDC_JWKS_URL','OIDC_ALLOWED_ALGS')) {
        $v = Get-DotEnvValue -Path '.env.local' -Key $k
        if ($v) { [Environment]::SetEnvironmentVariable($k, $v, 'Process') }
    }
    if ($seeded) {
        $env:SSL_CERT_FILE = $emuCa
        if ($env:OS -eq 'Windows_NT' -and (Test-Path -LiteralPath $emuCa)) {
            # Go on Windows uses the Windows certificate store and
            # ignores SSL_CERT_FILE. Importing the LOCAL emulator CA
            # into the current user's store lets JWKS HTTPS verify.
            # This affects only this user profile on this machine.
            try {
                $cert = Import-Certificate -FilePath $emuCa -CertStoreLocation 'Cert:\CurrentUser\Root' -ErrorAction Stop
                Write-Warn2 "Imported emulator CA into Cert:\CurrentUser\Root (thumbprint $($cert.Thumbprint)). To remove: Remove-Item Cert:\CurrentUser\Root\$($cert.Thumbprint) -- see docs/local-development.md."
            } catch {
                Write-Warn2 'Could not import the emulator CA into the Windows user store; JWKS fetch may fail and the API will fail closed (safe). Details in docs/local-development.md.'
            }
        }
    } else {
        Write-Warn2 'Emulator not seeded: host API will start without OIDC_* and fail closed (401) by design.'
        Remove-Item Env:OIDC_ISSUER -ErrorAction SilentlyContinue
        Remove-Item Env:OIDC_AUDIENCE -ErrorAction SilentlyContinue
        Remove-Item Env:OIDC_JWKS_URL -ErrorAction SilentlyContinue
    }
    $apiProc = Start-Process -FilePath 'go' -ArgumentList @('run', './services/api/cmd/server') `
        -WorkingDirectory $repoRoot -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $localLogDir 'api-host.out.log') `
        -RedirectStandardError (Join-Path $localLogDir 'api-host.err.log')
    Set-Content -LiteralPath (Join-Path $repoRoot '.local\api-host.pid') -Value $apiProc.Id -Encoding ascii
    Write-Ok "Host API starting (PID $($apiProc.Id), logs in .local\logs\api-host.*.log)"
} else {
    Write-Step 'API runs in Docker (OIDC unset there by design: protected routes fail closed with 401)'
}

Write-Step 'Verifying API health endpoint http://localhost:8080/healthz'
if (Wait-HttpOk -Url 'http://localhost:8080/healthz' -TimeoutSeconds 45) {
    Write-Ok 'GET /healthz responded (unauthenticated by design; see docs for expected body)'
} else {
    Write-Fatal 'API /healthz did not respond within 45s. Docker logs: docker compose -f docker-compose.yml -f compose.local.yml logs api'
}

# ---------------------------------------------------------------------------
# 7. Next.js frontend dev server (host; shell only, no login/features yet)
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
    if (!(Test-Path -LiteralPath 'app\.env.local')) {
        Set-Content -LiteralPath 'app\.env.local' -Value 'NEXT_PUBLIC_API_BASE_URL=http://localhost:8080' -Encoding ascii
        Write-Ok 'Created app\.env.local (gitignored) pointing the frontend at the local API'
    }
    if ($script:FatalProblems.Count -eq 0) {
        $feProc = Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', 'npm run dev') `
            -WorkingDirectory (Join-Path $repoRoot 'app') -PassThru -WindowStyle Hidden `
            -RedirectStandardOutput (Join-Path $localLogDir 'frontend.out.log') `
            -RedirectStandardError (Join-Path $localLogDir 'frontend.err.log')
        Set-Content -LiteralPath (Join-Path $repoRoot '.local\frontend.pid') -Value $feProc.Id -Encoding ascii
        Write-Ok "Frontend starting (PID $($feProc.Id), logs in .local\logs\frontend.*.log)"
        if (Wait-HttpOk -Url 'http://localhost:3000' -TimeoutSeconds 90) {
            Write-Ok 'Frontend responded at http://localhost:3000'
        } else {
            Write-Fatal 'Frontend did not respond within 90s. Check .local\logs\frontend.err.log'
        }
    }
}

# ---------------------------------------------------------------------------
# 8. Summary
# ---------------------------------------------------------------------------
Write-Host ''
Write-Host 'Local stack summary' -ForegroundColor Cyan
Write-Host '  Frontend : http://localhost:3000   (dev shell only -- no login/features yet, Phase 2)'
Write-Host '  API      : http://localhost:8080/healthz'
Write-Host '  API auth : ' -NoNewline
if ($HostApi) { Write-Host 'host go run + emulator OIDC (tokens fail closed: no custom claims -- expected)' }
else { Write-Host 'Docker, OIDC unset by design (protected routes 401 until a real issuer is configured)' }
if (!$SkipEmulator) { Write-Host "  Emulator : https://127.0.0.1:$EmulatorPort/__admin/health (localhost only; state resets on stop)" }
Write-Host '  Postgres : localhost:5432 (admin kubeservice / runtime kubeservice_app; passwords in gitignored .env)'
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
