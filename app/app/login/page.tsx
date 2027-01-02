// Login entry (server component, as originally designed). When OIDC is
// not configured the login route redirects here with
// ?error=not-configured&settings=<problem names>. Only these setting
// names may be echoed back for diagnostics; anything else in the query
// string is ignored, so attacker-supplied values are never printed.
// The allowlist mirrors the server's own problem names
// (app/lib/oidc-server.ts) — keep the two in sync.

const KNOWN_SETTINGS = new Set([
  "APP_BASE_URL",
  "OIDC_AUTHORIZATION_ENDPOINT",
  "OIDC_TOKEN_ENDPOINT",
  "OIDC_ISSUER",
  "OIDC_JWKS_URI",
  "OIDC_CLIENT_ID",
]);

function safeSettingNames(raw: string | undefined): string[] {
  if (!raw) return [];
  const names = raw
    .split(",")
    .map((name) => name.trim())
    .filter((name) => KNOWN_SETTINGS.has(name));
  return [...new Set(names)];
}

export default async function LoginPage({
  searchParams,
}: {
  searchParams: Promise<{ error?: string; settings?: string }>;
}) {
  const { error, settings } = await searchParams;
  const missingSettings = safeSettingNames(settings);

  return (
    <main className="center-shell">
      <section className="login-card" aria-labelledby="login-title">
        <span className="brand-mark" aria-hidden="true">KS</span>
        <h1 id="login-title">KubeService Report</h1>
        <p className="muted" style={{ margin: "0 0 0.4rem" }}>
          Tenant-scoped Kubernetes operations reporting.
        </p>
        {error ? (
          <div className="alert alert-error" role="alert">
            <p>Sign-in could not be completed ({error}). Verify OIDC configuration and try again.</p>
            {missingSettings.length > 0 ? (
              <p>
                Missing or invalid settings: {missingSettings.join(", ")}. For local development, rerun the
                dev startup script so it regenerates the frontend environment file.
              </p>
            ) : null}
          </div>
        ) : null}
        <p style={{ marginTop: "1rem" }}>
          <a className="btn" href="/api/auth/login">Continue with OIDC</a>
        </p>
        <p className="muted small" style={{ marginTop: "1rem" }}>
          Authentication uses OpenID Connect (authorization code flow with PKCE).
          Access tokens are kept server-side in an HttpOnly cookie; tenant data is
          scoped by the API on every request.
        </p>
      </section>
    </main>
  );
}
