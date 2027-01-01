import Link from "next/link";

// Only these setting names may be echoed back for diagnostics;
// anything else in the query string is ignored.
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
    <main className="shell">
      <section className="topbar"><h1>KubeService Report</h1></section>
      <section className="panel">
        <h2>Sign in</h2>
        {error ? <p className="error">Sign-in could not be completed ({error}). Verify OIDC configuration and try again.</p> : null}
        {missingSettings.length > 0 ? (
          <p className="error">
            Missing or invalid settings: {missingSettings.join(", ")}. For local development, rerun the
            dev startup script so it regenerates the frontend environment file.
          </p>
        ) : null}
        <a className="button" href="/api/auth/login">Continue with OIDC</a>
        <p><Link href="/">Back</Link></p>
      </section>
    </main>
  );
}
