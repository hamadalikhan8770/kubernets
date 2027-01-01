import { createHash, randomBytes } from "node:crypto";
import { NextResponse } from "next/server";
import { getOidcConfigProblems, getOidcSettings } from "@/lib/oidc-server";

function safeAppBase(): URL {
  try {
    return new URL(process.env.APP_BASE_URL?.trim() || "http://localhost:3000");
  } catch {
    return new URL("http://localhost:3000");
  }
}

const cookieOptions = {
  httpOnly: true,
  sameSite: "lax" as const,
  secure: process.env.NODE_ENV === "production",
  path: "/api/auth/callback",
  maxAge: 300,
};

export async function GET(): Promise<NextResponse> {
  const settings = getOidcSettings();
  if (!settings) {
    // Safe diagnostics: env-var names only, never values.
    const problems = getOidcConfigProblems();
    console.error(
      `OIDC sign-in unavailable; missing/invalid settings: ${problems.join(", ") || "unknown"}`,
    );
    const url = new URL("/login?error=not-configured", safeAppBase());
    if (problems.length > 0) url.searchParams.set("settings", problems.join(","));
    return NextResponse.redirect(url);
  }

  const state = randomBytes(32).toString("base64url");
  const nonce = randomBytes(32).toString("base64url");
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const authorizationUrl = new URL(settings.authorizationEndpoint);
  authorizationUrl.searchParams.set("response_type", "code");
  authorizationUrl.searchParams.set("client_id", settings.clientId);
  authorizationUrl.searchParams.set("redirect_uri", settings.redirectUri);
  authorizationUrl.searchParams.set("scope", "openid profile email");
  authorizationUrl.searchParams.set("state", state);
  authorizationUrl.searchParams.set("nonce", nonce);
  authorizationUrl.searchParams.set("code_challenge", challenge);
  authorizationUrl.searchParams.set("code_challenge_method", "S256");

  const response = NextResponse.redirect(authorizationUrl);
  response.cookies.set("ksr_oidc_state", state, cookieOptions);
  response.cookies.set("ksr_oidc_nonce", nonce, cookieOptions);
  response.cookies.set("ksr_oidc_verifier", verifier, cookieOptions);
  return response;
}
