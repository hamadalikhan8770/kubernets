"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { loadDashboardJson } from "@/lib/dashboard-api";

// Application shell for every authenticated dashboard screen: dark navy
// sidebar (collapsible on desktop, off-canvas drawer on small screens),
// sticky topbar with account menu, and consistent loading / signed-out
// states. Authentication is verified against GET /api/v1/me through the
// BFF exactly as before; children render only for a verified identity.

type Identity = {
  subject: string;
  provider_id: string;
  customer_id: string | null;
  role: string;
};

export function roleLabel(role: string): string {
  switch (role) {
    case "provider_admin":
      return "Provider admin";
    case "provider_operator":
      return "Provider operator";
    case "customer_admin":
      return "Customer admin";
    case "customer_viewer":
      return "Customer viewer";
    default:
      return role;
  }
}

function Icon({ d }: { d: string }) {
  return (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={d} />
    </svg>
  );
}

const ICONS = {
  overview: "M3 3h7v7H3zM14 3h7v7h-7zM14 14h7v7h-7zM3 14h7v7H3z",
  clusters: "M4 4h16v5H4zM4 10h16v5H4zM4 16h16v5H4zM7 6.5h.01M7 12.5h.01M7 18.5h.01",
  drift: "M7 4L3 8l4 4M3 8h18M17 20l4-4-4-4M21 16H3",
  upgrade: "M12 19V5M5 12l7-7 7 7",
  security: "M12 3l7 3v5c0 5-3.5 8-7 10-3.5-2-7-5-7-10V6z",
  report: "M6 2h9l5 5v15H6zM14 2v6h6M9 13h6M9 17h6",
  menu: "M4 6h16M4 12h16M4 18h16",
  collapse: "M14 6l-6 6 6 6",
  expand: "M10 6l6 6-6 6",
};

const NAV: { href: string; label: string; icon: keyof typeof ICONS; planned?: boolean; section?: string }[] = [
  { href: "/", label: "Dashboard overview", icon: "overview" },
  { href: "/clusters", label: "Clusters", icon: "clusters" },
  { href: "/drift", label: "Configuration drift", icon: "drift", section: "Modules" },
  { href: "/upgrade", label: "Upgrade readiness", icon: "upgrade" },
  { href: "/security", label: "Security & reliability", icon: "security" },
  { href: "/reports", label: "Customer reports", icon: "report" },
  { href: "/remediation", label: "Remediation tracking", icon: "report" },
];

function isActive(pathname: string, href: string): boolean {
  if (href === "/") return pathname === "/";
  return pathname === href || pathname.startsWith(`${href}/`);
}

export default function AppShell({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle?: ReactNode;
  children: ReactNode;
}) {
  const pathname = usePathname() || "/";
  const [identity, setIdentity] = useState<Identity | null>(null);
  const [identityError, setIdentityError] = useState("");
  const [loading, setLoading] = useState(true);
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [accountOpen, setAccountOpen] = useState(false);
  const accountRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let cancelled = false;
    void loadDashboardJson<Identity>("/api/backend/api/v1/me", "identity").then((result) => {
      if (cancelled) return;
      if (result.status === "ok") setIdentity(result.data);
      else setIdentityError(result.message);
      setLoading(false);
    });
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    if (!accountOpen) return;
    const onPointerDown = (event: PointerEvent) => {
      if (accountRef.current && !accountRef.current.contains(event.target as Node)) setAccountOpen(false);
    };
    const onKey = (event: KeyboardEvent) => { if (event.key === "Escape") setAccountOpen(false); };
    document.addEventListener("pointerdown", onPointerDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [accountOpen]);

  const logout = () => {
    void fetch("/api/auth/logout", { method: "POST" }).then(() => window.location.assign("/login"));
  };

  const initials = identity
    ? identity.subject.replace(/[^A-Za-z0-9]/g, "").slice(0, 2).toUpperCase() || "KS"
    : "…";

  return (
    <div className={`app-shell${collapsed ? " collapsed" : ""}${mobileOpen ? " mobile-open" : ""}`}>
      <aside className="sidebar" aria-label="Primary">
        <Link className="brand" href="/" onClick={() => setMobileOpen(false)}>
          <span className="brand-mark" aria-hidden="true">KS</span>
          <span className="brand-text">
            <span className="brand-name">KubeService</span>
            <span className="brand-sub">Report</span>
          </span>
        </Link>
        <nav className="nav" aria-label="Dashboard">
          {NAV.map((item) => (
            <span key={item.href}>
              {item.section && !collapsed ? <span className="nav-section">{item.section}</span> : null}
              <Link
                className={`nav-item${isActive(pathname, item.href) ? " active" : ""}`}
                href={item.href}
                aria-current={isActive(pathname, item.href) ? "page" : undefined}
                title={collapsed ? item.label : undefined}
                onClick={() => setMobileOpen(false)}
              >
                <Icon d={ICONS[item.icon]} />
                <span className="nav-label">{item.label}</span>
                {item.planned ? <span className="nav-planned">Planned</span> : null}
              </Link>
            </span>
          ))}
        </nav>
        <div className="sidebar-foot">
          <button
            type="button"
            className="collapse-btn"
            onClick={() => setCollapsed((value) => !value)}
            aria-expanded={!collapsed}
          >
            <Icon d={collapsed ? ICONS.expand : ICONS.collapse} />
            <span className="sidebar-foot-text">{collapsed ? "Expand" : "Collapse"}</span>
          </button>
        </div>
      </aside>
      {mobileOpen ? (
        <button
          type="button"
          className="sidebar-scrim"
          aria-label="Close navigation"
          onClick={() => setMobileOpen(false)}
        />
      ) : null}

      <div className="main-column">
        <header className="topbar">
          <button
            type="button"
            className="hamburger"
            aria-label="Open navigation"
            aria-expanded={mobileOpen}
            onClick={() => setMobileOpen(true)}
          >
            <Icon d={ICONS.menu} />
          </button>
          <div>
            <h1 className="topbar-title">{title}</h1>
            {subtitle ? <p className="topbar-sub">{subtitle}</p> : null}
          </div>
          <div className="account" ref={accountRef}>
            <button
              type="button"
              className="account-btn"
              aria-haspopup="menu"
              aria-expanded={accountOpen}
              onClick={() => setAccountOpen((value) => !value)}
            >
              <span className="avatar" aria-hidden="true">{initials}</span>
              <span>
                <span className="account-name">{identity ? identity.subject : "Account"}</span>
                <span className="account-role">{identity ? roleLabel(identity.role) : "…"}</span>
              </span>
            </button>
            {accountOpen && identity ? (
              <div className="account-menu" role="menu" aria-label="Account">
                <dl>
                  <div><dt>Subject</dt><dd className="mono">{identity.subject}</dd></div>
                  <div><dt>Role</dt><dd>{roleLabel(identity.role)} <span className="mono">({identity.role})</span></dd></div>
                  <div><dt>Provider</dt><dd className="mono">{identity.provider_id}</dd></div>
                  <div><dt>Customer</dt><dd className="mono">{identity.customer_id || "— (provider-wide)"}</dd></div>
                </dl>
                <button type="button" className="btn secondary small" onClick={logout} role="menuitem">Sign out</button>
              </div>
            ) : null}
          </div>
        </header>

        <main className="content">
          {loading ? (
            <div aria-busy="true" aria-label="Loading">
              <div className="skeleton skeleton-line" style={{ width: "38%" }} />
              <div className="skeleton skeleton-line" style={{ width: "72%" }} />
              <div className="metric-grid" style={{ marginTop: "1.4rem" }}>
                {[0, 1, 2, 3].map((i) => <div key={i} className="skeleton" style={{ height: 96 }} />)}
              </div>
              <div className="skeleton" style={{ height: 220 }} />
            </div>
          ) : identityError || !identity ? (
            <section className="card empty-state">
              <h2>Sign in required</h2>
              <p>Authenticate with the configured OIDC provider to view tenant-scoped clusters.</p>
              {identityError ? <div className="alert alert-error" role="alert">{identityError}</div> : null}
              <p>
                <Link className="btn" href="/login">Continue to sign in</Link>{" "}
                <button type="button" className="btn secondary" onClick={logout}>Sign out</button>
              </p>
            </section>
          ) : (
            children
          )}
        </main>
      </div>
    </div>
  );
}
