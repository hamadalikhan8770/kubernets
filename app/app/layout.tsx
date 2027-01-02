import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "KubeService Report — Kubernetes operations dashboard",
  description:
    "Tenant-scoped Kubernetes operations reporting: cluster health, configuration drift, upgrade readiness, security and remediation.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
