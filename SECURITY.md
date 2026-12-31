# Security Policy — KubeService Report

## Reporting a vulnerability
Do NOT open a public issue with exploit details. Contact the maintainer
privately via GitHub (hamadalikhan8770/kubernets) security advisories, or the
workspace owner. We aim to acknowledge within 7 days.

## Product security principles
- Collector is read-only and least-privilege by default.
- Kubernetes Secret contents are never collected by default.
- Tenant isolation (provider → customer) is enforced from the first schema.
- No credentials, kubeconfig files, tokens or customer data in this repo
  (enforced by .gitignore; secret scanning runs in CI from KUB-6 onward).
- Use disposable local clusters for testing; never test against production
  clusters without explicit approval.
