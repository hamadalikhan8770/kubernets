export default function Home() {
  return (
    <main>
      <h1>KubeService Report</h1>
      <p>Local development shell only — the project runs locally, but this page is not a product feature.</p>
      <ul>
        <li>
          API health: <a href="http://localhost:8080/healthz">http://localhost:8080/healthz</a>
        </li>
        <li>Frontend health: this page (http://localhost:3000)</li>
      </ul>
      <p>
        Login, dashboard and all product modules are Phase 2 work and are <strong>not implemented</strong> in
        this shell. This page performs no authentication and calls no authenticated API.
      </p>
      <p>See <code>docs/local-development.md</code> for start/stop commands and the emulator limitations.</p>
    </main>
  );
}
