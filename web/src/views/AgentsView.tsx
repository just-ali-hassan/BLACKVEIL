export default function AgentsView() {
  return (
    <div className="p-4">
      <div className="rounded-[6px] border border-border-subtle bg-surface-base p-4">
        <p className="font-mono text-[11px] uppercase tracking-[0.06em] text-text-muted">
          Agents · /agents
        </p>
        <h2 className="mt-1 text-[15px] font-medium text-text-primary">
          Connected Agents & Health Diagnostics
        </h2>
        <p className="mt-2 font-mono text-[12px] text-text-secondary">
          Route tab ready for Slice 5B implementation (agents.yaml table, live health checks, and
          MCP tool schema pin review).
        </p>
      </div>
    </div>
  );
}
