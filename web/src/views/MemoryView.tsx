export default function MemoryView() {
  return (
    <div className="p-4">
      <div className="rounded-[6px] border border-border-subtle bg-surface-base p-4">
        <p className="font-mono text-[11px] uppercase tracking-[0.06em] text-text-muted">
          Memory · /memory
        </p>
        <h2 className="mt-1 text-[15px] font-medium text-text-primary">
          Shared Memory & Context Sync Preview
        </h2>
        <p className="mt-2 font-mono text-[12px] text-text-secondary">
          Route tab ready for Slice 5B implementation (Hybrid RRF / FTS5 search, CRUD drawer, and
          BLACKVEIL.md / AGENTS.md sync preview).
        </p>
      </div>
    </div>
  );
}
