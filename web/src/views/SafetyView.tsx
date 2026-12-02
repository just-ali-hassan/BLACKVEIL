export default function SafetyView() {
  return (
    <div className="p-4">
      <div className="rounded-[6px] border border-border-subtle bg-surface-base p-4">
        <p className="font-mono text-[11px] uppercase tracking-[0.06em] text-text-muted">
          Safety · /safety
        </p>
        <h2 className="mt-1 text-[15px] font-medium text-text-primary">
          Snapshots, Rollback & Safety Policy
        </h2>
        <p className="mt-2 font-mono text-[12px] text-text-secondary">
          Route tab ready for Slice 5B implementation (pre-mutation snapshot diff/rollback, dirty
          worktree discard, and policy/blacklist controls).
        </p>
      </div>
    </div>
  );
}
