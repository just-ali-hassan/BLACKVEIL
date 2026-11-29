import type BetterSqlite3 from "better-sqlite3";

export interface CrashRecoverySummary {
  abortedTraces: number;
  abortedSpans: number;
  expiredApprovals: number;
  clearedLocks: number;
}

/**
 * Reconciles interrupted state after an unclean shutdown (`docs/DATABASE.md` §7.3):
 * - `running` traces & spans -> `aborted_crash`
 * - `pending` approvals -> `expired`
 * - stale `file_locks` -> deleted
 */
export function runStartupCrashRecovery(
  db: BetterSqlite3.Database,
  now = Date.now(),
): CrashRecoverySummary {
  const tx = db.transaction(() => {
    const tracesRes = db
      .prepare(
        "UPDATE traces SET status = 'aborted_crash', ended_at = COALESCE(ended_at, ?) WHERE status = 'running'",
      )
      .run(now);

    const spansRes = db
      .prepare(
        "UPDATE spans SET status = 'aborted_crash', ended_at = COALESCE(ended_at, ?) WHERE status = 'running'",
      )
      .run(now);

    const approvalsRes = db
      .prepare(
        "UPDATE approvals SET status = 'expired', decided_at = COALESCE(decided_at, ?) WHERE status = 'pending'",
      )
      .run(now);

    const locksRes = db.prepare("DELETE FROM file_locks").run();

    return {
      abortedTraces: tracesRes.changes,
      abortedSpans: spansRes.changes,
      expiredApprovals: approvalsRes.changes,
      clearedLocks: locksRes.changes,
    };
  });

  return tx.immediate();
}
