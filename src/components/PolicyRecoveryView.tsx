import {RotateCcw, ShieldCheck, ShieldOff} from 'lucide-react';
import type {AuditEntry, PolicyRule, SimulatedProcess} from '../types/os';

interface PolicyRecoveryViewProps {
  policies: PolicyRule[];
  processes: SimulatedProcess[];
  auditLog: AuditEntry[];
  onTogglePolicy: (policyId: string) => void;
  onRollbackPid: (pid: number) => void;
}

export function PolicyRecoveryView({
  policies,
  processes,
  auditLog,
  onTogglePolicy,
  onRollbackPid,
}: PolicyRecoveryViewProps) {
  const containedProcesses = processes.filter((p) => p.status === 'paused_contained');
  const latestPhase3Audit = auditLog.find((entry) => entry.phase === 'Phase 3');

  const sampleYaml = `rules:
  - id: suspicious-test-process
    match:
      label: "guard-demo-suspicious"
    severity: high
    action: notify_and_pause
    require_confirmation: true
    audit: true`;

  const responseContract = latestPhase3Audit
    ? {
        event_id: latestPhase3Audit.eventId,
        decision: latestPhase3Audit.decision,
        policy_id: latestPhase3Audit.policyId,
        requires_confirmation: true,
        rollback: latestPhase3Audit.rollbackAction ?? 'resume_test_process',
        reverted_at: latestPhase3Audit.revertedAt ?? null,
      }
    : {
        event_id: 'evt-demo-pending',
        decision: 'notify_and_pause',
        policy_id: 'suspicious-test-process',
        requires_confirmation: true,
        rollback: 'resume_test_process',
      };

  return (
    <div className="space-y-8">
      <div className="border-b border-zinc-800 pb-6">
        <p className="font-mono-tabular text-xs font-medium text-[#C8F904]">
          /04 · PHASE 3 POLICY &amp; RECOVERY
        </p>
        <h1 className="mt-1 font-display text-3xl font-bold tracking-tight text-zinc-50 text-balance">
          POLICY GATES &amp; REVERSIBLE CONTAINMENT
        </h1>
        <p className="mt-1.5 max-w-2xl text-sm text-zinc-400">
          High-impact OS actions require explicit policy rules, human confirmation gates, and
          reversible recovery controls.
        </p>
      </div>

      {/* Active Reversible Containment Queue */}
      <div className="border border-zinc-800 bg-[#0D0E10] p-5">
        <div className="flex items-center justify-between border-b border-zinc-800 pb-3">
          <div>
            <h2 className="font-mono-tabular text-xs font-bold text-zinc-100">
              ACTIVE CONTAINMENT &amp; RECOVERY QUEUE
            </h2>
            <p className="mt-0.5 text-xs text-zinc-400">
              Undo containment actions cleanly and verify the test environment returns to normal.
            </p>
          </div>
          <span className="font-mono-tabular text-xs text-[#C8F904]">
            {containedProcesses.length} CONTAINED
          </span>
        </div>

        {containedProcesses.length === 0 ? (
          <div className="py-6 font-mono-tabular text-xs text-zinc-500">
            No processes are currently paused or contained. Trigger a suspicious test process in
            Live Daemon or Diagnostic Terminal and approve its Policy Gate to test reversible
            recovery.
          </div>
        ) : (
          <div className="divide-y divide-zinc-800">
            {containedProcesses.map((proc) => (
              <div
                key={proc.pid}
                className="flex flex-col gap-3 py-4 sm:flex-row sm:items-center sm:justify-between"
              >
                <div>
                  <p className="text-sm font-semibold text-zinc-100">
                    {proc.name}{' '}
                    <span className="font-mono-tabular text-xs font-normal text-zinc-400">
                      (PID {proc.pid} · {proc.label})
                    </span>
                  </p>
                  <p className="mt-0.5 font-mono-tabular text-xs text-zinc-500">
                    {proc.executable} · Event {proc.linkedEventId ?? 'evt-demo'}
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => onRollbackPid(proc.pid)}
                  className="cyber-chamfer inline-flex items-center gap-2 bg-[#C8F904] px-5 py-2 font-mono-tabular text-xs font-bold text-[#05060A] transition-colors hover:bg-[#d8ff38] whitespace-nowrap shrink-0"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  ROLLBACK ACTION (RESUME PROCESS)
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Policy Rules Table */}
      <div className="border border-zinc-800 bg-[#0D0E10]">
        <div className="border-b border-zinc-800 px-5 py-3.5">
          <h2 className="font-mono-tabular text-xs font-bold text-zinc-100">
            DETERMINISTIC POLICY RULES
          </h2>
        </div>

        <div className="divide-y divide-zinc-800">
          {policies.map((rule) => (
            <div
              key={rule.id}
              className="flex flex-col gap-3 px-5 py-4 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-semibold text-zinc-100">{rule.name}</span>
                  <span className="font-mono-tabular text-xs text-zinc-500">/ {rule.id}</span>
                </div>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono-tabular text-xs text-zinc-400">
                  <span>match: {rule.matchLabel}</span>
                  <span aria-hidden="true">/</span>
                  <span>severity: {rule.severity}</span>
                  <span aria-hidden="true">/</span>
                  <span>action: {rule.action}</span>
                  <span aria-hidden="true">/</span>
                  <span>gate: {rule.requireConfirmation ? 'required' : 'auto'}</span>
                </div>
              </div>

              <button
                type="button"
                onClick={() => onTogglePolicy(rule.id)}
                className={`inline-flex items-center gap-1.5 border px-3 py-1.5 font-mono-tabular text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  rule.enabled
                    ? 'border-[#C8F904]/60 bg-[#C8F904]/10 text-[#C8F904] hover:bg-[#C8F904]/20'
                    : 'border-zinc-700 bg-[#09090B] text-zinc-400 hover:text-zinc-200'
                }`}
              >
                {rule.enabled ? (
                  <>
                    <ShieldCheck className="h-3.5 w-3.5" />
                    ENABLED
                  </>
                ) : (
                  <>
                    <ShieldOff className="h-3.5 w-3.5" />
                    DISABLED
                  </>
                )}
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* Policy YAML & Response Contract */}
      <div className="grid grid-cols-1 gap-px border border-zinc-800 bg-zinc-800 lg:grid-cols-2">
        <div className="bg-[#0D0E10] p-5">
          <h3 className="font-mono-tabular text-xs font-bold text-[#C8F904]">
            POLICY DEFINITION (YAML)
          </h3>
          <pre className="mt-3 overflow-x-auto border border-zinc-800 bg-[#09090B] p-4 font-mono-tabular text-xs leading-relaxed text-zinc-300">
            {sampleYaml}
          </pre>
        </div>

        <div className="bg-[#0D0E10] p-5">
          <h3 className="font-mono-tabular text-xs font-bold text-emerald-400">
            BOUNDED RESPONSE CONTRACT (JSON)
          </h3>
          <pre className="mt-3 overflow-x-auto border border-zinc-800 bg-[#09090B] p-4 font-mono-tabular text-xs leading-relaxed text-zinc-300">
            {JSON.stringify(responseContract, null, 2)}
          </pre>
        </div>
      </div>
    </div>
  );
}
