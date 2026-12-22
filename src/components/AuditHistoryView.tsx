import {RotateCcw, Search} from 'lucide-react';
import {useState} from 'react';
import type {AuditEntry, SimulatedProcess} from '../types/os';

interface AuditHistoryViewProps {
  auditLog: AuditEntry[];
  processes: SimulatedProcess[];
  onRollbackPid: (pid: number) => void;
}

export function AuditHistoryView({
  auditLog,
  processes,
  onRollbackPid,
}: AuditHistoryViewProps) {
  const [phaseFilter, setPhaseFilter] = useState<'all' | 'Phase 1' | 'Phase 2' | 'Phase 3'>('all');
  const [query, setQuery] = useState('');

  const filtered = auditLog.filter((entry) => {
    if (phaseFilter !== 'all' && entry.phase !== phaseFilter) return false;
    if (!query.trim()) return true;
    const q = query.toLowerCase();
    return (
      entry.eventId.toLowerCase().includes(q) ||
      entry.policyId.toLowerCase().includes(q) ||
      entry.target.toLowerCase().includes(q) ||
      entry.decision.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      <div className="border-b border-zinc-800 pb-6">
        <p className="font-mono-tabular text-xs font-medium text-[#C8F904]">
          /05 · AUDITABLE DECISIONS
        </p>
        <h1 className="mt-1 font-display text-3xl font-bold tracking-tight text-zinc-50 text-balance">
          SECURITY EVENT &amp; RECOVERY TRAIL
        </h1>
        <p className="mt-1.5 max-w-2xl text-sm text-zinc-400">
          Every detection verdict, policy gate confirmation, containment action, and rollback is
          recorded with evidence and model version.
        </p>
      </div>

      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center border border-zinc-700 bg-[#09090B]">
          {(['all', 'Phase 1', 'Phase 2', 'Phase 3'] as const).map((phase) => (
            <button
              key={phase}
              type="button"
              onClick={() => setPhaseFilter(phase)}
              className={`px-3 py-1.5 font-mono-tabular text-xs transition-colors whitespace-nowrap ${
                phaseFilter === phase
                  ? 'bg-[#C8F904] font-bold text-[#09090B]'
                  : 'text-zinc-400 hover:text-zinc-100'
              }`}
            >
              {phase === 'all' ? 'ALL' : phase.toUpperCase()}
            </button>
          ))}
        </div>

        <div className="relative w-full sm:w-72">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by event ID, policy, target..."
            className="w-full border border-zinc-700 bg-[#09090B] py-2 pl-9 pr-3 font-mono-tabular text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-[#C8F904] focus:outline-none"
          />
        </div>
      </div>

      <div className="border border-zinc-800 bg-[#0D0E10] divide-y divide-zinc-800">
        {filtered.length === 0 ? (
          <div className="px-5 py-8 text-center font-mono-tabular text-xs text-zinc-500">
            No audit records match your current filter.
          </div>
        ) : (
          filtered.map((entry) => {
            const targetStillContained =
              entry.reversible &&
              !entry.revertedAt &&
              typeof entry.targetPid === 'number' &&
              processes.some(
                (p) => p.pid === entry.targetPid && p.status === 'paused_contained',
              );

            return (
              <div key={entry.eventId} className="space-y-2.5 px-5 py-4">
                <div className="flex flex-wrap items-center justify-between gap-2 font-mono-tabular text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-bold text-[#C8F904]">{entry.eventId}</span>
                    <span aria-hidden="true" className="text-zinc-700">
                      /
                    </span>
                    <span className="text-zinc-200">{entry.phase}</span>
                    <span aria-hidden="true" className="text-zinc-700">
                      /
                    </span>
                    <span className="text-zinc-400">
                      actor:{' '}
                      {entry.actor === 'guard-core'
                        ? 'guard-core'
                        : entry.actor === 'guard-agent'
                          ? 'guard-agent'
                          : entry.actor}
                    </span>
                    <span aria-hidden="true" className="text-zinc-700">
                      /
                    </span>
                    <span className="text-zinc-400">policy: {entry.policyId}</span>
                  </div>

                  <span className="text-zinc-500">
                    {new Date(entry.timestamp).toLocaleTimeString()}
                  </span>
                </div>

                <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <div>
                    <p className="text-sm font-medium text-zinc-100">
                      {entry.target} —{' '}
                      <span className="font-mono-tabular text-[#C8F904]">{entry.decision}</span>
                    </p>
                    <p className="mt-1 text-xs text-zinc-400">
                      Evidence: {entry.evidence.join(' · ')}
                    </p>
                  </div>

                  <div className="shrink-0 font-mono-tabular text-xs">
                    {targetStillContained && typeof entry.targetPid === 'number' ? (
                      <button
                        type="button"
                        onClick={() => onRollbackPid(entry.targetPid!)}
                        className="inline-flex items-center gap-1.5 bg-[#C8F904] px-3 py-1.5 font-bold text-[#09090B] transition-colors hover:bg-[#d8ff38] whitespace-nowrap"
                      >
                        <RotateCcw className="h-3.5 w-3.5" />
                        ROLLBACK
                      </button>
                    ) : entry.revertedAt ? (
                      <span className="font-medium text-emerald-400">
                        REVERTED · {new Date(entry.revertedAt).toLocaleTimeString()}
                      </span>
                    ) : (
                      <span className="text-zinc-500">{entry.modelVersion}</span>
                    )}
                  </div>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
