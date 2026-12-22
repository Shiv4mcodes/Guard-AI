import {Activity, AlertTriangle, CheckCircle2, PauseCircle, Play, Shield} from 'lucide-react';
import {useState} from 'react';
import type {
  PipelineTelemetryEvent,
  PolicyGateRequest,
  SimulatedProcess,
} from '../types/os';

interface DaemonTelemetryViewProps {
  processes: SimulatedProcess[];
  latestTelemetry: PipelineTelemetryEvent | null;
  pendingGate: PolicyGateRequest | null;
  onTriggerProcess: (kind: 'suspicious' | 'egress' | 'benign') => void;
  onOpenGate: () => void;
  onRollbackPid: (pid: number) => void;
}

const PIPELINE_STAGES = [
  {id: 1, title: 'COLLECT', detail: 'simulated feed'},
  {id: 2, title: 'NORMALISE', detail: 'PID, parent, trace'},
  {id: 3, title: 'DETECT', detail: 'Rules + baseline'},
  {id: 4, title: 'CORRELATE', detail: 'Cross-signal'},
  {id: 5, title: 'ASSESS', detail: 'Risk + confidence'},
  {id: 6, title: 'ENFORCE', detail: 'Policy gate'},
];

export function DaemonTelemetryView({
  processes,
  latestTelemetry,
  pendingGate,
  onTriggerProcess,
  onOpenGate,
  onRollbackPid,
}: DaemonTelemetryViewProps) {
  const [filter, setFilter] = useState<'all' | 'flagged' | 'contained'>('all');

  const filteredProcesses = processes.filter((proc) => {
    if (filter === 'flagged') return proc.status === 'flagged';
    if (filter === 'contained') return proc.status === 'paused_contained';
    return true;
  });

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-4 border-b border-zinc-800 pb-6 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <p className="font-mono-tabular text-xs font-medium text-[#C8F904]">
            /03 · PHASE 2 SUPERVISED DAEMON
          </p>
          <h1 className="mt-1 font-display text-3xl font-bold tracking-tight text-zinc-50 text-balance">
            PROCESS &amp; NETWORK TELEMETRY
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-zinc-400">
            guard-agent.service runs unprivileged with strict systemd isolation and observes
            controlled test-harness events.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => onTriggerProcess('suspicious')}
            className="cyber-chamfer inline-flex items-center gap-1.5 bg-[#C8F904] px-4 py-2 font-mono-tabular text-xs font-bold text-[#05060A] transition-colors hover:bg-[#d8ff38] whitespace-nowrap"
          >
            <Play className="h-3.5 w-3.5" />
            TRIGGER SUSPICIOUS PROCESS
          </button>
          <button
            type="button"
            onClick={() => onTriggerProcess('egress')}
            className="cyber-chamfer inline-flex items-center gap-1.5 border border-zinc-700 bg-[#05060A] px-3.5 py-2 font-mono-tabular text-xs font-medium text-zinc-200 transition-colors hover:border-zinc-500 hover:text-white whitespace-nowrap"
          >
            OUTBOUND PROBE
          </button>
          <button
            type="button"
            onClick={() => onTriggerProcess('benign')}
            className="cyber-chamfer inline-flex items-center gap-1.5 border border-zinc-700 bg-[#05060A] px-3.5 py-2 font-mono-tabular text-xs font-medium text-zinc-200 transition-colors hover:border-zinc-500 hover:text-white whitespace-nowrap"
          >
            BENIGN WORKER
          </button>
        </div>
      </div>

      {/* 6-Stage Pipeline Tracker */}
      <div className="border border-zinc-800 bg-[#0A0C10]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 px-5 py-3.5">
          <div>
            <h2 className="font-mono-tabular text-xs font-bold text-zinc-100">
              AI SECURITY INTELLIGENCE PIPELINE
            </h2>
            <p className="mt-0.5 font-mono-tabular text-xs text-zinc-500">
              {latestTelemetry
                ? `EVENT ${latestTelemetry.eventId} · PID ${latestTelemetry.pid} (${latestTelemetry.label})`
                : 'Trigger a controlled test process above to trace an event end to end.'}
            </p>
          </div>
          {pendingGate && (
            <button
              type="button"
              onClick={onOpenGate}
              className="cyber-chamfer inline-flex items-center gap-1.5 border border-amber-500/60 bg-amber-950/30 px-3.5 py-1.5 font-mono-tabular text-xs font-bold text-amber-300 transition-colors hover:bg-amber-950/50 whitespace-nowrap"
            >
              <AlertTriangle className="h-3.5 w-3.5" />
              REVIEW GATE ({pendingGate.policyId})
            </button>
          )}
        </div>

        <div className="grid grid-cols-2 gap-px bg-zinc-800 sm:grid-cols-3 lg:grid-cols-6">
          {PIPELINE_STAGES.map((stage) => {
            const active = latestTelemetry !== null && latestTelemetry.stageCompleted >= stage.id;
            return (
              <div
                key={stage.id}
                className={`p-3.5 transition-colors ${
                  active ? 'bg-[#0B1766]' : 'bg-[#05060A]'
                }`}
              >
                <div className="flex items-center justify-between font-mono-tabular text-xs">
                  <span className="text-zinc-500">/0{stage.id}</span>
                  <span className={active ? 'font-bold text-[#C8F904]' : 'text-zinc-600'}>
                    {active ? 'OK' : 'IDLE'}
                  </span>
                </div>
                <p className="mt-2 font-mono-tabular text-xs font-bold text-zinc-100">
                  {stage.title}
                </p>
                <p className="mt-0.5 font-mono-tabular text-[11px] text-zinc-500">{stage.detail}</p>
              </div>
            );
          })}
        </div>

        {latestTelemetry && (
          <div className="grid grid-cols-1 gap-4 border-t border-zinc-800 p-5 text-xs md:grid-cols-2">
            <div className="space-y-1 font-mono-tabular text-zinc-300">
              <p>
                <span className="text-zinc-500">executable:</span> {latestTelemetry.executable}
              </p>
              <p>
                <span className="text-zinc-500">provenance:</span> {latestTelemetry.provenance} ·
                ppid {latestTelemetry.ppid}
              </p>
              <p>
                <span className="text-zinc-500">destination:</span> {latestTelemetry.destination}
              </p>
            </div>
            <div className="space-y-1">
              <p className="font-mono-tabular text-zinc-300">
                <span className="text-zinc-500">policy_match:</span>{' '}
                {latestTelemetry.matchedPolicyId ?? 'none'} · risk {latestTelemetry.riskScore}/100
                (conf {Math.round(latestTelemetry.confidence * 100)}%)
              </p>
              {latestTelemetry.aiSummary ? (
                <p className="text-zinc-300 leading-relaxed">
                  <span className="font-mono-tabular font-bold text-[#C8F904]">
                    GEMINI CORRELATION:
                  </span>{' '}
                  {latestTelemetry.aiSummary}
                </p>
              ) : latestTelemetry.aiError ? (
                <p className="text-amber-300">
                  Deterministic policy applied (AI correlation unavailable: {latestTelemetry.aiError})
                </p>
              ) : (
                <p className="font-mono-tabular text-zinc-500">Correlating telemetry signal...</p>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Process Telemetry Data Grid */}
      <div className="border border-zinc-800 bg-[#0D0E10]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 px-5 py-3.5">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-[#C8F904]" />
            <h2 className="font-mono-tabular text-xs font-bold text-zinc-100">
              SUPERVISED PROCESS TABLE
            </h2>
          </div>

          <div className="flex items-center border border-zinc-700 bg-[#09090B]">
            {(['all', 'flagged', 'contained'] as const).map((tab) => (
              <button
                key={tab}
                type="button"
                onClick={() => setFilter(tab)}
                className={`px-3 py-1 font-mono-tabular text-xs uppercase transition-colors whitespace-nowrap ${
                  filter === tab
                    ? 'bg-[#C8F904] font-bold text-[#09090B]'
                    : 'text-zinc-400 hover:text-zinc-100'
                }`}
              >
                {tab}
              </button>
            ))}
          </div>
        </div>

        {filteredProcesses.length === 0 ? (
          <div className="px-5 py-8 text-center font-mono-tabular text-xs text-zinc-500">
            No processes match the "{filter}" filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-zinc-800 bg-[#09090B] font-mono-tabular text-zinc-500">
                  <th className="px-5 py-3 font-medium">PID / PPID</th>
                  <th className="px-4 py-3 font-medium">PROCESS &amp; EXECUTABLE</th>
                  <th className="px-4 py-3 font-medium">LABEL</th>
                  <th className="px-4 py-3 font-medium">DESTINATION</th>
                  <th className="px-4 py-3 text-right font-medium">CPU / MEM</th>
                  <th className="px-4 py-3 font-medium">STATE</th>
                  <th className="px-5 py-3 text-right font-medium">ACTION</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800">
                {filteredProcesses.map((proc) => (
                  <tr key={proc.pid} className="transition-colors hover:bg-zinc-900/70">
                    <td className="px-5 py-3 font-mono-tabular text-zinc-300 whitespace-nowrap">
                      {proc.pid} <span className="text-zinc-600">/ {proc.ppid}</span>
                    </td>
                    <td className="px-4 py-3">
                      <p className="font-medium text-zinc-100">{proc.name}</p>
                      <p className="font-mono-tabular text-[11px] text-zinc-500">
                        {proc.executable}
                      </p>
                    </td>
                    <td className="px-4 py-3 font-mono-tabular text-zinc-300 whitespace-nowrap">
                      {proc.label}
                    </td>
                    <td className="px-4 py-3 font-mono-tabular text-zinc-500 whitespace-nowrap">
                      {proc.destination}
                    </td>
                    <td className="px-4 py-3 text-right font-mono-tabular text-zinc-300 whitespace-nowrap">
                      {proc.cpuPct.toFixed(1)}% · {proc.memoryMb} MB
                    </td>
                    <td className="px-4 py-3 font-mono-tabular whitespace-nowrap">
                      {proc.status === 'paused_contained' ? (
                        <span className="inline-flex items-center gap-1.5 font-bold text-[#C8F904]">
                          <PauseCircle className="h-3.5 w-3.5" />
                          PAUSED · CONTAINED
                        </span>
                      ) : proc.status === 'flagged' ? (
                        <span className="inline-flex items-center gap-1.5 font-bold text-amber-400">
                          <AlertTriangle className="h-3.5 w-3.5" />
                          FLAGGED · PENDING
                        </span>
                      ) : proc.status === 'allowlisted' ? (
                        <span className="inline-flex items-center gap-1.5 font-medium text-zinc-400">
                          <Shield className="h-3.5 w-3.5 text-zinc-500" />
                          ALLOWLISTED
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 font-medium text-emerald-400">
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          RUNNING
                        </span>
                      )}
                    </td>
                    <td className="px-5 py-3 text-right font-mono-tabular whitespace-nowrap">
                      {proc.status === 'flagged' && pendingGate?.pid === proc.pid && (
                        <button
                          type="button"
                          onClick={onOpenGate}
                          className="border border-amber-500/60 bg-amber-950/30 px-2.5 py-1 text-xs font-bold text-amber-300 transition-colors hover:bg-amber-950/60"
                        >
                          OPEN GATE
                        </button>
                      )}
                      {proc.status === 'paused_contained' && (
                        <button
                          type="button"
                          onClick={() => onRollbackPid(proc.pid)}
                          className="border border-[#C8F904] bg-[#C8F904]/10 px-2.5 py-1 text-xs font-bold text-[#C8F904] transition-colors hover:bg-[#C8F904] hover:text-[#09090B]"
                        >
                          RESUME
                        </button>
                      )}
                      {(proc.status === 'running' || proc.status === 'allowlisted') && (
                        <span className="text-zinc-600">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
