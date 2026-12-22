import {ArrowRight, Plus, ShieldAlert, ShieldCheck, Terminal} from 'lucide-react';
import type {GuardOsState, SystemCenterTab, WindowId} from '../types/os';

interface OverviewViewProps {
  osState: GuardOsState;
  onNavigateTab: (tab: SystemCenterTab) => void;
  onOpenWindow: (win: WindowId) => void;
  onTriggerDemoProcess: (kind: 'suspicious' | 'benign') => void;
}

function CornerBrackets() {
  return (
    <>
      <span
        aria-hidden="true"
        className="pointer-events-none absolute top-0 left-0 h-2.5 w-2.5 border-t-2 border-l-2 border-[#C8F904]"
      />
      <span
        aria-hidden="true"
        className="pointer-events-none absolute top-0 right-0 h-2.5 w-2.5 border-t-2 border-r-2 border-[#C8F904]"
      />
      <span
        aria-hidden="true"
        className="pointer-events-none absolute bottom-0 left-0 h-2.5 w-2.5 border-b-2 border-l-2 border-[#C8F904]"
      />
      <span
        aria-hidden="true"
        className="pointer-events-none absolute bottom-0 right-0 h-2.5 w-2.5 border-b-2 border-r-2 border-[#C8F904]"
      />
    </>
  );
}

export function OverviewView({
  osState,
  onNavigateTab,
  onOpenWindow,
  onTriggerDemoProcess,
}: OverviewViewProps) {
  const containedCount = osState.processes.filter((p) => p.status === 'paused_contained').length;
  const flaggedCount = osState.processes.filter((p) => p.status === 'flagged').length;
  const latestAudit = osState.auditLog[0];
  const latestIncident = osState.incidents[0];

  const phase1Done = osState.incidents.length > 0;
  const phase2Done = osState.latestTelemetry !== null;
  const phase3Done = osState.auditLog.some((a) => a.phase === 'Phase 3');

  const postureLabel =
    osState.pendingGate !== null
      ? 'Operator Review Required'
      : containedCount > 0
        ? 'Containment Active'
        : flaggedCount > 0
          ? 'Alert Under Observation'
          : 'Protected (simulated)';

  const activePolicies = osState.policies.filter((p) => p.enabled).length;

  return (
    <div className="space-y-8">
      {/* Cyber-Brutalist Hero Surface with Cobalt Backdrop Accent */}
      <div className="relative overflow-hidden border border-zinc-800 bg-[#080A12] p-6 md:p-8">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -top-24 -right-24 h-72 w-72 rounded-full bg-[#1026B5]/45 blur-3xl"
        />

        <div className="relative flex flex-col gap-6 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <p className="font-mono-tabular text-xs font-bold text-[#C8F904]">
              /01 · GUARD AI &amp; CONTROL SURFACE
            </p>
            <h1 className="mt-2 font-display text-4xl font-bold tracking-tight text-white md:text-5xl text-balance">
              SECURITY <span className="text-[#C8F904]">BUILT INTO</span> THE OS
            </h1>
            <p className="mt-3 max-w-2xl text-sm leading-relaxed text-zinc-300">
              In the planned OS, Linux controls will enforce policy boundaries; local heuristics and Gemini
              correlation deliver explainable evidence with zero unrestricted root access.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => onOpenWindow('terminal')}
              className="cyber-chamfer inline-flex items-center gap-2 border border-zinc-600 bg-[#05060A] px-5 py-2.5 font-mono-tabular text-xs font-semibold text-zinc-100 transition-colors hover:border-[#C8F904] hover:text-[#C8F904] whitespace-nowrap"
            >
              <Terminal className="h-3.5 w-3.5 text-[#C8F904]" />
              OPEN TERMINAL
            </button>
            <button
              type="button"
              onClick={() => onNavigateTab('scanner')}
              className="cyber-chamfer inline-flex items-center gap-2 bg-[#C8F904] px-5 py-2.5 font-mono-tabular text-xs font-bold text-[#05060A] transition-colors hover:bg-[#d8ff38] whitespace-nowrap"
            >
              RUN THREAT SCAN
              <ArrowRight className="h-4 w-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Signature Electric Cobalt KPI Strip + Solid Acid Volt Trust Boundary Block */}
      <div className="grid grid-cols-1 border border-zinc-800 lg:grid-cols-12">
        <div className="grid grid-cols-2 divide-x divide-y divide-blue-400/20 bg-gradient-to-r from-[#0B1A7A] via-[#1026B5] to-[#0E2096] sm:grid-cols-4 sm:divide-y-0 lg:col-span-8">
          <div className="p-5 text-center">
            <p className="font-display text-3xl font-bold text-[#C8F904] tabular-nums">
              {osState.processes.length}
            </p>
            <p className="mt-1 font-mono-tabular text-[11px] font-medium text-blue-100">
              SUPERVISED PIDS
            </p>
          </div>

          <div className="p-5 text-center">
            <p className="font-display text-3xl font-bold text-[#C8F904] tabular-nums">
              {activePolicies}
            </p>
            <p className="mt-1 font-mono-tabular text-[11px] font-medium text-blue-100">
              ACTIVE POLICIES
            </p>
          </div>

          <div className="p-5 text-center">
            <p className="font-display text-3xl font-bold text-[#C8F904] tabular-nums">
              {osState.incidents.length}
            </p>
            <p className="mt-1 font-mono-tabular text-[11px] font-medium text-blue-100">
              SAVED SCANS
            </p>
          </div>

          <div className="p-5 text-center">
            <p className="font-display text-3xl font-bold text-[#C8F904] tabular-nums">
              {osState.auditLog.length}
            </p>
            <p className="mt-1 font-mono-tabular text-[11px] font-medium text-blue-100">
              AUDIT RECORDS
            </p>
          </div>
        </div>

        <div className="flex flex-col justify-between bg-[#C8F904] text-[#05060A] lg:col-span-4">
          <div className="p-5">
            <div className="flex items-center justify-between font-mono-tabular text-[11px] font-bold">
              <span>TRUST BOUNDARY</span>
              {osState.pendingGate ? (
                <ShieldAlert className="h-4 w-4 text-[#05060A]" />
              ) : (
                <ShieldCheck className="h-4 w-4 text-[#05060A]" />
              )}
            </div>
            <p className="mt-2 font-display text-lg font-bold leading-snug">
              &ldquo;Model output is evidence. Only the policy engine authorizes OS actions.&rdquo;
            </p>
            <p className="mt-1.5 font-mono-tabular text-xs font-semibold">
              STATE: {postureLabel.toUpperCase()}
            </p>
          </div>
          <div className="h-2.5 w-full cyber-hazard-strip" />
        </div>
      </div>

      {/* Live Status Line */}
      <div className="grid grid-cols-1 gap-px border border-zinc-800 bg-zinc-800 md:grid-cols-2">
        <div className="bg-[#0A0C10] p-5">
          <span className="font-mono-tabular text-xs text-zinc-400">LATEST RECORDED EVENT</span>
          <p className="mt-2 text-sm font-semibold text-zinc-100">
            {latestAudit
              ? `${latestAudit.target} — ${latestAudit.decision.replace(/_/g, ' ')}`
              : 'Simulated boot baseline'}
          </p>
          <p className="mt-1 font-mono-tabular text-xs text-zinc-500">
            <span className="text-[#C8F904]">{latestAudit?.eventId ?? 'evt-boot-001'}</span> /{' '}
            {latestAudit?.phase ?? 'Phase 1'}
          </p>
        </div>

        <div className="bg-[#0A0C10] p-5">
          <span className="font-mono-tabular text-xs text-zinc-400">AI ENGINE &amp; TELEMETRY</span>
          <p className="mt-2 text-sm font-semibold text-zinc-100">
            Hybrid Local Heuristics + Gemini Correlation
          </p>
          <p className="mt-1 font-mono-tabular text-xs text-zinc-500">
            {latestIncident
              ? `Last scan: ${latestIncident.finalVerdict.toUpperCase()} (${latestIncident.localScore}/100)`
              : 'AppArmor planned · Audit log stored in browser'}
          </p>
        </div>
      </div>

      {/* L-Bracket Framed Three-Phase Workflow Cards */}
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="cyber-chamfer inline-block bg-zinc-900 border border-zinc-700 px-4 py-1.5">
            <h2 className="font-mono-tabular text-xs font-bold text-[#C8F904]">
              WORKFLOW MODULES · PHASES 01–03
            </h2>
          </div>
          <span className="font-mono-tabular text-xs text-zinc-500">
            One unified OS state across System Center &amp; Terminal
          </span>
        </div>

        <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
          <div className="relative flex flex-col justify-between border border-zinc-800 bg-[#0A0C10] p-5">
            <CornerBrackets />
            <div>
              <div className="flex items-center justify-between font-mono-tabular text-xs">
                <span className="font-bold text-zinc-400">01</span>
                <span className={phase1Done ? 'font-bold text-[#C8F904]' : 'text-zinc-500'}>
                  {phase1Done ? 'DONE' : 'READY'}
                </span>
              </div>
              <h3 className="mt-2 font-display text-2xl font-bold text-white">
                THREAT SCANNER
              </h3>
              <p className="mt-1 font-mono-tabular text-[11px] text-[#C8F904]">
                LOCAL URL &amp; MESSAGE ENGINE
              </p>
              <p className="mt-3 text-xs leading-relaxed text-zinc-400">
                Inspect synthetic phishing messages or URLs, review deterministic evidence, and
                enrich with Gemini threat reasoning.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigateTab('scanner')}
              className="mt-5 flex w-full items-center justify-between border-t border-zinc-800 pt-3.5 font-mono-tabular text-xs font-semibold text-zinc-200 transition-colors hover:text-[#C8F904]"
            >
              <span>OPEN MODULE</span>
              <span className="flex h-6 w-6 items-center justify-center border border-zinc-700 bg-[#05060A]">
                <Plus className="h-3.5 w-3.5" />
              </span>
            </button>
          </div>

          <div className="relative flex flex-col justify-between border border-zinc-800 bg-[#0A0C10] p-5">
            <CornerBrackets />
            <div>
              <div className="flex items-center justify-between font-mono-tabular text-xs">
                <span className="font-bold text-zinc-400">02</span>
                <span className={phase2Done ? 'font-bold text-[#C8F904]' : 'text-zinc-500'}>
                  {phase2Done ? 'OBSERVED' : 'READY'}
                </span>
              </div>
              <h3 className="mt-2 font-display text-2xl font-bold text-white">
                LIVE DAEMON
              </h3>
              <p className="mt-1 font-mono-tabular text-[11px] text-[#C8F904]">
                PROCESS &amp; NETWORK TELEMETRY
              </p>
              <p className="mt-3 text-xs leading-relaxed text-zinc-400">
                Trigger a harmless labelled test process and trace how guard-agent normalises
                PID, parent, and policy signals.
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                onTriggerDemoProcess('suspicious');
                onNavigateTab('daemon');
              }}
              className="mt-5 flex w-full items-center justify-between border-t border-zinc-800 pt-3.5 font-mono-tabular text-xs font-semibold text-zinc-200 transition-colors hover:text-[#C8F904]"
            >
              <span>TRIGGER TEST PROCESS</span>
              <span className="flex h-6 w-6 items-center justify-center border border-zinc-700 bg-[#05060A]">
                <Plus className="h-3.5 w-3.5" />
              </span>
            </button>
          </div>

          <div className="relative flex flex-col justify-between border border-zinc-800 bg-[#0A0C10] p-5">
            <CornerBrackets />
            <div>
              <div className="flex items-center justify-between font-mono-tabular text-xs">
                <span className="font-bold text-zinc-400">03</span>
                <span className={phase3Done ? 'font-bold text-[#C8F904]' : 'text-zinc-500'}>
                  {phase3Done ? 'DONE' : 'READY'}
                </span>
              </div>
              <h3 className="mt-2 font-display text-2xl font-bold text-white">
                POLICY &amp; RECOVERY
              </h3>
              <p className="mt-1 font-mono-tabular text-[11px] text-[#C8F904]">
                BOUNDED CONTAINMENT &amp; ROLLBACK
              </p>
              <p className="mt-3 text-xs leading-relaxed text-zinc-400">
                Approve operator gates for flagged processes, inspect YAML/JSON enforcement
                contracts, and execute reversible rollback.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigateTab('policy')}
              className="mt-5 flex w-full items-center justify-between border-t border-zinc-800 pt-3.5 font-mono-tabular text-xs font-semibold text-zinc-200 transition-colors hover:text-[#C8F904]"
            >
              <span>INSPECT RECOVERY</span>
              <span className="flex h-6 w-6 items-center justify-center border border-zinc-700 bg-[#05060A]">
                <Plus className="h-3.5 w-3.5" />
              </span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
