import {
  Activity,
  FileSearch,
  History,
  LayoutDashboard,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import {useEffect, useState} from 'react';
import {AuditHistoryView} from './components/AuditHistoryView';
import {DaemonTelemetryView} from './components/DaemonTelemetryView';
import {DiagnosticTerminal} from './components/DiagnosticTerminal';
import {GuardLogo} from './components/GuardLogo';
import {OverviewView} from './components/OverviewView';
import {PolicyGateModal} from './components/PolicyGateModal';
import {PolicyRecoveryView} from './components/PolicyRecoveryView';
import {ThreatScannerView} from './components/ThreatScannerView';
import {analyzeInputLocally, mergeVerdict} from './engine/localDetector';
import {
  clearOsState,
  evaluateTelemetryEvent,
  loadOsState,
  nextEventId,
  saveOsState,
} from './engine/osStore';
import type {
  AiThreatAnalysis,
  AuditEntry,
  GuardOsState,
  OsNotification,
  SimulatedProcess,
  SystemCenterTab,
  TerminalLine,
  ThreatScanResult,
  WindowId,
} from './types/os';

const NAV_ITEMS: Array<{
  id: SystemCenterTab;
  index: string;
  label: string;
  Icon: typeof LayoutDashboard;
}> = [
  {id: 'overview', index: '/01', label: 'OVERVIEW', Icon: LayoutDashboard},
  {id: 'scanner', index: '/02', label: 'THREAT SCANNER', Icon: FileSearch},
  {id: 'daemon', index: '/03', label: 'LIVE DAEMON', Icon: Activity},
  {id: 'policy', index: '/04', label: 'POLICY & RECOVERY', Icon: ShieldCheck},
  {id: 'audit', index: '/05', label: 'AUDIT HISTORY', Icon: History},
];

export default function App() {
  const [osState, setOsState] = useState<GuardOsState>(() => loadOsState());
  const [activeWindow, setActiveWindow] = useState<WindowId>('system-center');
  const [activeTab, setActiveTab] = useState<SystemCenterTab>('overview');
  const [gateModalOpen, setGateModalOpen] = useState(false);

  useEffect(() => {
    saveOsState(osState);
  }, [osState]);

  function appendTerminalLines(lines: Array<Omit<TerminalLine, 'id' | 'timestamp'>>) {
    const now = new Date().toISOString();
    const stamped = lines.map((l, idx) => ({
      ...l,
      id: `term-${Date.now()}-${idx}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: now,
    }));
    setOsState((prev) => ({
      ...prev,
      terminalHistory: [...prev.terminalHistory, ...stamped].slice(-120),
    }));
  }

  function pushNotification(notif: Omit<OsNotification, 'id' | 'timestamp'>) {
    const item: OsNotification = {
      ...notif,
      id: `notif-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: new Date().toISOString(),
    };
    setOsState((prev) => ({
      ...prev,
      notifications: [item, ...prev.notifications].slice(0, 3),
    }));
  }

  function dismissNotification(id: string) {
    setOsState((prev) => ({
      ...prev,
      notifications: prev.notifications.filter((n) => n.id !== id),
    }));
  }

  function handleRecordScan(scan: ThreatScanResult) {
    const entry: AuditEntry = {
      eventId: scan.id,
      timestamp: scan.timestamp,
      phase: 'Phase 1',
      actor: 'guard-core',
      policyId:
        scan.finalVerdict === 'safe' ? 'content-baseline-allow' : 'content-warning-preserve',
      target: scan.rawValue.slice(0, 64),
      decision: scan.policyDecision,
      modelVersion: scan.aiAnalysis?.modelVersion ?? scan.localModelVersion,
      evidence: scan.localEvidence.slice(0, 3),
      reversible: false,
    };

    setOsState((prev) => ({
      ...prev,
      incidents: [scan, ...prev.incidents].slice(0, 25),
      auditLog: [entry, ...prev.auditLog].slice(0, 60),
    }));

    if (scan.finalVerdict !== 'safe') {
      pushNotification({
        title: `Threat Scan Verdict: ${scan.finalVerdict.replace('_', ' ')}`,
        message: `Risk score ${scan.localScore}/100 · ${scan.policyDecision}`,
        severity: scan.finalVerdict === 'high_risk' ? 'critical' : 'warning',
      });
    }
  }

  async function triggerDemoProcess(kind: 'suspicious' | 'egress' | 'benign') {
    const pid = Math.floor(1400 + Math.random() * 7500);
    const eventId = nextEventId('evt-demo');
    const now = new Date().toISOString();

    const newProcess: SimulatedProcess =
      kind === 'suspicious'
        ? {
            pid,
            ppid: 740,
            name: 'test-harness-proc',
            executable: '/opt/guard-ai/tests/harness_exec.py --demo',
            label: 'guard-demo-suspicious',
            destination: '198.51.100.42:443 (test-net)',
            cpuPct: 3.8,
            memoryMb: 34,
            startedAt: now,
            status: 'flagged',
            linkedEventId: eventId,
          }
        : kind === 'egress'
          ? {
              pid,
              ppid: 740,
              name: 'net-probe-test',
              executable: '/usr/bin/curl https://probe.invalid/beacon',
              label: 'guard-demo-egress',
              destination: 'probe.invalid:443',
              cpuPct: 0.7,
              memoryMb: 18,
              startedAt: now,
              status: 'flagged',
              linkedEventId: eventId,
            }
          : {
              pid,
              ppid: 412,
              name: 'telemetry-sync-worker',
              executable: '/opt/guard-ai/bin/local-compactor',
              label: 'system-verified',
              destination: 'unix:/run/guard-ai/sqlite.sock',
              cpuPct: 0.4,
              memoryMb: 22,
              startedAt: now,
              status: 'running',
              linkedEventId: eventId,
            };

    const {telemetry, matchedPolicy, gateRequest} = evaluateTelemetryEvent(
      newProcess,
      osState.policies,
    );

    const processToStore: SimulatedProcess = {
      ...newProcess,
      status:
        gateRequest !== null
          ? 'flagged'
          : matchedPolicy?.action === 'warn_and_preserve'
            ? 'flagged'
            : 'running',
    };

    const auditEntry: AuditEntry = {
      eventId,
      timestamp: now,
      phase: 'Phase 2',
      actor: 'guard-agent',
      policyId: matchedPolicy?.id ?? 'unmatched-baseline',
      target: `${newProcess.name} (PID ${pid})`,
      targetPid: pid,
      decision:
        gateRequest !== null
          ? 'pending_operator_confirmation'
          : matchedPolicy?.action ?? 'allow',
      modelVersion: 'sim-rules-0.1',
      evidence: [
        `Label: ${newProcess.label}`,
        `Parent PID: ${newProcess.ppid}`,
        `Destination: ${newProcess.destination}`,
      ],
      reversible: false,
    };

    setOsState((prev) => ({
      ...prev,
      processes: [processToStore, ...prev.processes].slice(0, 20),
      latestTelemetry: telemetry,
      pendingGate: gateRequest ?? prev.pendingGate,
      auditLog: [auditEntry, ...prev.auditLog].slice(0, 60),
    }));

    appendTerminalLines([
      {
        kind: gateRequest ? 'warning' : 'success',
        text: `[guard-agent] event=${eventId} pid=${pid} label=${newProcess.label} policy=${matchedPolicy?.id ?? 'none'}`,
      },
    ]);

    if (gateRequest) {
      setGateModalOpen(true);
      pushNotification({
        title: `Policy Gate: ${gateRequest.policyId}`,
        message: `${newProcess.name} (PID ${pid}) flagged for operator confirmation.`,
        severity: 'warning',
        actionLabel: 'OPEN GATE',
        linkedGateEventId: eventId,
      });
    } else if (kind === 'egress') {
      pushNotification({
        title: 'Outbound Probe Logged',
        message: `${newProcess.name} (PID ${pid}) warned and preserved in audit history.`,
        severity: 'info',
      });
    }

    if (kind !== 'benign') {
      try {
        const res = await fetch('/api/analyze-telemetry', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({
            pid: newProcess.pid,
            ppid: newProcess.ppid,
            executable: newProcess.executable,
            label: newProcess.label,
            destination: newProcess.destination,
            ruleMatch: matchedPolicy?.id ?? 'none',
          }),
        });
        const payload = await res.json();
        if (res.ok && payload.summary) {
          setOsState((prev) => ({
            ...prev,
            latestTelemetry:
              prev.latestTelemetry?.eventId === eventId
                ? {...prev.latestTelemetry, aiSummary: payload.summary}
                : prev.latestTelemetry,
            pendingGate:
              prev.pendingGate?.eventId === eventId
                ? {...prev.pendingGate, aiSummary: payload.summary}
                : prev.pendingGate,
          }));
        } else if (!res.ok) {
          setOsState((prev) => ({
            ...prev,
            latestTelemetry:
              prev.latestTelemetry?.eventId === eventId
                ? {...prev.latestTelemetry, aiError: payload.error || 'Correlation unavailable'}
                : prev.latestTelemetry,
          }));
        }
      } catch {
        setOsState((prev) => ({
          ...prev,
          latestTelemetry:
            prev.latestTelemetry?.eventId === eventId
              ? {...prev.latestTelemetry, aiError: 'Network error reaching correlation proxy'}
              : prev.latestTelemetry,
        }));
      }
    }
  }

  function handleConfirmContainment() {
    const gate = osState.pendingGate;
    if (!gate) return;
    const now = new Date().toISOString();

    const auditEntry: AuditEntry = {
      eventId: nextEventId('evt-enforce'),
      timestamp: now,
      phase: 'Phase 3',
      actor: 'policy-engine',
      policyId: gate.policyId,
      target: `${gate.processName} (PID ${gate.pid})`,
      targetPid: gate.pid,
      decision: 'notify_and_pause',
      modelVersion: 'policy-adapter-0.1',
      evidence: gate.evidence,
      reversible: true,
      rollbackAction: gate.rollback,
    };

    setOsState((prev) => ({
      ...prev,
      processes: prev.processes.map((p) =>
        p.pid === gate.pid ? {...p, status: 'paused_contained'} : p,
      ),
      pendingGate: null,
      auditLog: [auditEntry, ...prev.auditLog].slice(0, 60),
      notifications: prev.notifications.filter((n) => n.linkedGateEventId !== gate.eventId),
    }));
    setGateModalOpen(false);

    appendTerminalLines([
      {
        kind: 'success',
        text: `[policy-engine] ${auditEntry.eventId}: paused PID ${gate.pid} (${gate.policyId}). Rollback ready: ${gate.rollback}`,
      },
    ]);

    pushNotification({
      title: 'Containment Enforced',
      message: `PID ${gate.pid} paused by ${gate.policyId}. Reversible rollback available.`,
      severity: 'info',
    });
  }

  function handleDismissAllowlist() {
    const gate = osState.pendingGate;
    if (!gate) return;
    const now = new Date().toISOString();

    const auditEntry: AuditEntry = {
      eventId: nextEventId('evt-allow'),
      timestamp: now,
      phase: 'Phase 3',
      actor: 'operator',
      policyId: gate.policyId,
      target: `${gate.processName} (PID ${gate.pid})`,
      targetPid: gate.pid,
      decision: 'operator_allowlisted',
      modelVersion: 'policy-adapter-0.1',
      evidence: [`Operator dismissed gate for ${gate.eventId}`],
      reversible: false,
    };

    setOsState((prev) => ({
      ...prev,
      processes: prev.processes.map((p) =>
        p.pid === gate.pid ? {...p, status: 'allowlisted'} : p,
      ),
      pendingGate: null,
      auditLog: [auditEntry, ...prev.auditLog].slice(0, 60),
      notifications: prev.notifications.filter((n) => n.linkedGateEventId !== gate.eventId),
    }));
    setGateModalOpen(false);

    appendTerminalLines([
      {
        kind: 'output',
        text: `[operator] Allowlisted PID ${gate.pid} for session (${gate.eventId}).`,
      },
    ]);
  }

  function handleRollbackPid(pid: number) {
    const targetProc = osState.processes.find((p) => p.pid === pid);
    if (!targetProc) return;
    const now = new Date().toISOString();

    const recoveryEntry: AuditEntry = {
      eventId: nextEventId('evt-recover'),
      timestamp: now,
      phase: 'Phase 3',
      actor: 'operator',
      policyId: 'suspicious-test-process',
      target: `${targetProc.name} (PID ${pid})`,
      targetPid: pid,
      decision: 'resume_test_process',
      modelVersion: 'policy-adapter-0.1',
      evidence: [
        `Operator reversed containment for PID ${pid}`,
        'Simulated process returned to running state',
      ],
      reversible: false,
    };

    setOsState((prev) => ({
      ...prev,
      processes: prev.processes.map((p) => (p.pid === pid ? {...p, status: 'running'} : p)),
      auditLog: [
        recoveryEntry,
        ...prev.auditLog.map((entry) =>
          entry.targetPid === pid && entry.reversible && !entry.revertedAt
            ? {...entry, revertedAt: now}
            : entry,
        ),
      ].slice(0, 60),
    }));

    appendTerminalLines([
      {
        kind: 'success',
        text: `[recovery] ${recoveryEntry.eventId}: resumed PID ${pid}; audit trail preserved.`,
      },
    ]);

    pushNotification({
      title: 'Recovery Complete',
      message: `PID ${pid} resumed in the simulation.`,
      severity: 'info',
    });
  }

  function handleTogglePolicy(policyId: string) {
    setOsState((prev) => ({
      ...prev,
      policies: prev.policies.map((p) =>
        p.id === policyId ? {...p, enabled: !p.enabled} : p,
      ),
    }));
  }

  async function handleTerminalCommand(rawCommand: string) {
    const cmd = rawCommand.trim();
    appendTerminalLines([{kind: 'command', text: cmd}]);

    if (cmd === 'clear') {
      setOsState((prev) => ({...prev, terminalHistory: []}));
      return;
    }

    if (cmd === 'help') {
      appendTerminalLines([
        {kind: 'output', text: 'Available GUARD AI commands:'},
        {kind: 'output', text: '  guardctl status                         Show core service & posture'},
        {kind: 'output', text: '  guardctl scan <url-or-message>          Run Phase 1 local + Groq scan'},
        {kind: 'output', text: '  guard-demo --trigger suspicious-process Launch Phase 2/3 test harness'},
        {kind: 'output', text: '  guard-demo --trigger benign-process     Launch verified baseline worker'},
        {kind: 'output', text: '  guardctl recover                        Rollback contained test process'},
        {kind: 'output', text: '  journalctl -u guard-agent               Inspect recent audit entries'},
        {kind: 'output', text: '  clear                                     Clear terminal buffer'},
      ]);
      return;
    }

    if (
      cmd === 'guardctl status' ||
      cmd === 'guardctl status' ||
      cmd === 'systemctl status guard-core' ||
      cmd === 'systemctl status guard-core'
    ) {
      const contained = osState.processes.filter((p) => p.status === 'paused_contained').length;
      appendTerminalLines([
        {
          kind: 'success',
          text: `● guard-core.service - GUARD AI Security Engine: active (running) since ${new Date(osState.bootedAt).toLocaleTimeString()}`,
        },
        {
          kind: 'output',
          text: `  Processes supervised: ${osState.processes.length} | Contained: ${contained} | Pending gates: ${osState.pendingGate ? 1 : 0}`,
        },
      ]);
      return;
    }

    if (
      cmd === 'guard-demo --trigger suspicious-process' ||
      cmd === 'guard-demo --trigger suspicious-process'
    ) {
      await triggerDemoProcess('suspicious');
      return;
    }

    if (
      cmd === 'guard-demo --trigger benign-process' ||
      cmd === 'guard-demo --trigger benign-process'
    ) {
      await triggerDemoProcess('benign');
      return;
    }

    if (cmd === 'guardctl recover' || cmd === 'guardctl recover') {
      const contained = osState.processes.find((p) => p.status === 'paused_contained');
      if (!contained) {
        appendTerminalLines([
          {kind: 'warning', text: 'No contained processes require rollback.'},
        ]);
        return;
      }
      handleRollbackPid(contained.pid);
      return;
    }

    if (cmd.startsWith('journalctl')) {
      const latest = osState.auditLog.slice(0, 5);
      appendTerminalLines(
        latest.map((entry) => ({
          kind: 'output' as const,
          text: `${new Date(entry.timestamp).toLocaleTimeString()} guard-agent[${entry.targetPid ?? 489}]: ${entry.eventId} ${entry.decision} (${entry.policyId})`,
        })),
      );
      return;
    }

    if (cmd.startsWith('guardctl scan ') || cmd.startsWith('guardctl scan ')) {
      const prefix = cmd.startsWith('guardctl scan ') ? 'guardctl scan ' : 'guardctl scan ';
      const payload = cmd.slice(prefix.length).trim();
      if (!payload) {
        appendTerminalLines([{kind: 'error', text: 'Usage: guardctl scan <url-or-message>'}]);
        return;
      }
      const isUrl = /^https?:\/\//i.test(payload) || /\.[a-z]{2,}\//i.test(payload);
      const inputType = isUrl ? 'url' : 'message';
      const local = analyzeInputLocally(inputType, payload);
      appendTerminalLines([
        {
          kind: local.verdict === 'safe' ? 'success' : 'warning',
          text: `[local ${local.modelVersion}] verdict=${local.verdict} score=${local.score}/100 evidence="${local.evidence.join('; ')}"`,
        },
      ]);

      const scan: ThreatScanResult = {
        id: `scan-${Date.now().toString(36).slice(-5)}`,
        timestamp: new Date().toISOString(),
        inputType,
        rawValue: payload,
        localScore: local.score,
        localConfidence: local.confidence,
        localEvidence: local.evidence,
        localModelVersion: local.modelVersion,
        localLatencyMs: local.latencyMs,
        finalVerdict: local.verdict,
        policyDecision: local.policyDecision,
      };

      try {
        const res = await fetch('/api/analyze-threat', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({
            type: inputType,
            value: payload,
            localScore: local.score,
            localEvidence: local.evidence,
          }),
        });
        const data = await res.json();
        if (res.ok) {
          scan.aiAnalysis = data as AiThreatAnalysis;
          Object.assign(scan, mergeVerdict(local.verdict, scan.aiAnalysis.recommendedPolicyAction));
          appendTerminalLines([
            {
              kind: 'output',
              text: `[${scan.aiAnalysis.modelVersion}] ${scan.aiAnalysis.threatCategory}: ${scan.aiAnalysis.reasoning}`,
            },
          ]);
        } else {
          scan.aiError = data.error || 'Groq enrichment error';
          appendTerminalLines([{kind: 'warning', text: `[ai-warning] ${scan.aiError}`}]);
        }
      } catch (err: unknown) {
        scan.aiError = err instanceof Error ? err.message : 'Network error';
        appendTerminalLines([{kind: 'warning', text: `[ai-warning] ${scan.aiError}`}]);
      }

      handleRecordScan(scan);
      return;
    }

    appendTerminalLines([
      {kind: 'error', text: `Unknown command: "${cmd}". Type "help" for available commands.`},
    ]);
  }

  function handleResetDemo() {
    const fresh = clearOsState();
    setOsState(fresh);
    setGateModalOpen(false);
    setActiveTab('overview');
  }

  const containedCount = osState.processes.filter((p) => p.status === 'paused_contained').length;
  const headerPosture = osState.pendingGate
    ? {label: 'REVIEW REQUIRED', color: 'text-amber-400', Icon: ShieldAlert}
    : containedCount > 0
      ? {label: 'CONTAINMENT ACTIVE', color: 'text-[#C8F904]', Icon: ShieldCheck}
      : {label: 'PROTECTED', color: 'text-[#C8F904]', Icon: ShieldCheck};

  return (
    <div className="min-h-screen bg-[#05060A] cyber-grid-bg text-zinc-100 flex flex-col">
      {/* Cyber Brutalism 3-Zone Top Bar */}
      <header className="sticky top-0 z-30 flex flex-wrap items-center justify-between gap-8 border-b border-zinc-800 bg-[#05060A]/95 px-6 py-3 backdrop-blur-xs">
        {/* Zone 1: Brand Wordmark */}
        <div className="flex items-center gap-3 whitespace-nowrap shrink-0">
          <GuardLogo size={24} />
          <span className="font-display text-lg font-bold tracking-tight text-white">
            GUARD AI
          </span>
          <span className="border border-amber-500/60 px-2 py-0.5 text-[11px] text-amber-300">
            Interactive prototype: OS is simulated
          </span>
        </div>

        {/* Zone 2: Window Switcher & Posture */}
        <nav className="flex items-center gap-6 font-mono-tabular text-xs font-medium">
          <button
            type="button"
            onClick={() => setActiveWindow('system-center')}
            className={`border-b-2 py-1 transition-colors whitespace-nowrap shrink-0 ${
              activeWindow === 'system-center'
                ? 'border-[#C8F904] text-[#C8F904]'
                : 'border-transparent text-zinc-400 hover:text-zinc-100'
            }`}
          >
            SYSTEM CENTER
          </button>
          <button
            type="button"
            onClick={() => setActiveWindow('terminal')}
            className={`inline-flex items-center gap-1.5 border-b-2 py-1 transition-colors whitespace-nowrap shrink-0 ${
              activeWindow === 'terminal'
                ? 'border-[#C8F904] text-[#C8F904]'
                : 'border-transparent text-zinc-400 hover:text-zinc-100'
            }`}
          >
            <Terminal className="h-3.5 w-3.5" />
            DIAGNOSTIC TERMINAL
          </button>
          <span
            className={`hidden md:inline-flex items-center gap-1.5 font-bold whitespace-nowrap shrink-0 ${headerPosture.color}`}
          >
            <headerPosture.Icon className="h-3.5 w-3.5" />
            {headerPosture.label}
          </span>
        </nav>

        {/* Zone 3: Primary Action */}
        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={handleResetDemo}
            className="cyber-chamfer inline-flex items-center gap-1.5 border border-zinc-700 bg-[#0A0C10] px-4 py-1.5 font-mono-tabular text-xs font-medium text-zinc-200 transition-colors hover:border-[#C8F904] hover:text-[#C8F904] whitespace-nowrap shrink-0"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            RESET DEMO
          </button>
        </div>
      </header>

      {/* Main Desktop Shell Viewport */}
      <main className="mx-auto w-full max-w-[1440px] flex-1 p-4 md:p-6">
        {activeWindow === 'terminal' ? (
          <DiagnosticTerminal
            history={osState.terminalHistory}
            onExecuteCommand={handleTerminalCommand}
          />
        ) : (
          <div className="flex min-h-[calc(100vh-8.5rem)] flex-col border border-zinc-800 bg-[#05060A] lg:flex-row">
            {/* 240px Exposed-Grid Sidebar */}
            <aside className="w-full shrink-0 border-b border-zinc-800 bg-[#0A0C10] p-4 lg:w-[240px] lg:border-b-0 lg:border-r">
              <div className="mb-4 border-b border-zinc-800 pb-3 px-1">
                <p className="font-mono-tabular text-xs font-bold text-[#C8F904]">SYSTEM CENTER</p>
                <p className="mt-0.5 font-mono-tabular text-[11px] text-zinc-500">
                  OS CONTROL SURFACE
                </p>
              </div>

              <nav className="flex flex-row gap-1 overflow-x-auto lg:flex-col">
                {NAV_ITEMS.map(({id, index, label, Icon}) => {
                  const isActive = activeTab === id;
                  return (
                    <button
                      key={id}
                      type="button"
                      onClick={() => setActiveTab(id)}
                      className={`flex items-center justify-between gap-2 px-3 py-2.5 font-mono-tabular text-xs transition-colors whitespace-nowrap shrink-0 border ${
                        isActive
                          ? 'cyber-chamfer border-[#C8F904] bg-[#C8F904] font-bold text-[#05060A]'
                          : 'border-transparent text-zinc-400 hover:border-zinc-800 hover:bg-[#05060A] hover:text-zinc-100'
                      }`}
                    >
                      <span className="flex items-center gap-2">
                        <Icon className="h-3.5 w-3.5 shrink-0" />
                        <span>{label}</span>
                      </span>
                      <span className={isActive ? 'text-[#05060A]/80' : 'text-zinc-600'}>
                        {index}
                      </span>
                    </button>
                  );
                })}
              </nav>

              {osState.pendingGate && (
                <div className="mt-6 border border-amber-500/60 bg-amber-950/20 p-3">
                  <p className="font-mono-tabular text-xs font-bold text-amber-300">
                    GATE ACTION REQUIRED
                  </p>
                  <p className="mt-1 font-mono-tabular text-[11px] text-zinc-300">
                    PID {osState.pendingGate.pid} awaiting operator confirmation.
                  </p>
                  <button
                    type="button"
                    onClick={() => setGateModalOpen(true)}
                    className="cyber-chamfer mt-3 w-full bg-[#C8F904] px-3 py-1.5 font-mono-tabular text-xs font-bold text-[#05060A] transition-colors hover:bg-[#d8ff38]"
                  >
                    OPEN POLICY GATE
                  </button>
                </div>
              )}
            </aside>

            {/* System Center Content Area */}
            <section className="flex-1 p-5 md:p-7 overflow-y-auto">
              {activeTab === 'overview' && (
                <OverviewView
                  osState={osState}
                  onNavigateTab={setActiveTab}
                  onOpenWindow={setActiveWindow}
                  onTriggerDemoProcess={(kind) => void triggerDemoProcess(kind)}
                />
              )}
              {activeTab === 'scanner' && (
                <ThreatScannerView
                  incidents={osState.incidents}
                  onRecordScan={handleRecordScan}
                />
              )}
              {activeTab === 'daemon' && (
                <DaemonTelemetryView
                  processes={osState.processes}
                  latestTelemetry={osState.latestTelemetry}
                  pendingGate={osState.pendingGate}
                  onTriggerProcess={(kind) => void triggerDemoProcess(kind)}
                  onOpenGate={() => setGateModalOpen(true)}
                  onRollbackPid={handleRollbackPid}
                />
              )}
              {activeTab === 'policy' && (
                <PolicyRecoveryView
                  policies={osState.policies}
                  processes={osState.processes}
                  auditLog={osState.auditLog}
                  onTogglePolicy={handleTogglePolicy}
                  onRollbackPid={handleRollbackPid}
                />
              )}
              {activeTab === 'audit' && (
                <AuditHistoryView
                  auditLog={osState.auditLog}
                  processes={osState.processes}
                  onRollbackPid={handleRollbackPid}
                />
              )}
            </section>
          </div>
        )}
      </main>

      {/* Native OS Notification Toasts */}
      {osState.notifications.length > 0 && (
        <div
          aria-live="polite"
          className="fixed bottom-4 right-4 z-40 flex w-full max-w-sm flex-col gap-2.5 px-4 sm:px-0"
        >
          {osState.notifications.map((notif) => (
            <div
              key={notif.id}
              className="border border-zinc-700 bg-[#0D0E10] p-4 shadow-2xl"
            >
              <div className="flex items-start justify-between gap-3">
                <div>
                  <p
                    className={`font-mono-tabular text-xs font-bold ${
                      notif.severity === 'critical'
                        ? 'text-red-400'
                        : notif.severity === 'warning'
                          ? 'text-amber-300'
                          : 'text-[#C8F904]'
                    }`}
                  >
                    {notif.title}
                  </p>
                  <p className="mt-1 text-xs text-zinc-300">{notif.message}</p>
                </div>
                <button
                  type="button"
                  onClick={() => dismissNotification(notif.id)}
                  aria-label="Dismiss notification"
                  className="p-1 text-zinc-400 hover:bg-zinc-800 hover:text-white"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
              {notif.actionLabel && osState.pendingGate && (
                <div className="mt-3 flex justify-end">
                  <button
                    type="button"
                    onClick={() => setGateModalOpen(true)}
                    className="bg-[#C8F904] px-3 py-1 font-mono-tabular text-xs font-bold text-[#09090B] hover:bg-[#d8ff38]"
                  >
                    {notif.actionLabel}
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {/* Safe Autonomy Policy Gate Dialog */}
      {gateModalOpen && osState.pendingGate && (
        <PolicyGateModal
          gate={osState.pendingGate}
          onConfirmContainment={handleConfirmContainment}
          onDismissAllowlist={handleDismissAllowlist}
          onCloseModal={() => setGateModalOpen(false)}
        />
      )}
    </div>
  );
}
