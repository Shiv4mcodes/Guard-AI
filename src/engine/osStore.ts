import type {
  AuditEntry,
  GuardOsState,
  PipelineTelemetryEvent,
  PolicyGateRequest,
  PolicyRule,
  SimulatedProcess,
  TerminalLine,
} from '../types/os';

const STORAGE_KEY = 'guard_ai_os_state_v1';

export const DEFAULT_POLICIES: PolicyRule[] = [
  {
    id: 'suspicious-test-process',
    name: 'Suspicious Test Process Gate',
    matchLabel: 'guard-demo-suspicious',
    severity: 'high',
    action: 'notify_and_pause',
    requireConfirmation: true,
    audit: true,
    rollbackCommand: 'resume_test_process',
    enabled: true,
  },
  {
    id: 'unusual-outbound-test',
    name: 'Unusual Outbound Telemetry',
    matchLabel: 'guard-demo-egress',
    severity: 'medium',
    action: 'warn_and_preserve',
    requireConfirmation: false,
    audit: true,
    rollbackCommand: 'clear_egress_flag',
    enabled: true,
  },
  {
    id: 'verified-system-baseline',
    name: 'Signed System Services',
    matchLabel: 'system-verified',
    severity: 'low',
    action: 'allow',
    requireConfirmation: false,
    audit: false,
    rollbackCommand: 'none',
    enabled: true,
  },
];

export function createInitialOsState(): GuardOsState {
  const now = new Date().toISOString();
  const initialProcesses: SimulatedProcess[] = [
    {
      pid: 1,
      ppid: 0,
      name: 'systemd',
      executable: '/sbin/init',
      label: 'system-verified',
      destination: 'local',
      cpuPct: 0.2,
      memoryMb: 14,
      startedAt: now,
      status: 'running',
    },
    {
      pid: 412,
      ppid: 1,
      name: 'guard-core',
      executable: '/opt/guard-ai/bin/guard-core',
      label: 'system-verified',
      destination: 'unix:/run/guard-ai/bus.sock',
      cpuPct: 1.4,
      memoryMb: 68,
      startedAt: now,
      status: 'running',
    },
    {
      pid: 489,
      ppid: 1,
      name: 'guard-agent',
      executable: '/opt/guard-ai/venv/bin/python -m agent',
      label: 'system-verified',
      destination: 'simulated feed',
      cpuPct: 0.9,
      memoryMb: 42,
      startedAt: now,
      status: 'running',
    },
    {
      pid: 740,
      ppid: 412,
      name: 'guard-shell',
      executable: '/usr/bin/guard-system-center',
      label: 'system-verified',
      destination: '127.0.0.1:3000',
      cpuPct: 2.1,
      memoryMb: 112,
      startedAt: now,
      status: 'running',
    },
  ];

  const initialAudit: AuditEntry[] = [
    {
      eventId: 'evt-boot-001',
      timestamp: now,
      phase: 'Phase 1',
      actor: 'guard-core',
      policyId: 'verified-system-baseline',
      target: 'guard-agent.service',
      targetPid: 489,
      decision: 'stimulated_start',
      modelVersion: 'os-baseline-0.1',
      evidence: [
        'Simulated service sandbox profile (planned for OS build)',
        'Local AI inference and policy engine ready',
      ],
      reversible: false,
    },
  ];

  const initialTerminal: TerminalLine[] = [
    {
      id: 'term-1',
      timestamp: now,
      kind: 'output',
      text: 'GUARD AI Shell (simulated OS prototype)',
    },
    {
      id: 'term-2',
      timestamp: now,
      kind: 'success',
      text: 'guard-core.service & guard-agent.service active. Type "help" for diagnostic commands.',
    },
  ];

  return {
    bootedAt: now,
    incidents: [],
    processes: initialProcesses,
    policies: DEFAULT_POLICIES,
    auditLog: initialAudit,
    latestTelemetry: null,
    pendingGate: null,
    notifications: [],
    terminalHistory: initialTerminal,
  };
}

export function loadOsState(): GuardOsState {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return createInitialOsState();
    const parsed = JSON.parse(raw) as GuardOsState;
    if (!parsed || !Array.isArray(parsed.processes) || !Array.isArray(parsed.policies)) {
      return createInitialOsState();
    }
    return parsed;
  } catch {
    return createInitialOsState();
  }
}

export function saveOsState(state: GuardOsState): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  } catch {
    // Ignore storage quota errors in demo mode
  }
}

export function clearOsState(): GuardOsState {
  try {
    localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore
  }
  const fresh = createInitialOsState();
  saveOsState(fresh);
  return fresh;
}

export function nextEventId(prefix = 'evt-demo'): string {
  const suffix = Math.floor(100 + Math.random() * 900);
  return `${prefix}-${suffix}`;
}

export function evaluateTelemetryEvent(
  process: SimulatedProcess,
  policies: PolicyRule[],
): {
  telemetry: PipelineTelemetryEvent;
  matchedPolicy: PolicyRule | null;
  gateRequest: PolicyGateRequest | null;
} {
  const eventId = process.linkedEventId ?? nextEventId('evt-demo');
  const matchedPolicy =
    policies.find((p) => p.enabled && p.matchLabel === process.label) ?? null;

  const isSuspicious = process.label === 'guard-demo-suspicious';
  const isEgress = process.label === 'guard-demo-egress';

  const riskScore = isSuspicious ? 86 : isEgress ? 58 : 12;
  const confidence = isSuspicious ? 0.92 : isEgress ? 0.78 : 0.96;

  const telemetry: PipelineTelemetryEvent = {
    eventId,
    timestamp: new Date().toISOString(),
    pid: process.pid,
    ppid: process.ppid,
    executable: process.executable,
    label: process.label,
    destination: process.destination,
    provenance: 'simulated event',
    matchedPolicyId: matchedPolicy?.id ?? null,
    riskScore,
    confidence,
    stageCompleted: 6,
  };

  let gateRequest: PolicyGateRequest | null = null;
  if (matchedPolicy && matchedPolicy.requireConfirmation) {
    gateRequest = {
      eventId,
      pid: process.pid,
      processName: process.name,
      executable: process.executable,
      label: process.label,
      destination: process.destination,
      policyId: matchedPolicy.id,
      severity: matchedPolicy.severity,
      decision: matchedPolicy.action,
      evidence: [
        `Process label "${process.label}" matched policy "${matchedPolicy.id}"`,
        `Parent PID ${process.ppid} spawned ${process.executable}`,
        `Target destination: ${process.destination}`,
      ],
      rollback: matchedPolicy.rollbackCommand,
    };
  }

  return {telemetry, matchedPolicy, gateRequest};
}
