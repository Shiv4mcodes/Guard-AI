export type SystemCenterTab =
  | 'overview'
  | 'scanner'
  | 'daemon'
  | 'policy'
  | 'audit';

export type WindowId = 'system-center' | 'terminal';

export type VerdictLevel = 'safe' | 'suspicious' | 'high_risk';

export type PolicyActionType = 'allow' | 'warn_and_preserve' | 'notify_and_pause';

export interface AiThreatAnalysis {
  threatCategory: string;
  reasoning: string;
  confidence: number;
  additionalIndicators: string[];
  recommendedPolicyAction: 'allow' | 'warn_and_preserve' | 'block_and_quarantine';
  modelVersion: string;
}

export interface ThreatScanResult {
  id: string;
  timestamp: string;
  inputType: 'url' | 'message';
  rawValue: string;
  localScore: number;
  localConfidence: number;
  localEvidence: string[];
  localModelVersion: string;
  localLatencyMs: number;
  finalVerdict: VerdictLevel;
  policyDecision: string;
  aiAnalysis?: AiThreatAnalysis;
  aiError?: string;
}

export type ProcessStatus = 'running' | 'flagged' | 'paused_contained' | 'allowlisted';

export interface SimulatedProcess {
  pid: number;
  ppid: number;
  name: string;
  executable: string;
  label: string;
  destination: string;
  cpuPct: number;
  memoryMb: number;
  startedAt: string;
  status: ProcessStatus;
  linkedEventId?: string;
}

export interface PolicyRule {
  id: string;
  name: string;
  matchLabel: string;
  severity: 'low' | 'medium' | 'high';
  action: PolicyActionType;
  requireConfirmation: boolean;
  audit: boolean;
  rollbackCommand: string;
  enabled: boolean;
}

export interface PipelineTelemetryEvent {
  eventId: string;
  timestamp: string;
  pid: number;
  ppid: number;
  executable: string;
  label: string;
  destination: string;
  provenance: string;
  matchedPolicyId: string | null;
  riskScore: number;
  confidence: number;
  stageCompleted: number; // 1..6
  aiSummary?: string;
  aiError?: string;
}

export interface PolicyGateRequest {
  eventId: string;
  pid: number;
  processName: string;
  executable: string;
  label: string;
  destination: string;
  policyId: string;
  severity: 'high' | 'medium' | 'low';
  decision: string;
  evidence: string[];
  rollback: string;
  aiSummary?: string;
}

export interface AuditEntry {
  eventId: string;
  timestamp: string;
  phase: 'Phase 1' | 'Phase 2' | 'Phase 3';
  actor: 'guard-core' | 'guard-agent' | 'policy-engine' | 'operator';
  policyId: string;
  target: string;
  targetPid?: number;
  decision: string;
  modelVersion: string;
  evidence: string[];
  reversible: boolean;
  rollbackAction?: string;
  revertedAt?: string;
}

export interface OsNotification {
  id: string;
  timestamp: string;
  title: string;
  message: string;
  severity: 'info' | 'warning' | 'critical';
  actionLabel?: string;
  linkedGateEventId?: string;
}

export interface TerminalLine {
  id: string;
  timestamp: string;
  kind: 'command' | 'output' | 'success' | 'warning' | 'error';
  text: string;
}

export interface GuardOsState {
  bootedAt: string;
  incidents: ThreatScanResult[];
  processes: SimulatedProcess[];
  policies: PolicyRule[];
  auditLog: AuditEntry[];
  latestTelemetry: PipelineTelemetryEvent | null;
  pendingGate: PolicyGateRequest | null;
  notifications: OsNotification[];
  terminalHistory: TerminalLine[];
}
