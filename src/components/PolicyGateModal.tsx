import {PauseCircle, ShieldAlert, X} from 'lucide-react';
import type {PolicyGateRequest} from '../types/os';

interface PolicyGateModalProps {
  gate: PolicyGateRequest;
  onConfirmContainment: () => void;
  onDismissAllowlist: () => void;
  onCloseModal: () => void;
}

export function PolicyGateModal({
  gate,
  onConfirmContainment,
  onDismissAllowlist,
  onCloseModal,
}: PolicyGateModalProps) {
  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="policy-gate-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4"
    >
      <div className="w-full max-w-lg border border-zinc-700 bg-[#0D0E10]">
        <div className="flex items-center justify-between border-b border-zinc-800 px-5 py-4">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="h-5 w-5 text-amber-400" />
            <div>
              <h2
                id="policy-gate-title"
                className="font-mono-tabular text-xs font-bold text-zinc-50"
              >
                POLICY GATE CONFIRMATION REQUIRED
              </h2>
              <p className="font-mono-tabular text-xs text-zinc-400">
                {gate.eventId} / policy: {gate.policyId}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onCloseModal}
            aria-label="Close confirmation dialog"
            className="border border-zinc-800 p-1.5 text-zinc-400 transition-colors hover:border-zinc-600 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 px-5 py-4 text-xs">
          <p className="text-sm leading-relaxed text-zinc-200">
            The policy engine requests operator confirmation before executing a containment action (
            <span className="font-mono-tabular font-bold text-[#C8F904]">{gate.decision}</span>) on{' '}
            <span className="font-semibold text-white">{gate.processName}</span> (PID{' '}
            <span className="font-mono-tabular">{gate.pid}</span>).
          </p>

          <div className="space-y-1.5 border border-zinc-800 bg-[#09090B] p-3.5 font-mono-tabular text-zinc-300">
            <p>
              <span className="text-zinc-500">executable:</span> {gate.executable}
            </p>
            <p>
              <span className="text-zinc-500">label:</span> {gate.label}
            </p>
            <p>
              <span className="text-zinc-500">destination:</span> {gate.destination}
            </p>
            <p>
              <span className="text-zinc-500">rollback:</span> {gate.rollback}
            </p>
          </div>

          <div>
            <h3 className="font-mono-tabular text-zinc-500">OBSERVED EVIDENCE</h3>
            <ul className="mt-1.5 space-y-1 text-zinc-200">
              {gate.evidence.map((ev, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <span className="mt-1.5 h-1.5 w-1.5 shrink-0 bg-amber-400" />
                  <span>{ev}</span>
                </li>
              ))}
            </ul>
          </div>

          {gate.aiSummary && (
            <div className="border-t border-zinc-800 pt-3">
              <p className="font-mono-tabular font-bold text-[#C8F904]">
                GEMINI TELEMETRY CORRELATION
              </p>
              <p className="mt-1 leading-relaxed text-zinc-300">{gate.aiSummary}</p>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-end gap-3 border-t border-zinc-800 px-5 py-4">
          <button
            type="button"
            onClick={onDismissAllowlist}
            className="border border-zinc-700 bg-[#09090B] px-4 py-2 font-mono-tabular text-xs font-medium text-zinc-200 transition-colors hover:border-zinc-500 whitespace-nowrap"
          >
            DISMISS &amp; ALLOWLIST
          </button>
          <button
            type="button"
            onClick={onConfirmContainment}
            className="cyber-chamfer inline-flex items-center gap-1.5 bg-[#C8F904] px-5 py-2 font-mono-tabular text-xs font-bold text-[#05060A] transition-colors hover:bg-[#d8ff38] whitespace-nowrap"
          >
            <PauseCircle className="h-3.5 w-3.5" />
            APPROVE CONTAINMENT
          </button>
        </div>
      </div>
    </div>
  );
}
