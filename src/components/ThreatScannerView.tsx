import {AlertTriangle, ArrowUpRight, CheckCircle2, Info, Search, ShieldAlert} from 'lucide-react';
import {useState} from 'react';
import {analyzeInputLocally, mergeVerdict, SYNTHETIC_PRESETS} from '../engine/localDetector';
import type {AiThreatAnalysis, ThreatScanResult} from '../types/os';

interface ThreatScannerViewProps {
  incidents: ThreatScanResult[];
  onRecordScan: (result: ThreatScanResult) => void;
}

export function ThreatScannerView({incidents, onRecordScan}: ThreatScannerViewProps) {
  const [inputType, setInputType] = useState<'url' | 'message'>('url');
  const [inputValue, setInputValue] = useState<string>(SYNTHETIC_PRESETS[0].value);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [activeResult, setActiveResult] = useState<ThreatScanResult | null>(incidents[0] ?? null);
  const [validationError, setValidationError] = useState<string | null>(null);

  async function handleAnalyse(e?: React.FormEvent) {
    if (e) e.preventDefault();
    const trimmed = inputValue.trim();
    if (!trimmed) {
      setValidationError('Enter a synthetic URL or message sample before running analysis.');
      return;
    }
    setValidationError(null);
    setIsAnalyzing(true);

    const local = analyzeInputLocally(inputType, trimmed);
    const scanId = `scan-${Date.now().toString(36).slice(-5)}`;
    const baseResult: ThreatScanResult = {
      id: scanId,
      timestamp: new Date().toISOString(),
      inputType,
      rawValue: trimmed,
      localScore: local.score,
      localConfidence: local.confidence,
      localEvidence: local.evidence,
      localModelVersion: local.modelVersion,
      localLatencyMs: local.latencyMs,
      finalVerdict: local.verdict,
      policyDecision: local.policyDecision,
    };

    try {
      const response = await fetch('/api/analyze-threat', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          type: inputType,
          value: trimmed,
          localScore: local.score,
          localEvidence: local.evidence,
        }),
      });

      const payload = await response.json();
      if (!response.ok) {
        const failedResult: ThreatScanResult = {
          ...baseResult,
          aiError: payload.error || 'Gemini enrichment request failed.',
        };
        setActiveResult(failedResult);
        onRecordScan(failedResult);
      } else {
        const aiAnalysis = payload as AiThreatAnalysis;
        const enrichedResult: ThreatScanResult = {
          ...baseResult,
          aiAnalysis,
          ...mergeVerdict(local.verdict, aiAnalysis.recommendedPolicyAction),
        };
        setActiveResult(enrichedResult);
        onRecordScan(enrichedResult);
      }
    } catch (err: unknown) {
      const failedResult: ThreatScanResult = {
        ...baseResult,
        aiError:
          err instanceof Error
            ? err.message
            : 'Network error reaching local AI enrichment proxy.',
      };
      setActiveResult(failedResult);
      onRecordScan(failedResult);
    } finally {
      setIsAnalyzing(false);
    }
  }

  function applyPreset(presetId: string) {
    const preset = SYNTHETIC_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setInputType(preset.type);
    setInputValue(preset.value);
    setValidationError(null);
  }

  const verdictMeta =
    activeResult?.finalVerdict === 'high_risk'
      ? {label: 'HIGH RISK', color: 'text-red-400', Icon: ShieldAlert}
      : activeResult?.finalVerdict === 'suspicious'
        ? {label: 'SUSPICIOUS', color: 'text-amber-400', Icon: AlertTriangle}
        : {label: 'SAFE BASELINE', color: 'text-[#C8F904]', Icon: CheckCircle2};

  return (
    <div className="space-y-8">
      <div className="border-b border-zinc-800 pb-6">
        <p className="font-mono-tabular text-xs font-medium text-[#C8F904]">
          /02 · PHASE 1 CONTENT DETECTOR
        </p>
        <h1 className="mt-1 font-display text-3xl font-bold tracking-tight text-zinc-50 text-balance">
          LOCAL MESSAGE &amp; URL THREAT SCANNER
        </h1>
        <p className="mt-1.5 max-w-2xl text-sm text-zinc-400">
          Combines deterministic lexical feature extraction with Gemini contextual reasoning. All
          scores are illustrative until calibrated on a representative dataset.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-px border border-zinc-800 bg-zinc-800 xl:grid-cols-12">
        {/* Submission Form */}
        <form onSubmit={handleAnalyse} className="space-y-5 bg-[#0D0E10] p-5 xl:col-span-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="font-mono-tabular text-xs font-bold text-zinc-200">
              SUBMISSION PAYLOAD
            </span>
            <div className="flex items-center border border-zinc-700 bg-[#09090B]">
              <button
                type="button"
                onClick={() => setInputType('url')}
                className={`px-3 py-1.5 font-mono-tabular text-xs font-medium transition-colors whitespace-nowrap ${
                  inputType === 'url'
                    ? 'bg-[#C8F904] text-[#09090B] font-bold'
                    : 'text-zinc-400 hover:text-zinc-100'
                }`}
              >
                URL SCANNER
              </button>
              <button
                type="button"
                onClick={() => setInputType('message')}
                className={`px-3 py-1.5 font-mono-tabular text-xs font-medium transition-colors whitespace-nowrap ${
                  inputType === 'message'
                    ? 'bg-[#C8F904] text-[#09090B] font-bold'
                    : 'text-zinc-400 hover:text-zinc-100'
                }`}
              >
                MESSAGE SCANNER
              </button>
            </div>
          </div>

          <div>
            <label htmlFor="threat-input" className="sr-only">
              Synthetic URL or message input
            </label>
            <textarea
              id="threat-input"
              rows={4}
              value={inputValue}
              onChange={(e) => setInputValue(e.target.value)}
              placeholder={
                inputType === 'url'
                  ? 'https://example.invalid/login'
                  : 'Paste a synthetic message sample to inspect...'
              }
              className="w-full border border-zinc-700 bg-[#09090B] px-3.5 py-3 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-[#C8F904] focus:outline-none font-mono-tabular"
            />
            {validationError && (
              <p className="mt-2 font-mono-tabular text-xs text-red-400">{validationError}</p>
            )}
          </div>

          <div className="space-y-2">
            <span className="font-mono-tabular text-xs text-zinc-500">SYNTHETIC TEST SAMPLES</span>
            <div className="flex flex-wrap gap-2">
              {SYNTHETIC_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => applyPreset(preset.id)}
                  className="border border-zinc-700 bg-[#09090B] px-3 py-1.5 font-mono-tabular text-xs text-zinc-300 transition-colors hover:border-[#C8F904] hover:text-[#C8F904] whitespace-nowrap"
                >
                  {preset.label}
                </button>
              ))}
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-zinc-800 pt-4">
            <span className="font-mono-tabular text-xs text-zinc-500">
              source: user_submission
            </span>
            <button
              type="submit"
              disabled={isAnalyzing}
              className="cyber-chamfer inline-flex items-center gap-2 bg-[#C8F904] px-5 py-2.5 font-mono-tabular text-xs font-bold text-[#05060A] transition-colors hover:bg-[#d8ff38] disabled:cursor-not-allowed disabled:opacity-60 whitespace-nowrap shrink-0"
            >
              <Search className="h-3.5 w-3.5" />
              {isAnalyzing ? 'ANALYSING PAYLOAD...' : 'ANALYSE INPUT'}
              <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </form>

        {/* Native Threat Report */}
        <div className="bg-[#0D0E10] p-5 xl:col-span-6">
          <div className="flex items-center justify-between border-b border-zinc-800 pb-3">
            <span className="font-mono-tabular text-xs font-bold text-zinc-200">
              NATIVE THREAT REPORT
            </span>
            {activeResult && (
              <span className="font-mono-tabular text-xs text-zinc-500">
                {activeResult.localModelVersion} · {activeResult.localLatencyMs} ms
              </span>
            )}
          </div>

          {isAnalyzing ? (
            <div className="mt-5 space-y-4 animate-pulse">
              <div className="h-7 w-40 bg-zinc-800" />
              <div className="h-10 w-56 bg-zinc-800" />
              <div className="space-y-2 pt-2">
                <div className="h-4 w-full bg-zinc-800" />
                <div className="h-4 w-5/6 bg-zinc-800" />
                <div className="h-4 w-2/3 bg-zinc-800" />
              </div>
            </div>
          ) : activeResult ? (
            <div className="mt-4 space-y-5">
              <div className="flex flex-wrap items-baseline justify-between gap-4">
                <div className="flex items-center gap-2">
                  <verdictMeta.Icon className={`h-5 w-5 ${verdictMeta.color}`} />
                  <span className={`font-mono-tabular text-sm font-bold ${verdictMeta.color}`}>
                    {verdictMeta.label}
                  </span>
                  {activeResult.aiAnalysis?.threatCategory && (
                    <span className="text-xs text-zinc-400">
                      / {activeResult.aiAnalysis.threatCategory}
                    </span>
                  )}
                </div>

                <div className="text-right">
                  <p className="font-display text-3xl font-bold text-zinc-50 tabular-nums">
                    {activeResult.localScore} / 100
                  </p>
                  <p className="font-mono-tabular text-[11px] text-zinc-400">
                    Illustrative score · Conf{' '}
                    <span className="text-zinc-200">
                      {Math.round(
                        (activeResult.aiAnalysis?.confidence ?? activeResult.localConfidence) * 100,
                      )}
                      %
                    </span>
                  </p>
                </div>
              </div>

              <div>
                <h3 className="font-mono-tabular text-xs text-zinc-500">
                  DETERMINISTIC LOCAL EVIDENCE
                </h3>
                <ul className="mt-2 space-y-1.5 text-sm text-zinc-200">
                  {activeResult.localEvidence.map((item, idx) => (
                    <li key={idx} className="flex items-start gap-2.5">
                      <span className="mt-1.5 h-1.5 w-1.5 shrink-0 bg-[#C8F904]" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>

              {activeResult.aiAnalysis && (
                <div className="border-t border-zinc-800 pt-4">
                  <div className="flex items-center justify-between">
                    <h3 className="font-mono-tabular text-xs font-bold text-[#C8F904]">
                      GEMINI THREAT CORRELATION
                    </h3>
                    <span className="font-mono-tabular text-xs text-zinc-500">
                      {activeResult.aiAnalysis.modelVersion}
                    </span>
                  </div>
                  <p className="mt-2 text-sm leading-relaxed text-zinc-300">
                    {activeResult.aiAnalysis.reasoning}
                  </p>
                  {activeResult.aiAnalysis.additionalIndicators.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1 font-mono-tabular text-xs text-zinc-400">
                      {activeResult.aiAnalysis.additionalIndicators.map((ind, idx) => (
                        <span key={idx}>
                          {idx > 0 ? '· ' : ''}
                          {ind}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {activeResult.aiError && (
                <div className="flex items-start gap-2.5 border border-amber-500/40 bg-amber-950/20 p-3 text-xs text-amber-300">
                  <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                  <div>
                    <p className="font-medium">
                      AI enrichment unavailable — fail-safe local verdict active
                    </p>
                    <p className="mt-0.5 text-amber-300/80">{activeResult.aiError}</p>
                  </div>
                </div>
              )}

              <div className="flex items-center justify-between border-t border-zinc-800 pt-3 font-mono-tabular text-xs">
                <span className="font-semibold text-[#C8F904]">
                  ACTION: {activeResult.policyDecision}
                </span>
                <span className="text-zinc-500">{activeResult.id}</span>
              </div>
            </div>
          ) : (
            <div className="mt-8 py-8 text-center">
              <p className="text-sm text-zinc-300">No threat scan executed in this session yet.</p>
              <p className="mt-1 font-mono-tabular text-xs text-zinc-500">
                Select a synthetic preset and click ANALYSE INPUT to generate a report.
              </p>
            </div>
          )}
        </div>
      </div>

      {/* Saved Local Incident History */}
      <div className="border border-zinc-800 bg-[#0D0E10]">
        <div className="flex items-center justify-between border-b border-zinc-800 px-5 py-3.5">
          <h2 className="font-mono-tabular text-xs font-bold text-zinc-100">
            RECORDED LOCAL INCIDENTS
          </h2>
          <span className="font-mono-tabular text-xs text-zinc-500 tabular-nums">
            {incidents.length} stored
          </span>
        </div>

        {incidents.length === 0 ? (
          <div className="px-5 py-6 font-mono-tabular text-xs text-zinc-500">
            Incident verdicts will appear here after you analyse a message or URL.
          </div>
        ) : (
          <div className="divide-y divide-zinc-800">
            {incidents.map((inc) => (
              <button
                key={inc.id}
                type="button"
                onClick={() => setActiveResult(inc)}
                className="flex w-full items-center justify-between gap-4 px-5 py-3 text-left transition-colors hover:bg-zinc-900"
              >
                <div className="min-w-0 flex-1">
                  <p className="truncate font-mono-tabular text-xs font-medium text-zinc-200">
                    {inc.rawValue}
                  </p>
                  <p className="mt-0.5 font-mono-tabular text-xs text-zinc-500">
                    {inc.inputType.toUpperCase()} / {inc.policyDecision} /{' '}
                    {new Date(inc.timestamp).toLocaleTimeString()}
                  </p>
                </div>
                <div className="shrink-0 text-right font-mono-tabular">
                  <span
                    className={`text-xs font-bold ${
                      inc.finalVerdict === 'high_risk'
                        ? 'text-red-400'
                        : inc.finalVerdict === 'suspicious'
                          ? 'text-amber-400'
                          : 'text-[#C8F904]'
                    }`}
                  >
                    {inc.localScore}/100
                  </span>
                </div>
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
