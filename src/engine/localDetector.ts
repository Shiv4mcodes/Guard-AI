import type {VerdictLevel} from '../types/os';

export interface LocalDetectionResult {
  score: number;
  confidence: number;
  evidence: string[];
  modelVersion: string;
  verdict: VerdictLevel;
  policyDecision: string;
  latencyMs: number;
}

export interface SyntheticPreset {
  id: string;
  label: string;
  type: 'url' | 'message';
  value: string;
  note: string;
}

export const SYNTHETIC_PRESETS: SyntheticPreset[] = [
  {
    id: 'preset-phish-url',
    label: 'Lookalike Login URL',
    type: 'url',
    value: 'https://support-verify-account.invalid/login?redirect=session-check',
    note: 'Synthetic lookalike credential URL (.invalid TLD)',
  },
  {
    id: 'preset-social-msg',
    label: 'Urgent Support SMS',
    type: 'message',
    value:
      'URGENT Security Notice: Your workspace access will be suspended in 2 hours. Confirm your password and MFA token immediately at https://auth-reset-portal.invalid/verify',
    note: 'Synthetic social engineering message sample',
  },
  {
    id: 'preset-benign-url',
    label: 'Benign Docs URL',
    type: 'url',
    value: 'https://kernel.org/doc/html/latest/admin-guide/LSM/apparmor.html',
    note: 'Standard Linux documentation link',
  },
];

const URGENCY_TERMS = [
  'urgent',
  'immediately',
  'suspended',
  'locked',
  'within 24 hours',
  '2 hours',
  'verify now',
  'action required',
  'unauthorized',
  'expire',
  'will be blocked',
  'account blocked',
  'turant',
  'jaldi',
  'abhi',
  'band ho',
];

const CREDENTIAL_TERMS = [
  'password',
  'mfa',
  'otp',
  'passcode',
  'pin',
  'seed phrase',
  'confirm your account',
  'reset your credentials',
  'verify identity',
  'kyc',
];

const BRANDS: Record<string, string[]> = {
  paypal: ['paypal.com'],
  google: ['google.com', 'google.co.in'],
  amazon: ['amazon.com', 'amazon.in'],
  microsoft: ['microsoft.com'],
  apple: ['apple.com'],
  paytm: ['paytm.com'],
  phonepe: ['phonepe.com'],
  sbi: ['sbi.co.in', 'onlinesbi.sbi', 'sbi.bank.in'],
};

// Whole words only, so "pin" does not match "shopping".
const hasTerm = (text: string, term: string) =>
  new RegExp(`\\b${term}(s|d)?\\b`).test(text);

const LOOKALIKE_TOKENS = [
  'verify',
  'support',
  'secure-login',
  'account-check',
  'auth-reset',
  'signin',
  'billing-update',
  'portal',
];

export function analyzeInputLocally(
  inputType: 'url' | 'message',
  rawValue: string,
): LocalDetectionResult {
  const start = performance.now();
  const value = rawValue.trim();
  const lower = value.toLowerCase();
  const evidence: string[] = [];
  let score = 8;

  if (inputType === 'url') {
    let parsedUrl: URL | null = null;
    try {
      parsedUrl = new URL(value.startsWith('http') ? value : `https://${value}`);
    } catch {
      score += 24;
      evidence.push('Malformed URL syntax');
    }

    const host = parsedUrl?.hostname.toLowerCase() ?? lower;
    const pathAndQuery = `${parsedUrl?.pathname ?? ''}${parsedUrl?.search ?? ''}`.toLowerCase();

    if (host.endsWith('.invalid') || host.endsWith('.test') || host.endsWith('.example')) {
      score += 26;
      evidence.push('Reserved or unverified test domain suffix');
    } else if (/\.(xyz|top|click|gq|tk)$/.test(host)) {
      score += 22;
      evidence.push('Elevated-risk top-level domain structure');
    }

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      score += 30;
      evidence.push('Direct IPv4 literal used instead of domain name');
    }

    if (host.includes('xn--')) {
      score += 28;
      evidence.push('Punycode homograph encoding detected in hostname');
    }

    const words = host.replace(/1/g, 'l').replace(/0/g, 'o').split(/[.-]/);
    const fakeBrand = Object.entries(BRANDS).find(
      ([brand, domains]) =>
        words.includes(brand) && !domains.some((d) => host === d || host.endsWith(`.${d}`)),
    );
    if (fakeBrand) {
      score += 40;
      evidence.push(`Possible lookalike of "${fakeBrand[0]}" on an unofficial domain`);
    }

    if (words.includes('kyc')) {
      score += 20;
      evidence.push('KYC lure keyword in host');
    }

    const hyphenCount = (host.match(/-/g) || []).length;
    if (hyphenCount >= 2) {
      score += 18;
      evidence.push('Multi-hyphenated lookalike domain structure');
    }

    if (LOOKALIKE_TOKENS.some((t) => host.includes(t))) {
      score += 20;
      evidence.push('Credential or support impersonation keyword in host');
    }

    if (/(login|verify|signin|auth|reset)/.test(pathAndQuery)) {
      score += 14;
      evidence.push('Authentication path segment present');
    }

    if (/(redirect=|next=|url=|return_to=)/.test(pathAndQuery)) {
      score += 16;
      evidence.push('Open-redirect style query parameter');
    }

    if (value.startsWith('http://')) {
      score += 16;
      evidence.push('Unencrypted HTTP transport scheme');
    }

    if (value.includes('@')) {
      score += 24;
      evidence.push('Userinfo "@" delimiter obfuscation pattern');
    }

    if (evidence.length === 0) {
      evidence.push('Standard HTTPS URL structure');
      evidence.push('No lexical lookalike or obfuscation signals');
    } else {
      evidence.push('Local domain reputation unavailable (offline baseline)');
    }
  } else {
    const matchedUrgency = URGENCY_TERMS.filter((term) => hasTerm(lower, term));
    if (matchedUrgency.length > 0) {
      score += Math.min(34, 16 + matchedUrgency.length * 9);
      evidence.push(`Urgency framing detected (${matchedUrgency.slice(0, 2).join(', ')})`);
    }

    const isSafetyAdvice =
      /\b(never|do not|don't) share\b/.test(lower) &&
      matchedUrgency.length === 0 &&
      !/https?:/.test(lower);
    const matchedCreds = isSafetyAdvice
      ? []
      : CREDENTIAL_TERMS.filter((term) => hasTerm(lower, term));
    if (matchedCreds.length > 0) {
      score += Math.min(34, 18 + matchedCreds.length * 8);
      evidence.push(`Credential or token request (${matchedCreds.slice(0, 2).join(', ')})`);
    }

    const urlMatch = value.match(/https?:\/\/[^\s]+/i);
    if (urlMatch) {
      const urlLocal = analyzeInputLocally('url', urlMatch[0]);
      if (urlLocal.score >= 45) {
        score += 24;
        evidence.push(`Embedded suspicious URL (${urlMatch[0].slice(0, 48)})`);
      } else {
        score += 6;
        evidence.push('Contains external hyperlink');
      }
    }

    if (/(security team|it support|helpdesk|workspace admin|billing department)/.test(lower)) {
      score += 14;
      evidence.push('Authority or support-desk impersonation cue');
    }

    if (evidence.length === 0) {
      evidence.push('No urgency or credential-harvesting patterns detected');
      evidence.push('Benign conversational structure');
    }
  }

  const clampedScore = Math.max(4, Math.min(96, score));
  let verdict: VerdictLevel = 'safe';
  let policyDecision = 'allow · record telemetry';

  if (clampedScore >= 75) {
    verdict = 'high_risk';
    policyDecision = 'warn + quarantine recommended';
  } else if (clampedScore >= 42) {
    verdict = 'suspicious';
    policyDecision = 'warn + preserve evidence';
  }

  const confidence =
    clampedScore >= 75
      ? 0.89
      : clampedScore >= 42
        ? 0.82
        : 0.91;

  const latencyMs = Math.max(1, Math.round((performance.now() - start) * 10) / 10);

  return {
    score: clampedScore,
    confidence,
    evidence,
    modelVersion: inputType === 'url' ? 'url-baseline-0.1' : 'msg-baseline-0.1',
    verdict,
    policyDecision,
    latencyMs,
  };
}

const RANK: VerdictLevel[] = ['safe', 'suspicious', 'high_risk'];
const DECISIONS = [
  'allow · record telemetry',
  'warn + preserve evidence',
  'warn + quarantine recommended',
];

export function mergeVerdict(local: VerdictLevel, aiAction: string) {
  const ai = ['allow', 'warn_and_preserve', 'block_and_quarantine'].indexOf(aiAction);
  const rank = Math.max(RANK.indexOf(local), ai);
  return {finalVerdict: RANK[rank], policyDecision: DECISIONS[rank]};
}
