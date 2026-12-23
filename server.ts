import 'dotenv/config';
import express from 'express';
import path from 'path';
import {fileURLToPath} from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;

interface ThreatAnalyzeBody {
  type?: 'url' | 'message';
  value?: string;
  localScore?: number;
  localEvidence?: string[];
}

interface TelemetryAnalyzeBody {
  pid?: number;
  ppid?: number;
  executable?: string;
  label?: string;
  destination?: string;
  ruleMatch?: string;
}

const THREAT_ANALYSIS_SCHEMA = {
  type: 'object',
  properties: {
    threatCategory: {
      type: 'string',
      description:
        'Concise category such as Credential Phishing, Social Engineering, Suspicious Redirect, Benign Communication, or Unverified Domain.',
    },
    reasoning: {
      type: 'string',
      description:
        'Two to three concise, factual sentences explaining the observed signals and uncertainty without claiming unverified threat-feed matches.',
    },
    confidence: {
      type: 'number',
      description: 'Calibrated model confidence between 0.0 and 1.0.',
    },
    additionalIndicators: {
      type: 'array',
      items: {type: 'string'},
      description: 'Up to 4 short factual indicators observed in the payload.',
    },
    recommendedPolicyAction: {
      type: 'string',
      enum: ['allow', 'warn_and_preserve', 'block_and_quarantine'],
      description:
        'Bounded policy recommendation. Only the OS policy engine authorizes execution.',
    },
  },
  required: [
    'threatCategory',
    'reasoning',
    'confidence',
    'additionalIndicators',
    'recommendedPolicyAction',
  ],
};

const TELEMETRY_ANALYSIS_SCHEMA = {
  type: 'object',
  properties: {
    summary: {
      type: 'string',
      description:
        'Concise 1-2 sentence correlation explaining why the process event and label merit review or containment.',
    },
    riskAssessment: {
      type: 'string',
      enum: ['nominal', 'elevated', 'high'],
    },
    confidence: {
      type: 'number',
    },
    recommendedPolicyId: {
      type: 'string',
    },
  },
  required: ['summary', 'riskAssessment', 'confidence', 'recommendedPolicyId'],
};

const GROQ_MODEL = process.env.GROQ_MODEL || 'openai/gpt-oss-20b';

async function generateJson(prompt: string, system: string, schema: object) {
  const r = await fetch('https://api.groq.com/openai/v1/chat/completions', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${process.env.GROQ_API_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      model: GROQ_MODEL,
      messages: [
        {role: 'system', content: system},
        {role: 'user', content: prompt},
      ],
      reasoning_effort: 'low',
      response_format: {
        type: 'json_schema',
        json_schema: {
          name: 'analysis',
          strict: true,
          schema: {...schema, additionalProperties: false},
        },
      },
    }),
    signal: AbortSignal.timeout(15000),
  });
  if (!r.ok) throw new Error(`Groq ${r.status}: ${(await r.text()).slice(0, 200)}`);
  const data = await r.json();
  return {modelVersion: GROQ_MODEL, ...JSON.parse(data.choices[0].message.content)};
}

async function startServer() {
  const app = express();
  app.use(express.json({limit: '256kb'}));

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'guard-os-core',
      groqConfigured: Boolean(process.env.GROQ_API_KEY),
    });
  });

  app.post('/api/analyze-threat', async (req, res) => {
    const body = (req.body || {}) as ThreatAnalyzeBody;
    const inputType = body.type === 'url' ? 'url' : 'message';
    const rawValue = typeof body.value === 'string' ? body.value.trim() : '';
    const localScore = typeof body.localScore === 'number' ? body.localScore : 0;
    const localEvidence = Array.isArray(body.localEvidence)
      ? body.localEvidence.filter((e): e is string => typeof e === 'string').slice(0, 10)
      : [];

    if (!rawValue) {
      res.status(400).json({error: 'Input value is required for threat analysis.'});
      return;
    }

    if (!process.env.GROQ_API_KEY) {
      res.status(503).json({
        error: 'GROQ_API_KEY is not configured on the server.',
      });
      return;
    }

    try {
      const prompt = [
        `Evaluate this ${inputType.toUpperCase()} submission for GUARD AI's local security intelligence pipeline.`,
        `Submission: ${rawValue.slice(0, 1500)}`,
        `Deterministic local baseline score: ${localScore}/100`,
        `Deterministic local features observed: ${
          localEvidence.length > 0 ? localEvidence.join('; ') : 'None flagged'
        }`,
        `Remember: An anomaly is not proof of malware, and unknown reputation is not proof of safety. Never claim a live threat-feed match. Provide bounded, explainable evidence.`,
      ].join('\n');

      res.json(
        await generateJson(
          prompt,
          'You are the GUARD AI cloud-assisted threat analysis module. Output concise, explainable, conservative security assessments in structured JSON. Never fabricate live threat-feed hits or claim certainty beyond observed features. Unknown reputation alone is not a reason to warn. Recommend allow unless there is a concrete risk indicator.',
          THREAT_ANALYSIS_SCHEMA,
        ),
      );
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Threat analysis request failed.';
      console.error('AI /api/analyze-threat error:', message);
      res.status(502).json({error: message});
    }
  });

  app.post('/api/analyze-telemetry', async (req, res) => {
    const body = (req.body || {}) as TelemetryAnalyzeBody;
    if (!body.executable || typeof body.pid !== 'number') {
      res.status(400).json({error: 'Process PID and executable are required.'});
      return;
    }

    if (!process.env.GROQ_API_KEY) {
      res.status(503).json({
        error: 'GROQ_API_KEY is not configured on the server.',
      });
      return;
    }

    try {
      const prompt = [
        'Correlate this supervised Linux daemon telemetry event for GUARD AI:',
        `PID: ${body.pid}, PPID: ${body.ppid ?? 1}`,
        `Executable: ${body.executable}`,
        `Process Label: ${body.label ?? 'unlabeled'}`,
        `Network Destination: ${body.destination ?? 'none'}`,
        `Matched Deterministic Policy: ${body.ruleMatch ?? 'none'}`,
        'Summarize why this process should be monitored or gated for operator confirmation. Keep it factual and under 2 sentences.',
      ].join('\n');

      res.json(
        await generateJson(
          prompt,
          'You are the GUARD AI behavior correlation helper. Output concise JSON describing telemetry risk and recommended policy ID without claiming root authority.',
          TELEMETRY_ANALYSIS_SCHEMA,
        ),
      );
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Telemetry analysis request failed.';
      console.error('AI /api/analyze-telemetry error:', message);
      res.status(502).json({error: message});
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const {createServer: createViteServer} = await import('vite');
    const vite = await createViteServer({
      server: {middlewareMode: true},
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`GUARD AI OS prototype server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
