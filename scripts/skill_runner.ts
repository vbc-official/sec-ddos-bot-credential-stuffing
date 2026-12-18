import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
  "id": "165",
  "slug": "sec-ddos-bot-credential-stuffing",
  "title": "Mitigating Credential Stuffing, Account Takeover, and L7 DDoS",
  "description": "Designs multi-layered defenses against automated credential stuffing, brute-force account takeover (ATO), scraping, and Layer 7 application-layer denial-of-service attacks.",
  "category": "Cybersecurity & AppSec",
  "language": "en",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Target Endpoints & Traffic Profile",
      "detail": "Login, signup, password reset, OTP verify, and high-cost API routes with normal RPS."
    },
    {
      "field": "Edge / WAF Stack",
      "detail": "Cloudflare, AWS WAF, Fastly, or Nginx ingress capabilities."
    },
    {
      "field": "State Store",
      "detail": "Redis or distributed counter store for sliding-window rate limiting."
    },
    {
      "field": "UX & False-Positive Tolerance",
      "detail": "Acceptable friction (step-up MFA, Turnstile/challenge, soft lockouts) for legitimate users."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Deploy Multi-Dimensional Rate Limiting",
      "actions": [
        "Configure Redis-backed sliding-window or token-bucket limits per IP, per `/24` or `/64` subnet, and per normalized email/account.",
        "Apply stricter thresholds to `/login`, `/forgot-password`, `/verify-otp`, and `/signup` than general read endpoints."
      ]
    },
    {
      "stepTitle": "Integrate Breached-Password and Anomaly Detection",
      "actions": [
        "Check passwords on signup and password change against k-anonymity breached-password APIs (HIBP Pwned Passwords) and reject known compromised passwords.",
        "Trigger step-up MFA or email verification when logins arrive from new ASNs, Tor exit nodes, or impossible-travel locations."
      ]
    },
    {
      "stepTitle": "Harden Edge WAF and Bot Mitigation",
      "actions": [
        "Enable managed WAF rulesets, TLS/JA3 fingerprint anomaly scoring, and bot challenges on high-risk auth endpoints.",
        "Ensure the origin server only accepts traffic from the CDN/WAF IP ranges so attackers cannot bypass edge limits."
      ]
    },
    {
      "stepTitle": "Prevent Resource-Exhaustion L7 DDoS",
      "actions": [
        "Cap request body sizes, pagination `limit` parameters, and regex/query execution timeouts on expensive endpoints.",
        "Cache unauthenticated public responses at the CDN edge and isolate heavy background jobs behind queues."
      ]
    },
    {
      "stepTitle": "Configure Telemetry and Automated Alerting",
      "actions": [
        "Emit structured metrics for 429 rate-limit hits, failed-login ratios, and distributed credential-stuffing bursts.",
        "Test rate-limiter behavior under burst traffic and verify `Retry-After` headers and legitimate-user recovery."
      ]
    }
  ],
  "rules": [
    "Login Rate Limit Baseline: <= 5 failed attempts per account per 15 minutes (progressive backoff), <= 20 attempts per IP per 5 minutes.",
    "Origin Lock Rule: Block direct internet access to origin IPs; allow only CDN/WAF CIDR ranges + mTLS/authenticated origin pull.",
    "Uniform Auth Response: Identical HTTP status, message, and response timing for unknown user vs. wrong password."
  ],
  "pitfalls": [
    "Trusting `X-Forwarded-For` blindly without configuring trusted proxy hops, letting attackers spoof any IP.",
    "Locking out accounts permanently on failed logins, enabling attackers to DoS legitimate users.",
    "Leaving the origin server IP exposed in DNS history or MX records, allowing DDoSers to bypass Cloudflare/WAF."
  ],
  "checklist": [
    "Distributed Redis rate-limiting middleware keyed by IP and normalized account.",
    "k-Anonymity breached-password check on registration and password reset.",
    "Edge WAF rules and origin-lockdown firewall policy.",
    "Alerting thresholds for credential-stuffing spikes and 429 surge monitoring."
  ]
};

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}
