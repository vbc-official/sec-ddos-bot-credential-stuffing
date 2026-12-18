#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");

const SKILL_SPEC = {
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

function buildTemplate() {
  const tpl = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    tpl[item.field] = "";
  }
  return tpl;
}

function validateInput(payload) {
  const present = [];
  const missing = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const val = payload[item.field];
    if (val === undefined || val === null || String(val).trim() === "") missing.push(item.field);
    else present.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const score = total > 0 ? Math.round((present.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missing.length === 0, readinessPercent: score, presentFields: present, missingFields: missing };
}

function main() {
  const args = process.argv.slice(2);
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const target = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(target, JSON.stringify(buildTemplate(), null, 2) + "\n", "utf8");
    console.log("Created template:", target);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const result = validateInput(JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")));
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  if (args.includes("--checklist")) {
    SKILL_SPEC.checklist.forEach((item, i) => console.log(`${i + 1}. [ ] ${item}`));
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    requiredFields: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (require.main === module) {
  main();
}

module.exports = { SKILL_SPEC, buildTemplate, validateInput };
