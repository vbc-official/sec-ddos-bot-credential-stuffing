#!/usr/bin/env python3
"""Python runner and input validator for sec-ddos-bot-credential-stuffing."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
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
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
