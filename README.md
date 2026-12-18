# Mitigating Credential Stuffing, Account Takeover, and L7 DDoS (Phòng chống Credential Stuffing, chiếm tài khoản và L7 DDoS)

> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-ddos-bot-credential-stuffing` | **License:** MIT

- **EN:** Designs multi-layered defenses against automated credential stuffing, brute-force account takeover (ATO), scraping, and Layer 7 application-layer denial-of-service attacks.
- **VI:** **Phòng chống Credential Stuffing, chiếm tài khoản và L7 DDoS** - Thiết kế hệ thống phòng vệ đa tầng chống dò mật khẩu tự động, chiếm đoạt tài khoản (ATO), cào dữ liệu và tấn công từ chối dịch vụ tầng ứng dụng Layer 7.

---

## 1. Overview & Core Capabilities / Tổng quan & Chức năng

This bilingual SEO skill equips AI agents and practitioners with a complete, repeatable execution workflow for **Mitigating Credential Stuffing, Account Takeover, and L7 DDoS** (**Phòng chống Credential Stuffing, chiếm tài khoản và L7 DDoS**):
1. **Input Schema Enforcement / Kiểm tra đầu vào:** Validates 4 required input fields before execution begins.
2. **Structured 5-Step Workflow / Quy trình 5 bước chuẩn:** Guides execution from discovery and standards checks through final deliverable generation.
3. **Guardrails & Quality Gate / Kiểm soát chất lượng:** Enforces domain rules, highlights common failure modes, and provides a 4-item verification checklist.

## 2. When to Use & Sample Prompts / Khi nào sử dụng & Câu lệnh mẫu

- Experiencing spikes in failed logins, password-reset abuse, fake signups, or expensive search/API scraping.
- Preparing high-traffic authentication, checkout, or public API endpoints for production launch.
- Adding progressive rate limiting, breached-password checks, and edge WAF protections.

**Sample Prompts (EN / VI):**
- *"Use `sec-ddos-bot-credential-stuffing` to execute Mitigating Credential Stuffing, Account Takeover, and L7 DDoS for my current project."*
- *"Áp dụng skill `sec-ddos-bot-credential-stuffing` (Phòng chống Credential Stuffing, chiếm tài khoản và L7 DDoS) cho dự án hiện tại và xuất checklist nghiệm thu."*
- *"Generate the required input template and verification checklist for Mitigating Credential Stuffing, Account Takeover, and L7 DDoS."*

## 3. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn

- Layer defenses across the network edge (WAF/CDN), application rate limiter, and identity layer (breached-password checks + MFA).
- Key rate limits on multiple dimensions (IP, IP subnet, username/account, device/session) rather than IP alone, since botnets rotate IPs.
- Use constant-time verification and uniform error responses so attackers cannot enumerate valid accounts.

## 4. Required Inputs / Dữ liệu đầu vào

| Input Field | Requirement & Format |
| :--- | :--- |
| **Target Endpoints & Traffic Profile** | Login, signup, password reset, OTP verify, and high-cost API routes with normal RPS. |
| **Edge / WAF Stack** | Cloudflare, AWS WAF, Fastly, or Nginx ingress capabilities. |
| **State Store** | Redis or distributed counter store for sliding-window rate limiting. |
| **UX & False-Positive Tolerance** | Acceptable friction (step-up MFA, Turnstile/challenge, soft lockouts) for legitimate users. |

**Sample JSON Payload (`input.json`):**
```json
{
  "Target Endpoints & Traffic Profile": "<Login, signup, password reset, OTP verify, and h>",
  "Edge / WAF Stack": "<Cloudflare, AWS WAF, Fastly, or Nginx ingress ca>",
  "State Store": "<Redis or distributed counter store for sliding-w>",
  "UX & False-Positive Tolerance": "<Acceptable friction (step-up MFA, Turnstile/chal>"
}
```

## 5. Step-by-Step Workflow / Quy trình thực hiện từng bước

### Step 1: Deploy Multi-Dimensional Rate Limiting
  - Configure Redis-backed sliding-window or token-bucket limits per IP, per `/24` or `/64` subnet, and per normalized email/account.
  - Apply stricter thresholds to `/login`, `/forgot-password`, `/verify-otp`, and `/signup` than general read endpoints.

### Step 2: Integrate Breached-Password and Anomaly Detection
  - Check passwords on signup and password change against k-anonymity breached-password APIs (HIBP Pwned Passwords) and reject known compromised passwords.
  - Trigger step-up MFA or email verification when logins arrive from new ASNs, Tor exit nodes, or impossible-travel locations.

### Step 3: Harden Edge WAF and Bot Mitigation
  - Enable managed WAF rulesets, TLS/JA3 fingerprint anomaly scoring, and bot challenges on high-risk auth endpoints.
  - Ensure the origin server only accepts traffic from the CDN/WAF IP ranges so attackers cannot bypass edge limits.

### Step 4: Prevent Resource-Exhaustion L7 DDoS
  - Cap request body sizes, pagination `limit` parameters, and regex/query execution timeouts on expensive endpoints.
  - Cache unauthenticated public responses at the CDN edge and isolate heavy background jobs behind queues.

### Step 5: Configure Telemetry and Automated Alerting
  - Emit structured metrics for 429 rate-limit hits, failed-login ratios, and distributed credential-stuffing bursts.
  - Test rate-limiter behavior under burst traffic and verify `Retry-After` headers and legitimate-user recovery.

## 6. Rules, Formulas & Guardrails / Quy tắc & Định mức kiểm soát

- Login Rate Limit Baseline: <= 5 failed attempts per account per 15 minutes (progressive backoff), <= 20 attempts per IP per 5 minutes.
- Origin Lock Rule: Block direct internet access to origin IPs; allow only CDN/WAF CIDR ranges + mTLS/authenticated origin pull.
- Uniform Auth Response: Identical HTTP status, message, and response timing for unknown user vs. wrong password.

## 7. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu

### Common Pitfalls to Avoid
- [!] Trusting `X-Forwarded-For` blindly without configuring trusted proxy hops, letting attackers spoof any IP.
- [!] Locking out accounts permanently on failed logins, enabling attackers to DoS legitimate users.
- [!] Leaving the origin server IP exposed in DNS history or MX records, allowing DDoSers to bypass Cloudflare/WAF.

### Verification Checklist
- [ ] Distributed Redis rate-limiting middleware keyed by IP and normalized account.
- [ ] k-Anonymity breached-password check on registration and password reset.
- [ ] Edge WAF rules and origin-lockdown firewall policy.
- [ ] Alerting thresholds for credential-stuffing spikes and 429 surge monitoring.

## 8. Installation & Repository Layout / Hướng dẫn Cài đặt & Cấu trúc Kho

### Quick Install / Cài đặt nhanh
```bash
git clone https://github.com/vbc-official/sec-ddos-bot-credential-stuffing.git
```

- **Antigravity Plugin:** Copy this repository into `%USERPROFILE%\.gemini\config\plugins\sec-ddos-bot-credential-stuffing` (Windows) or `~/.gemini/config/plugins/sec-ddos-bot-credential-stuffing` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** Copy `skills/sec-ddos-bot-credential-stuffing/` into `.agents/skills/sec-ddos-bot-credential-stuffing` or `.claude/skills/sec-ddos-bot-credential-stuffing`.

### Repository Layout / Cấu trúc tệp
```text
sec-ddos-bot-credential-stuffing/
├── SKILL.md                              # Bilingual EN/VI agent instruction specification
├── skills/sec-ddos-bot-credential-stuffing/SKILL.md         # Plugin-compatible skill path
├── plugin.json                           # Antigravity plugin manifest
├── README.md                             # Bilingual EN/VI user & SEO guide
└── assets/icon.svg
```

## License / Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).
