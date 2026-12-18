---
name: sec-ddos-bot-credential-stuffing
description: >-
  Use when: Experiencing spikes in failed logins, password-reset abuse, fake signups, or expensive search/API scraping. Designs multi-layered defenses against automated credential stuffing, brute-force account takeover (ATO), scraping, and Layer 7 application-layer denial-of-service attacks. Produces: Distributed Redis rate-limiting middleware keyed by IP and normalized account. | Kích hoạt khi cần: Phòng chống Credential Stuffing, chiếm tài khoản và L7 DDoS - Thiết kế hệ thống phòng vệ đa tầng chống dò mật khẩu tự động, chiếm đoạt tài khoản (ATO), cào dữ liệu và tấn công từ chối dịch vụ tầng ứng dụng Layer 7..
---

# Mitigating Credential Stuffing, Account Takeover, and L7 DDoS (Phòng chống Credential Stuffing, chiếm tài khoản và L7 DDoS)

> **Language Rule / Quy tắc ngôn ngữ:** Respond in the user's language (English or Vietnamese) or bilingually when requested.
> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-ddos-bot-credential-stuffing`
> **VI Summary:** Thiết kế hệ thống phòng vệ đa tầng chống dò mật khẩu tự động, chiếm đoạt tài khoản (ATO), cào dữ liệu và tấn công từ chối dịch vụ tầng ứng dụng Layer 7.

## 1. When to Use / Khi nào kích hoạt
- Experiencing spikes in failed logins, password-reset abuse, fake signups, or expensive search/API scraping.
- Preparing high-traffic authentication, checkout, or public API endpoints for production launch.
- Adding progressive rate limiting, breached-password checks, and edge WAF protections.

## 2. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn
- Layer defenses across the network edge (WAF/CDN), application rate limiter, and identity layer (breached-password checks + MFA).
- Key rate limits on multiple dimensions (IP, IP subnet, username/account, device/session) rather than IP alone, since botnets rotate IPs.
- Use constant-time verification and uniform error responses so attackers cannot enumerate valid accounts.

## 3. Required Inputs / Dữ liệu đầu vào
| Input Field | Requirement & Format |
| :--- | :--- |
| **Target Endpoints & Traffic Profile** | Login, signup, password reset, OTP verify, and high-cost API routes with normal RPS. |
| **Edge / WAF Stack** | Cloudflare, AWS WAF, Fastly, or Nginx ingress capabilities. |
| **State Store** | Redis or distributed counter store for sliding-window rate limiting. |
| **UX & False-Positive Tolerance** | Acceptable friction (step-up MFA, Turnstile/challenge, soft lockouts) for legitimate users. |

## 4. Step-by-Step Workflow / Quy trình thực hiện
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

## 5. Rules, Formulas & Guardrails / Quy tắc kiểm soát
- Login Rate Limit Baseline: <= 5 failed attempts per account per 15 minutes (progressive backoff), <= 20 attempts per IP per 5 minutes.
- Origin Lock Rule: Block direct internet access to origin IPs; allow only CDN/WAF CIDR ranges + mTLS/authenticated origin pull.
- Uniform Auth Response: Identical HTTP status, message, and response timing for unknown user vs. wrong password.

## 6. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu
### Common Pitfalls to Avoid
- [!] Trusting `X-Forwarded-For` blindly without configuring trusted proxy hops, letting attackers spoof any IP.
- [!] Locking out accounts permanently on failed logins, enabling attackers to DoS legitimate users.
- [!] Leaving the origin server IP exposed in DNS history or MX records, allowing DDoSers to bypass Cloudflare/WAF.

### Verification Checklist
- [ ] Distributed Redis rate-limiting middleware keyed by IP and normalized account.
- [ ] k-Anonymity breached-password check on registration and password reset.
- [ ] Edge WAF rules and origin-lockdown firewall policy.
- [ ] Alerting thresholds for credential-stuffing spikes and 429 surge monitoring.
