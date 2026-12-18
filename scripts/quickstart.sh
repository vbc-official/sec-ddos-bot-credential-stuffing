#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="165"
SKILL_SLUG="sec-ddos-bot-credential-stuffing"
REPO_URL="https://github.com/vbc-official/sec-ddos-bot-credential-stuffing.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Target Endpoints & Traffic Profile" "Login, signup, password reset, OTP verify, and high-cost API routes with normal RPS."
  printf '  - %s: %s\n' "Edge / WAF Stack" "Cloudflare, AWS WAF, Fastly, or Nginx ingress capabilities."
  printf '  - %s: %s\n' "State Store" "Redis or distributed counter store for sliding-window rate limiting."
  printf '  - %s: %s\n' "UX & False-Positive Tolerance" "Acceptable friction (step-up MFA, Turnstile/challenge, soft lockouts) for legitimate users."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Distributed Redis rate-limiting middleware keyed by IP and normalized account."
  printf '%s\n' "2. [ ] k-Anonymity breached-password check on registration and password reset."
  printf '%s\n' "3. [ ] Edge WAF rules and origin-lockdown firewall policy."
  printf '%s\n' "4. [ ] Alerting thresholds for credential-stuffing spikes and 429 surge monitoring."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
