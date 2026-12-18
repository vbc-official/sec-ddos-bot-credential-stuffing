<#
.SYNOPSIS
PowerShell runner for standalone skill repository sec-ddos-bot-credential-stuffing.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal', 'Playbook')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/sec-ddos-bot-credential-stuffing'
)

$ErrorActionPreference = 'Stop'
$SkillId = '165'
$SkillSlug = 'sec-ddos-bot-credential-stuffing'
$RepoUrl = 'https://github.com/vbc-official/sec-ddos-bot-credential-stuffing.git'

$RequiredInputs = @(
    @{ Field = 'Target Endpoints & Traffic Profile'; Detail = 'Login, signup, password reset, OTP verify, and high-cost API routes with normal RPS.' },
    @{ Field = 'Edge / WAF Stack'; Detail = 'Cloudflare, AWS WAF, Fastly, or Nginx ingress capabilities.' },
    @{ Field = 'State Store'; Detail = 'Redis or distributed counter store for sliding-window rate limiting.' },
    @{ Field = 'UX & False-Positive Tolerance'; Detail = 'Acceptable friction (step-up MFA, Turnstile/challenge, soft lockouts) for legitimate users.' }
)
$Checklist = @(
    'Distributed Redis rate-limiting middleware keyed by IP and normalized account.',
    'k-Anonymity breached-password check on registration and password reset.',
    'Edge WAF rules and origin-lockdown firewall policy.',
    'Alerting thresholds for credential-stuffing spikes and 429 surge monitoring.'
)

$WorkflowSteps = @(
    @{ Step = 'Deploy Multi-Dimensional Rate Limiting'; Actions = @('Configure Redis-backed sliding-window or token-bucket limits per IP, per `/24` or `/64` subnet, and per normalized email/account.', 'Apply stricter thresholds to `/login`, `/forgot-password`, `/verify-otp`, and `/signup` than general read endpoints.') },
    @{ Step = 'Integrate Breached-Password and Anomaly Detection'; Actions = @('Check passwords on signup and password change against k-anonymity breached-password APIs (HIBP Pwned Passwords) and reject known compromised passwords.', 'Trigger step-up MFA or email verification when logins arrive from new ASNs, Tor exit nodes, or impossible-travel locations.') },
    @{ Step = 'Harden Edge WAF and Bot Mitigation'; Actions = @('Enable managed WAF rulesets, TLS/JA3 fingerprint anomaly scoring, and bot challenges on high-risk auth endpoints.', 'Ensure the origin server only accepts traffic from the CDN/WAF IP ranges so attackers cannot bypass edge limits.') },
    @{ Step = 'Prevent Resource-Exhaustion L7 DDoS'; Actions = @('Cap request body sizes, pagination `limit` parameters, and regex/query execution timeouts on expensive endpoints.', 'Cache unauthenticated public responses at the CDN edge and isolate heavy background jobs behind queues.') },
    @{ Step = 'Configure Telemetry and Automated Alerting'; Actions = @('Emit structured metrics for 429 rate-limit hits, failed-login ratios, and distributed credential-stuffing bursts.', 'Test rate-limiter behavior under burst traffic and verify `Retry-After` headers and legitimate-user recovery.') }
)
$Rules = @(
    'Login Rate Limit Baseline: <= 5 failed attempts per account per 15 minutes (progressive backoff), <= 20 attempts per IP per 5 minutes.',
    'Origin Lock Rule: Block direct internet access to origin IPs; allow only CDN/WAF CIDR ranges + mTLS/authenticated origin pull.',
    'Uniform Auth Response: Identical HTTP status, message, and response timing for unknown user vs. wrong password.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Mitigating Credential Stuffing, Account Takeover, and L7 DDoS'
            Category = 'Cybersecurity & AppSec'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Playbook' {
        Write-Output "Playbook for $SkillSlug ($SkillId)"
        for ($i = 0; $i -lt $WorkflowSteps.Count; $i++) {
            Write-Output ("{0}. {1}" -f ($i + 1), $WorkflowSteps[$i].Step)
            foreach ($act in $WorkflowSteps[$i].Actions) { Write-Output "   - $act" }
        }
        Write-Output "Rules:"
        foreach ($r in $Rules) { Write-Output "  * $r" }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
