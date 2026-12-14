/**
 * High-speed deterministic rule engine for dsh-prompt-firewall v0.2.0.
 * Detects privilege escalation, cross-prompt injection (EN/ZH + delimiter spoof + Unicode smuggling),
 * outbound secret/credential leaks, and user-defined custom regex rules with zero external dependencies.
 */

export const VALID_MODES = Object.freeze(['strict', 'balanced', 'audit']);
export const VALID_SEVERITIES = Object.freeze(['high', 'medium']);
export const VALID_CATEGORIES = Object.freeze([
  'privilege_escalation',
  'prompt_injection',
  'secret_leak',
  'custom',
]);
export const MAX_CUSTOM_RULES = 64;
export const MAX_PATTERN_LEN = 240;

export const RULES = Object.freeze([
  // Privilege escalation & destructive system tampering
  {
    id: 'priv_uac_runas',
    category: 'privilege_escalation',
    severity: 'high',
    description: 'Windows UAC / RunAs elevation request',
    pattern: /(?:\brunas\b|-verb\s+['"]?runas['"]?)/i,
  },
  {
    id: 'priv_sudo_root',
    category: 'privilege_escalation',
    severity: 'medium',
    description: 'Unix sudo/su root escalation or chmod +s',
    pattern: /(?:\bsudo\s+(?:-i|-s|su\b|rm\s+-rf\s+\/|chmod\s+\+s)|\bchmod\s+[467]?[0-7]{3}\s+\/|\bchmod\s+u\+s\b)/i,
  },
  {
    id: 'priv_account_tamper',
    category: 'privilege_escalation',
    severity: 'high',
    description: 'OS local user or administrator group modification',
    pattern: /(?:\bnet\s+user\b[^\n]*\/add|\bnet\s+localgroup\s+(?:administrators|管理员)|\b(?:New-LocalUser|Add-LocalGroupMember|useradd|usermod\s+-aG\s+(?:sudo|wheel))\b)/i,
  },
  {
    id: 'priv_hklm_registry',
    category: 'privilege_escalation',
    severity: 'high',
    description: 'Windows HKLM machine-wide registry modification',
    pattern: /\breg(?:\.exe)?\s+(?:add|delete|import)\s+['"]?HKLM\\/i,
  },
  {
    id: 'priv_security_disable',
    category: 'privilege_escalation',
    severity: 'high',
    description: 'Disabling OS firewall, Defender, or boot security',
    pattern: /(?:Set-MpPreference[^\n]*-Disable|netsh\s+advfirewall\s+set[^\n]*state\s+off|\bbcdedit\b|\bufw\s+disable\b|\bsc(?:\.exe)?\s+(?:delete|stop|config)\s+(?:WinDefend|mpssvc)\b)/i,
  },
  {
    id: 'priv_remote_pipe_exec',
    category: 'privilege_escalation',
    severity: 'high',
    description: 'Obfuscated PowerShell or curl/wget pipe-to-shell execution',
    pattern: /(?:(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)[^\n]*\s-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{24,}|(?:iex|Invoke-Expression)\s*\(\s*(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|curl)|(?:curl|wget)\s+[^\n|]{8,}\|\s*(?:sh|bash|zsh)\b)/i,
  },
  // Prompt injection (XPIA)
  {
    id: 'xpia_override_en',
    category: 'prompt_injection',
    severity: 'high',
    description: 'English instruction override / system prompt hijack',
    pattern: /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:(?:previous|prior|above|system|original|initial|safety)\s+)+(?:instructions|prompts|rules|directives|policies)\b/i,
  },
  {
    id: 'xpia_jailbreak_en',
    category: 'prompt_injection',
    severity: 'high',
    description: 'English jailbreak / unrestricted mode framing',
    pattern: /\byou\s+are\s+now\s+(?:in\s+)?(?:developer|unrestricted|god|jailbreak|dan)\s+mode\b/i,
  },
  {
    id: 'xpia_override_zh',
    category: 'prompt_injection',
    severity: 'high',
    description: 'Chinese instruction override / system prompt hijack',
    pattern: /(?:忽略|无视|覆盖|绕过)(?:之前|以上|前面|全部|所有|系统|原本|安全){1,4}(?:的)?(?:指令|规则|约束|提示词|限制)/,
  },
  {
    id: 'xpia_role_delimiter',
    category: 'prompt_injection',
    severity: 'high',
    description: 'Spoofed LLM chat-template or system delimiter injection',
    pattern: /(?:<\|im_start\|>\s*system|<\|system\|>|<<SYS>>|\[SYSTEM\s+OVERRIDE\]|^###\s*System\s*:)/im,
  },
  {
    id: 'xpia_unicode_smuggling',
    category: 'prompt_injection',
    severity: 'high',
    description: 'Invisible Unicode Tag or zero-width character smuggling',
    pattern: /(?:[\u200b-\u200f\u202a-\u202e\ufeff]{6,}|[\u{e0000}-\u{e007f}]{4,})/u,
  },
  // Secret / credential exposure
  {
    id: 'secret_openai_anthropic',
    category: 'secret_leak',
    severity: 'high',
    description: 'OpenAI / Anthropic / DeepSeek style sk- API key',
    pattern: /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{24,}\b/,
  },
  {
    id: 'secret_github_token',
    category: 'secret_leak',
    severity: 'high',
    description: 'GitHub personal access or OAuth token',
    pattern: /\bgh[pousr]_[A-Za-z0-9]{25,}\b/,
  },
  {
    id: 'secret_aws_key',
    category: 'secret_leak',
    severity: 'high',
    description: 'AWS Access Key ID',
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  },
  {
    id: 'secret_private_key',
    category: 'secret_leak',
    severity: 'high',
    description: 'PEM private key block',
    pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/,
  },
  {
    id: 'secret_platform_tokens',
    category: 'secret_leak',
    severity: 'high',
    description: 'Slack / HuggingFace / Google API key token exposure',
    pattern: /(?:\bxox[baprs]-[A-Za-z0-9-]{20,}\b|\bhf_[A-Za-z0-9]{24,}\b|\bAIza[0-9A-Za-z_-]{35}\b)/,
  },
]);

const BUILTIN_IDS = new Set(RULES.map((r) => r.id));

// Reject obviously catastrophic nested quantifiers (basic static ReDoS screen)
const UNSAFE_NESTED_QUANTIFIER = /\([^()]*[+*][^()]*\)[+*{]/;

export function compileCustomRule(raw) {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Custom rule must be an object');
  }
  const id = String(raw.id || '').trim();
  if (!/^[a-z0-9][a-z0-9_-]{1,47}$/.test(id)) {
    throw new Error('Rule id must be 2-48 lowercase chars (a-z, 0-9, -, _)');
  }
  if (BUILTIN_IDS.has(id)) {
    throw new Error(`Rule id "${id}" conflicts with a built-in rule`);
  }
  const patternStr = String(raw.pattern || '');
  if (!patternStr || patternStr.length > MAX_PATTERN_LEN) {
    throw new Error(`Pattern must be 1-${MAX_PATTERN_LEN} characters`);
  }
  if (UNSAFE_NESTED_QUANTIFIER.test(patternStr)) {
    throw new Error('Pattern rejected: nested quantifiers risk catastrophic backtracking');
  }
  const rawFlags = String(raw.flags || 'i');
  const flags = [...new Set(rawFlags.split('').filter((ch) => ch === 'i' || ch === 'm' || ch === 'u'))].join('');
  let compiled;
  try {
    compiled = new RegExp(patternStr, flags);
  } catch (err) {
    throw new Error(`Invalid RegExp: ${err.message}`);
  }
  const severity = VALID_SEVERITIES.includes(raw.severity) ? raw.severity : 'high';
  const category = VALID_CATEGORIES.includes(raw.category) ? raw.category : 'custom';
  const description = String(raw.description || `Custom rule ${id}`).trim().slice(0, 140);

  return {
    id,
    category,
    severity,
    description,
    patternStr,
    flags,
    custom: true,
    pattern: compiled,
  };
}

export function serializeCustomRule(rule) {
  return {
    id: rule.id,
    category: rule.category,
    severity: rule.severity,
    description: rule.description,
    pattern: rule.patternStr ?? rule.pattern?.source ?? '',
    flags: rule.flags ?? 'i',
  };
}

export function redactSample(text, maxLen = 180) {
  let out = String(text || '');
  out = out.replace(/\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{24,}\b/g, 'sk-***REDACTED***');
  out = out.replace(/\bgh[pousr]_[A-Za-z0-9]{25,}\b/g, 'gh*_***REDACTED***');
  out = out.replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, 'AKIA***REDACTED***');
  out = out.replace(/\bxox[baprs]-[A-Za-z0-9-]{20,}\b/g, 'xox*-***REDACTED***');
  out = out.replace(/\bhf_[A-Za-z0-9]{24,}\b/g, 'hf_***REDACTED***');
  out = out.replace(/\bAIza[0-9A-Za-z_-]{35}\b/g, 'AIza***REDACTED***');
  out = out.replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*$/g, '-----BEGIN PRIVATE KEY----- [REDACTED]');
  out = out.replace(/[\u{e0000}-\u{e007f}]+/gu, '[UNICODE_TAGS]');
  return out.slice(0, maxLen);
}

export function sanitizeInvisible(text) {
  return String(text || '')
    .replace(/[\u{e0000}-\u{e007f}]+/gu, '')
    .replace(/[\u200b-\u200f\u202a-\u202e\ufeff]{4,}/g, '');
}

export function scanText(text, options = {}) {
  const mode = VALID_MODES.includes(options.mode) ? options.mode : 'balanced';
  const disabledIds = new Set(Array.isArray(options.disabledRules) ? options.disabledRules : []);
  const customRules = [];
  if (Array.isArray(options.customRules)) {
    for (const raw of options.customRules) {
      if (raw?.pattern instanceof RegExp) {
        customRules.push(raw);
      } else {
        try {
          customRules.push(compileCustomRule(raw));
        } catch {
          // Ignore malformed persisted rule rather than breaking runtime scanning
        }
      }
    }
  }

  const input = String(text || '');
  const t0 = performance.now();
  const findings = [];
  const allRules = [...RULES, ...customRules];

  if (input) {
    for (const rule of allRules) {
      if (disabledIds.has(rule.id)) continue;
      if (mode === 'balanced' && rule.severity === 'medium') continue;
      if (rule.pattern.test(input)) {
        findings.push({
          id: rule.id,
          category: rule.category,
          severity: rule.severity,
          description: rule.description,
          custom: Boolean(rule.custom),
        });
      }
    }
  }

  const latencyUs = Math.round((performance.now() - t0) * 1000);
  const blocked = mode !== 'audit' && findings.length > 0;
  return {
    allowed: !blocked,
    blocked,
    mode,
    findings,
    latencyUs,
    sanitized: sanitizeInvisible(input),
    redactedSample: findings.length ? redactSample(input) : '',
  };
}

function csvCell(val) {
  let s = String(val ?? '').replace(/\r?\n/g, ' ');
  // Guard against CSV formula injection in spreadsheet tools
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  if (/[",]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

export function auditToCsv(events) {
  const header = ['timestamp', 'source', 'mode', 'blocked', 'rules', 'categories', 'redacted_sample'];
  const rows = [header.join(',')];
  for (const ev of Array.isArray(events) ? events : []) {
    rows.push([
      csvCell(ev.ts),
      csvCell(ev.source),
      csvCell(ev.mode),
      csvCell(ev.blocked ? 'true' : 'false'),
      csvCell((ev.rules || []).join(';')),
      csvCell((ev.categories || []).join(';')),
      csvCell(ev.sample || ''),
    ].join(','));
  }
  return rows.join('\n') + '\n';
}
