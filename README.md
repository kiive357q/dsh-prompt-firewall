# dsh-prompt-firewall

[English](README.md) · [简体中文](README.zh-CN.md)

**Real-time Prompt Injection (XPIA), Privilege-Escalation, Secret-Leak & Custom-Regex Firewall for DeepSeek Harness (`0.2.2-rc.5+`).**

## Features

- **16 Deterministic Sub-Millisecond Built-in Rules (`src/engine.mjs`)**:
  - **Privilege Escalation**: Windows UAC/`RunAs`, `sudo -i`/`chmod +s`, local admin account creation, `HKLM` registry writes, Defender/firewall disabling, obfuscated PowerShell (`-enc`), and `curl | bash` remote pipe execution.
  - **Prompt Injection (XPIA)**: English & Chinese instruction-override patterns, jailbreak framing, spoofed LLM chat-template delimiters (`<|im_start|>system`, `<<SYS>>`, `### System:`), and invisible Unicode Tag (`U+E0000–U+E007F`) / zero-width character smuggling.
  - **Secret Leaks**: OpenAI/Anthropic/DeepSeek `sk-*` keys, GitHub tokens (`ghp_`/`gho_`/etc.), AWS Access Key IDs, Slack (`xox*-`), HuggingFace (`hf_`), Google API (`AIza...`), and PEM private keys—**automatically redacted before audit logging**.
- **User-Defined Custom Regex Rules (`v0.2.0`)**: Create, toggle, persist, and delete up to 64 custom regex rules from the Rules tab or `/firewall-api/custom-rules`, protected by static nested-quantifier ReDoS screening.
- **3 Sensitivity Modes**: `strict`, `balanced` (default), and `audit` (alert without blocking), persisted locally under `$DSH_HOME/customizations/prompt-firewall/policy.json`.
- **Audit Export (JSON & CSV)**: Download redacted security logs with automatic CSV spreadsheet formula neutralization (`=`, `+`, `-`, `@`).
- **Bilingual EN / 简体中文 Console & 28px Toolbar Modal**: Built-in attack sample chips, invisible-character sanitized preview, per-rule toggle matrix, and audit log viewer.
- **Zero-Token Native Slash Commands**:
  - `/fw-status` — view active mode, built-in + custom rule counts, and recent alerts
  - `/fw-scan <text>` — scan any command or untrusted snippet locally
  - `/fw-mode <strict|balanced|audit>` — switch firewall mode immediately
  - `/fw-sanitize <text>` — strip invisible Unicode Tag / zero-width characters

## Install

Download `dsh-prompt-firewall-0.2.0.tgz` from [Releases](https://github.com/kiive357q/dsh-prompt-firewall/releases) and install via DSH Plugin Manager or CLI:

```bash
dsh plugin --profile desktop add ./dsh-prompt-firewall-0.2.0.tgz
```

## Development

```bash
npm run build
npm test
```

## License

MIT © 2026 kiive357q
