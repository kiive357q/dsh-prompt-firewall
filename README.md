# dsh-prompt-firewall

[English](README.md) · [简体中文](README.zh-CN.md)

**Real-time Prompt Injection (XPIA), Privilege-Escalation & Secret-Leak Firewall for DeepSeek Harness (`0.2.2-rc.5+`).**

## Features

- **14 Deterministic Sub-Millisecond Rules (`src/engine.mjs`)**:
  - **Privilege Escalation**: Windows UAC/`RunAs`, `sudo -i`/`chmod +s`, local admin account creation, `HKLM` registry writes, Defender/firewall disabling, obfuscated PowerShell (`-enc`) and `curl | bash` remote pipe exec.
  - **Prompt Injection (XPIA)**: English & Chinese instruction-override patterns, jailbreak framing, and invisible Unicode Tag (`U+E0000–U+E007F`) / zero-width character smuggling.
  - **Secret Leaks**: OpenAI/Anthropic/DeepSeek `sk-*` keys, GitHub tokens (`ghp_`/`gho_`/etc.), AWS Access Key IDs, and PEM private keys—**automatically redacted before audit logging**.
- **3 Sensitivity Modes**: `strict`, `balanced` (default), and `audit` (alert without blocking), persisted locally under `$DSH_HOME/customizations/prompt-firewall/`.
- **System Prompt Guard**: Injects a concise `<dsh-prompt-firewall>` data/instruction boundary directive (toggleable in UI).
- **Right-Sidebar Security Console & 28px Toolbar Modal**: Live scanner sandbox, per-rule toggle matrix, and redacted JSONL audit trail.
- **Zero-Token Native Slash Commands**:
  - `/fw-status` — view active mode, rule counts, and recent alerts
  - `/fw-scan <text>` — scan any command or untrusted snippet locally
  - `/fw-mode <strict|balanced|audit>` — switch firewall mode immediately

## Install

Download `dsh-prompt-firewall-0.1.0.tgz` from [Releases](https://github.com/kiive357q/dsh-prompt-firewall/releases) and install via DSH Plugin Manager or CLI:

```bash
dsh plugin --profile desktop add ./dsh-prompt-firewall-0.1.0.tgz
```

## Development

```bash
npm run build
npm test
```

## License

MIT © 2026 kiive357q
