# Changelog

## v0.2.0 (2026-12-14)
- **Custom Regex Rules CRUD**: Add, persist, toggle, and delete user-defined regex rules via UI or `/firewall-api/custom-rules` (with built-in collision, syntax, length, and nested-quantifier ReDoS safety checks).
- **2 New Built-in Detection Rules (16 total)**: Spoofed LLM role delimiters (`<|im_start|>system`, `<<SYS>>`, `### System:`) and Slack/HuggingFace/Google API tokens with automatic redaction.
- **Audit Export (JSON & CSV)**: One-click export via `/firewall-api/audit/export?format=json|csv` with spreadsheet formula-injection protection.
- **Bilingual EN / 简体中文 Console + Quick Attack Samples**: Live language switch, scanner test chips, and invisible-character sanitized preview.
- **New Slash Command `/fw-sanitize`**: Strip hidden Unicode Tag / zero-width smuggling characters cleanly.

## v0.1.0 (2026-12-14)
- Initial release of `dsh-prompt-firewall` for DeepSeek Harness `0.2.2-rc.5+`.
- 14 deterministic rules covering privilege escalation, EN/ZH XPIA, Unicode smuggling, and credential leaks with automatic redaction.
- Right-sidebar Firewall console, 28px toolbar modal, `/fw-status`, `/fw-scan`, `/fw-mode`, and `<dsh-prompt-firewall>` system prompt guard.
