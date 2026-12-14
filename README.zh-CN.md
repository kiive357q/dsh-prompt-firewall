# dsh-prompt-firewall · DeepSeek Harness 实时提示词防火墙与防提权护栏

[English](README.md) · [简体中文](README.zh-CN.md)

为 **DeepSeek Harness (`0.2.2-rc.5+`)** 提供微秒级本地确定性安全护栏：实时识别提权命令、中英文提示词注入（XPIA）、伪造系统角色分隔符、不可见 Unicode 字符走私、常见平台密钥/私钥泄漏，以及用户自定义正则规则。零外部依赖，审计日志自动脱敏并支持一键导出。

## 核心功能

- **16 条内置高速规则**：覆盖 Windows/Linux 提权、注册表/防火墙篡改、`curl | bash`、中英文 XPIA、LLM 角色分隔符伪造、隐形字符走私，以及 OpenAI/GitHub/AWS/Slack/HuggingFace/Google API Key 与 PEM 私钥泄漏。
- **自定义正则规则 CRUD（v0.2.0）**：在右侧栏「规则矩阵」直接新增、开关、持久化与删除自定义正则规则（最多 64 条），内置语法校验与嵌套量词 ReDoS 静态防护。
- **三档模式实时切换**：`strict`（严格）/ `balanced`（均衡默认）/ `audit`（仅审计），持久化于 `$DSH_HOME/customizations/prompt-firewall/policy.json`。
- **脱敏审计日志导出（JSON / CSV）**：支持一键导出脱敏记录，CSV 自动防电子表格公式注入。
- **中英双语安全台 + 28px 快捷弹窗**：内置 XPIA / RunAs / Unicode 样例测试按钮与隐形字符净化预览。
- **零 Token 原生斜杠命令**：`/fw-status`、`/fw-scan <文本>`、`/fw-mode <strict|balanced|audit>`、`/fw-sanitize <文本>`。

## 安装

从 [Releases](https://github.com/kiive357q/dsh-prompt-firewall/releases) 下载 `dsh-prompt-firewall-0.2.0.tgz`，在 DSH 插件管理器导入或运行：

```bash
dsh plugin --profile desktop add ./dsh-prompt-firewall-0.2.0.tgz
```

## 开源协议

MIT © 2026 kiive357q
