# dsh-prompt-firewall · DeepSeek Harness 实时提示词防火墙与防提权护栏

[English](README.md) · [简体中文](README.zh-CN.md)

为 **DeepSeek Harness (`0.2.2-rc.5+`)** 提供微秒级本地确定性安全护栏：实时识别提权命令、中英文提示词注入（XPIA）、不可见 Unicode 字符走私与 API Key / 私钥泄漏，零外部依赖、所有审计日志自动脱敏。

## 核心功能

- **14 条核心检测规则**：覆盖 Windows/Linux 提权、注册表/防火墙篡改、`curl | bash`、中英文 XPIA、隐形字符走私与常见 API Key / PEM 私钥泄漏。
- **三档模式实时切换**：`strict`（严格）/ `balanced`（均衡默认）/ `audit`（仅审计），持久化于本机 `$DSH_HOME/customizations/prompt-firewall/`。
- **右侧栏安全台 + 28px 快捷入口**：随时粘贴外部文本/命令扫描、逐条开关规则、查看脱敏审计日志。
- **零 Token 原生斜杠命令**：`/fw-status`、`/fw-scan <文本>`、`/fw-mode <strict|balanced|audit>`。

## 安装

从 [Releases](https://github.com/kiive357q/dsh-prompt-firewall/releases) 下载预构建 `.tgz` 安装包，在 DSH 插件管理器导入或运行：

```bash
dsh plugin --profile desktop add ./dsh-prompt-firewall-0.1.0.tgz
```

## 开源协议

MIT © 2026 kiive357q
