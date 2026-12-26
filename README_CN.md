# sshdvet

零依赖的 **OpenSSH `sshd_config`** CIS 基线静态安全加固审计 CLI，内置 0–100 加固评分，支持 `sshd_config.d/*.conf` drop-in 文件，原生输出 Table、JSON 与 SARIF 2.1.0。

[English](README.md)

## 核心特性

- **零外部依赖**：纯 Go 1.22+ 单二进制，无需运行 SSH 服务或 Python 环境。
- **遵循 OpenSSH 语义**：支持全局首次匹配生效、`Match` 块内显式弱化检测及 `sshd_config.d/*.conf` 增量覆盖文件零误报。
- **14 条 CIS 加固规则（`SSH001`–`SSH014`）**：覆盖 `PermitRootLogin`、`PermitEmptyPasswords`、`PasswordAuthentication`、弱加密/MAC/KEX 算法、`KbdInteractiveAuthentication`、端口/X11/Agent 转发、`PermitUserEnvironment`、`MaxAuthTries`、账号白名单、空闲与登录超时、`StrictModes`、`LogLevel` 及 `Protocol 1` / `MaxSessions`。
- **加固评分与 CI 集成**：提供 0–100 评分与等级（`HARDENED`/`MODERATE`/`WEAK`/`CRITICAL`）、`# sshdvet:ignore` 抑制及 SARIF 2.1.0（含 CWE 标签）。

## 安装与快速体验

```bash
go install github.com/zhaizhoux/sshdvet/cmd/sshdvet@latest
sshdvet --demo
```

## 开源协议

MIT
