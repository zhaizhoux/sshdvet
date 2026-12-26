# sshdvet

Zero-dependency CIS-benchmark static hardening linter for **OpenSSH server configurations** (`sshd_config`, `sshd_config.d/*.conf`) with a 0–100 hardening score and Table, JSON, and SARIF 2.1.0 output.

[中文文档](README_CN.md)

## Why sshdvet?

`sshd -t` only checks syntax, while dynamic scanners like `ssh-audit` require a live running SSH daemon and Python. `sshdvet` audits `sshd_config` and `sshd_config.d/*.conf` files statically in CI, Ansible/Terraform repos, and container images before deployment.

- **Zero dependencies**: Single Go 1.22+ binary using only the standard library.
- **OpenSSH semantics**: Respects OpenSSH's first-match-wins global rule, catches explicit weakenings inside `Match` blocks, and avoids false positives on partial `sshd_config.d/*.conf` drop-ins.
- **14 CIS-benchmark rules (`SSH001`–`SSH014`)**: Catches `PermitRootLogin`, `PermitEmptyPasswords`, `PasswordAuthentication`, weak Ciphers/MACs/KexAlgorithms (CBC, 3DES, MD5, SHA1, DH group1), `KbdInteractiveAuthentication`, TCP/X11/Agent forwarding & tunneling, `PermitUserEnvironment`, `MaxAuthTries > 4`, missing `AllowUsers`/`AllowGroups`, missing `ClientAliveInterval` / excessive `LoginGraceTime`, `StrictModes no`, `LogLevel QUIET`, and `Protocol 1` / `MaxSessions > 4`.
- **0–100 Hardening Score & CI outputs**: Computes `HARDENED`/`MODERATE`/`WEAK`/`CRITICAL` grades, supports `# sshdvet:ignore` suppressions, Table, JSON, and **SARIF 2.1.0** with CWE tags.

## Install

```bash
go install github.com/zhaizhoux/sshdvet/cmd/sshdvet@latest
```

Or build from source:

```bash
git clone https://github.com/zhaizhoux/sshdvet.git
cd sshdvet
go build -o sshdvet ./cmd/sshdvet
```

## Quick Start

```bash
sshdvet --demo
sshdvet /etc/ssh/sshd_config
sshdvet --format sarif --fail-on medium ./ansible/ssh/ > sshdvet.sarif
cat sshd_config | sshdvet -
```

### Real CLI Output (`sshdvet --demo --fail-on none`)

```text
CONFIG  demo/sshd_config — hardening score 0/100 [CRITICAL] (18 issue(s))

CRITICAL SSH001 demo/sshd_config:3  `PermitRootLogin yes` permits root SSH logins
         fix: Set `PermitRootLogin no` in sshd_config.
CRITICAL SSH002 demo/sshd_config:4  `PermitEmptyPasswords yes` permits login with blank passwords
         fix: Set `PermitEmptyPasswords no`.
CRITICAL SSH003 demo/sshd_config:5  `PasswordAuthentication yes` enables password-based SSH brute force
         fix: Set `PasswordAuthentication no` and enforce SSH key or certificate authentication.
CRITICAL SSH004 demo/sshd_config:16  Weak cipher configured in `Ciphers aes128-cbc,3des-cbc`
         fix: Restrict Ciphers to chacha20-poly1305/aes256-gcm, MACs to hmac-sha2-512-etm/256-etm, and KexAlgorithms to curve25519/sntrup761x25519.
CRITICAL SSH004 demo/sshd_config:17  Weak MAC algorithm configured in `MACs hmac-sha1`
         fix: Restrict Ciphers to chacha20-poly1305/aes256-gcm, MACs to hmac-sha2-512-etm/256-etm, and KexAlgorithms to curve25519/sntrup761x25519.
CRITICAL SSH004 demo/sshd_config:18  Weak key exchange configured in `KexAlgorithms diffie-hellman-group1-sha1`
         fix: Restrict Ciphers to chacha20-poly1305/aes256-gcm, MACs to hmac-sha2-512-etm/256-etm, and KexAlgorithms to curve25519/sntrup761x25519.
HIGH     SSH005 demo/sshd_config:6  `KbdInteractiveAuthentication yes` allows interactive/PAM password authentication
         fix: Set `PubkeyAuthentication yes` and `KbdInteractiveAuthentication no`.
HIGH     SSH006 demo/sshd_config:7  `AllowTcpForwarding yes` enables SSH network tunneling/port forwarding
         fix: Set `AllowTcpForwarding no`, `GatewayPorts no`, and `PermitTunnel no` unless explicitly required.
HIGH     SSH007 demo/sshd_config:8  `X11Forwarding yes` exposes SSH agent socket or X11 display forwarding
         fix: Set `X11Forwarding no` and `AllowAgentForwarding no` (prefer ProxyJump over agent forwarding).
HIGH     SSH008 demo/sshd_config:9  `PermitUserEnvironment yes` weakens authentication or environment isolation
         fix: Set `IgnoreRhosts yes`, `HostbasedAuthentication no`, and `PermitUserEnvironment no`.
HIGH     SSH009 demo/sshd_config:10  `MaxAuthTries 10` exceeds CIS limit of 4
         fix: Set `MaxAuthTries 3` (or at most 4) per CIS Benchmark.
MEDIUM   SSH010 demo/sshd_config:1  Neither AllowUsers nor AllowGroups is configured to restrict SSH login accounts
         fix: Explicitly scope SSH access with `AllowGroups ssh-users` or `AllowUsers <user>`.
MEDIUM   SSH011 demo/sshd_config:12  `ClientAliveInterval 0` disables idle session timeouts
         fix: Set `ClientAliveInterval 300`, `ClientAliveCountMax 2`, and `LoginGraceTime 30`.
MEDIUM   SSH011 demo/sshd_config:13  `LoginGraceTime 2m` exceeds 60s or disables login timeout
         fix: Set `ClientAliveInterval 300`, `ClientAliveCountMax 2`, and `LoginGraceTime 30`.
MEDIUM   SSH012 demo/sshd_config:14  `StrictModes no` skips permission validation on ~/.ssh and authorized_keys
         fix: Set `StrictModes yes`.
LOW      SSH014 demo/sshd_config:2  Legacy insecure SSH Protocol 1 enabled (`Protocol 1,2`)
         fix: Remove Protocol 1 and set `MaxSessions 4` (or lower).
LOW      SSH014 demo/sshd_config:11  `MaxSessions 20` exceeds recommended limit of 4
         fix: Remove Protocol 1 and set `MaxSessions 4` (or lower).
LOW      SSH013 demo/sshd_config:15  `LogLevel QUIET` suppresses authentication audit logs
         fix: Set `LogLevel VERBOSE`.

Summary: 1 file(s) scanned, 18 issue(s) (critical=6 high=5 medium=4 low=3)
```

## Rules (`sshdvet --list-rules`)

| ID | Severity | Category | CWE | Check |
| --- | --- | --- | --- | --- |
| `SSH001` | CRITICAL | auth | CWE-250 | `PermitRootLogin` enabled or not explicitly set to `no` |
| `SSH002` | CRITICAL | auth | CWE-287 | `PermitEmptyPasswords yes` allows passwordless account login |
| `SSH003` | CRITICAL | auth | CWE-306 | `PasswordAuthentication` enabled or not explicitly disabled |
| `SSH004` | CRITICAL | crypto | CWE-327 | Weak `Ciphers`, `MACs`, or `KexAlgorithms` configured |
| `SSH005` | HIGH | auth | CWE-287 | `PubkeyAuthentication` disabled or `KbdInteractiveAuthentication` enabled |
| `SSH006` | HIGH | network | CWE-284 | `AllowTcpForwarding`, `GatewayPorts`, or `PermitTunnel` enabled |
| `SSH007` | HIGH | network | CWE-250 | `X11Forwarding` or `AllowAgentForwarding` enabled |
| `SSH008` | HIGH | auth | CWE-287 | `HostbasedAuthentication`, `PermitUserEnvironment`, or `IgnoreRhosts no` |
| `SSH009` | HIGH | bruteforce | CWE-307 | `MaxAuthTries` exceeds 4 or is not explicitly bounded |
| `SSH010` | MEDIUM | access-control | CWE-284 | Neither `AllowUsers` nor `AllowGroups` configured |
| `SSH011` | MEDIUM | session | CWE-613 | Missing `ClientAliveInterval` idle timeout or excessive `LoginGraceTime` |
| `SSH012` | MEDIUM | filesystem | CWE-295 | `StrictModes no` disables home/`authorized_keys` permission checks |
| `SSH013` | LOW | logging | CWE-778 | `LogLevel` set to `QUIET` or not set to `VERBOSE`/`INFO` |
| `SSH014` | LOW | dos | CWE-400 | Legacy `Protocol 1` or unbounded `MaxSessions` (`>4`) |

## License

MIT
