package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

func hasRule(findings []Finding, id string) bool {
	for _, f := range findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func TestHardenedSSHDConfigZeroFindings(t *testing.T) {
	cfg := `
Port 2222
PermitRootLogin no
PermitEmptyPasswords no
PasswordAuthentication no
PubkeyAuthentication yes
KbdInteractiveAuthentication no
IgnoreRhosts yes
HostbasedAuthentication no
PermitUserEnvironment no
AllowTcpForwarding no
GatewayPorts no
PermitTunnel no
X11Forwarding no
AllowAgentForwarding no
StrictModes yes
MaxAuthTries 3
MaxSessions 4
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
LogLevel VERBOSE
AllowGroups ssh-users
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256
`
	res := AnalyzeContent("sshd_config", cfg, Options{})
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings for hardened sshd_config, got %d: %+v", len(res.Findings), res.Findings)
	}
	if len(res.Scores) != 1 || res.Scores[0].Score != 100 || res.Scores[0].Grade != "HARDENED" {
		t.Fatalf("expected HARDENED 100/100 score, got %+v", res.Scores)
	}
}

func TestInsecureSSHDConfigTriggersAll14Rules(t *testing.T) {
	cfg := `
Protocol 1,2
PermitRootLogin yes
PermitEmptyPasswords yes
PasswordAuthentication yes
PubkeyAuthentication no
KbdInteractiveAuthentication yes
AllowTcpForwarding yes
X11Forwarding yes
PermitUserEnvironment yes
MaxAuthTries 10
MaxSessions 20
ClientAliveInterval 0
LoginGraceTime 2m
StrictModes no
LogLevel QUIET
Ciphers aes128-cbc,3des-cbc
MACs hmac-sha1
KexAlgorithms diffie-hellman-group1-sha1
`
	res := AnalyzeContent("sshd_config", cfg, Options{})
	want := []string{
		"SSH001", "SSH002", "SSH003", "SSH004", "SSH005", "SSH006", "SSH007",
		"SSH008", "SSH009", "SSH010", "SSH011", "SSH012", "SSH013", "SSH014",
	}
	for _, id := range want {
		if !hasRule(res.Findings, id) {
			t.Errorf("expected rule %s to trigger; findings=%+v", id, res.Findings)
		}
	}
	if res.Scores[0].Grade != "CRITICAL" {
		t.Errorf("expected CRITICAL grade, got %+v", res.Scores[0])
	}
}

func TestFirstMatchWinsAndDropIn(t *testing.T) {
	// In OpenSSH, the first global directive wins.
	cfg := `
PermitRootLogin no
PermitRootLogin yes
PasswordAuthentication no
MaxAuthTries 3
AllowGroups admins
ClientAliveInterval 300
LogLevel VERBOSE
`
	res := AnalyzeContent("sshd_config", cfg, Options{})
	if hasRule(res.Findings, "SSH001") {
		t.Fatalf("first-match-wins violated: PermitRootLogin no appeared first, got %+v", res.Findings)
	}

	// Drop-in under sshd_config.d/ should only flag explicit weakenings, not missing keys.
	dir := t.TempDir()
	dropDir := filepath.Join(dir, "sshd_config.d")
	if err := os.MkdirAll(dropDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropDir, "10-hardening.conf"), []byte("PermitRootLogin no\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dRes, err := AnalyzePaths([]string{dir}, Options{})
	if err != nil {
		t.Fatalf("AnalyzePaths: %v", err)
	}
	if dRes.FilesScanned != 1 || len(dRes.Findings) != 0 {
		t.Fatalf("expected 1 drop-in file & 0 findings, got %+v", dRes)
	}
}
