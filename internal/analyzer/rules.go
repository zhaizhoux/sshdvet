package analyzer

// Severity represents the impact level of an sshdvet finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// SeverityRank orders severities from critical (4) down to low (1).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Rule describes a built-in OpenSSH sshd_config CIS-benchmark hardening rule.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	CWE         string   `json:"cwe,omitempty"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Fix         string   `json:"fix"`
}

// Finding represents a single issue detected in an OpenSSH sshd_config file.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	RuleName string   `json:"rule_name"`
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	CWE      string   `json:"cwe,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix"`
}

// FileScore summarizes the 0-100 hardening posture of an sshd_config file.
type FileScore struct {
	File     string `json:"file"`
	Score    int    `json:"score"`
	Grade    string `json:"grade"` // HARDENED, MODERATE, WEAK, CRITICAL
	Findings int    `json:"findings"`
}

// Rules is the canonical catalog of all 14 sshdvet rules.
var Rules = []Rule{
	{
		ID:          "SSH001",
		Name:        "permit-root-login",
		Severity:    SeverityCritical,
		Category:    "auth",
		CWE:         "CWE-250",
		Title:       "PermitRootLogin enabled or not explicitly set to `no`",
		Description: "Allowing direct root SSH logins eliminates per-user audit trails and gives brute-force attackers a known UID 0 target.",
		Fix:         "Set `PermitRootLogin no` in sshd_config.",
	},
	{
		ID:          "SSH002",
		Name:        "permit-empty-passwords",
		Severity:    SeverityCritical,
		Category:    "auth",
		CWE:         "CWE-287",
		Title:       "PermitEmptyPasswords yes allows passwordless account login",
		Description: "Permitting empty passwords enables trivial unauthorized access to misconfigured accounts.",
		Fix:         "Set `PermitEmptyPasswords no`.",
	},
	{
		ID:          "SSH003",
		Name:        "password-authentication-enabled",
		Severity:    SeverityCritical,
		Category:    "auth",
		CWE:         "CWE-306",
		Title:       "PasswordAuthentication enabled or not explicitly disabled",
		Description: "Password-based SSH authentication is exposed to credential stuffing and brute-force attacks.",
		Fix:         "Set `PasswordAuthentication no` and enforce SSH key or certificate authentication.",
	},
	{
		ID:          "SSH004",
		Name:        "weak-crypto-algorithm",
		Severity:    SeverityCritical,
		Category:    "crypto",
		CWE:         "CWE-327",
		Title:       "Weak Ciphers, MACs, or KexAlgorithms configured",
		Description: "Legacy CBC ciphers, 3DES, arcfour, MD5/SHA1 MACs, and diffie-hellman-group1-sha1 are vulnerable to practical cryptographic attacks.",
		Fix:         "Restrict Ciphers to chacha20-poly1305/aes256-gcm, MACs to hmac-sha2-512-etm/256-etm, and KexAlgorithms to curve25519/sntrup761x25519.",
	},
	{
		ID:          "SSH005",
		Name:        "weak-interactive-or-pubkey-disabled",
		Severity:    SeverityHigh,
		Category:    "auth",
		CWE:         "CWE-287",
		Title:       "PubkeyAuthentication disabled or KbdInteractiveAuthentication enabled",
		Description: "Disabling PubkeyAuthentication or leaving KbdInteractiveAuthentication/ChallengeResponseAuthentication enabled re-opens password-based login paths via PAM.",
		Fix:         "Set `PubkeyAuthentication yes` and `KbdInteractiveAuthentication no`.",
	},
	{
		ID:          "SSH006",
		Name:        "unsafe-forwarding-or-tunnel",
		Severity:    SeverityHigh,
		Category:    "network",
		CWE:         "CWE-284",
		Title:       "AllowTcpForwarding, GatewayPorts, or PermitTunnel enabled",
		Description: "Unrestricted TCP forwarding, GatewayPorts, or TUN/TAP tunnels allow compromised accounts to pivot into internal networks.",
		Fix:         "Set `AllowTcpForwarding no`, `GatewayPorts no`, and `PermitTunnel no` unless explicitly required.",
	},
	{
		ID:          "SSH007",
		Name:        "x11-or-agent-forwarding",
		Severity:    SeverityHigh,
		Category:    "network",
		CWE:         "CWE-250",
		Title:       "X11Forwarding or AllowAgentForwarding enabled",
		Description: "AllowAgentForwarding lets a compromised remote host hijack your local SSH agent socket, and X11Forwarding exposes local display input.",
		Fix:         "Set `X11Forwarding no` and `AllowAgentForwarding no` (prefer ProxyJump over agent forwarding).",
	},
	{
		ID:          "SSH008",
		Name:        "rhosts-hostbased-or-user-env",
		Severity:    SeverityHigh,
		Category:    "auth",
		CWE:         "CWE-287",
		Title:       "HostbasedAuthentication, PermitUserEnvironment, or IgnoreRhosts no enabled",
		Description: "PermitUserEnvironment lets users override LD_PRELOAD/PATH restrictions, and HostbasedAuthentication/rhosts weaken host trust boundaries.",
		Fix:         "Set `IgnoreRhosts yes`, `HostbasedAuthentication no`, and `PermitUserEnvironment no`.",
	},
	{
		ID:          "SSH009",
		Name:        "excessive-max-auth-tries",
		Severity:    SeverityHigh,
		Category:    "bruteforce",
		CWE:         "CWE-307",
		Title:       "MaxAuthTries exceeds 4 or is not explicitly bounded",
		Description: "High MaxAuthTries allows attackers to test many keys or passwords per TCP connection before disconnect.",
		Fix:         "Set `MaxAuthTries 3` (or at most 4) per CIS Benchmark.",
	},
	{
		ID:          "SSH010",
		Name:        "missing-account-allowlist",
		Severity:    SeverityMedium,
		Category:    "access-control",
		CWE:         "CWE-284",
		Title:       "Neither AllowUsers nor AllowGroups configured",
		Description: "Without AllowUsers or AllowGroups, any local system account with a valid shell and key can log in over SSH.",
		Fix:         "Explicitly scope SSH access with `AllowGroups ssh-users` or `AllowUsers <user>`.",
	},
	{
		ID:          "SSH011",
		Name:        "missing-idle-or-grace-timeout",
		Severity:    SeverityMedium,
		Category:    "session",
		CWE:         "CWE-613",
		Title:       "Missing ClientAliveInterval idle timeout or excessive LoginGraceTime",
		Description: "Unbounded idle sessions and long LoginGraceTime windows tie up connection slots and leave abandoned terminals open.",
		Fix:         "Set `ClientAliveInterval 300`, `ClientAliveCountMax 2`, and `LoginGraceTime 30`.",
	},
	{
		ID:          "SSH012",
		Name:        "strict-modes-disabled",
		Severity:    SeverityMedium,
		Category:    "filesystem",
		CWE:         "CWE-295",
		Title:       "StrictModes no disables home/authorized_keys permission checks",
		Description: "Disabling StrictModes allows login even when ~/.ssh or authorized_keys is world-writable.",
		Fix:         "Set `StrictModes yes`.",
	},
	{
		ID:          "SSH013",
		Name:        "weak-log-level",
		Severity:    SeverityLow,
		Category:    "logging",
		CWE:         "CWE-778",
		Title:       "LogLevel set to QUIET or not set to VERBOSE/INFO",
		Description: "LogLevel VERBOSE records SSH public key fingerprints on every login, essential for incident forensics.",
		Fix:         "Set `LogLevel VERBOSE`.",
	},
	{
		ID:          "SSH014",
		Name:        "legacy-protocol-or-session-limits",
		Severity:    SeverityLow,
		Category:    "dos",
		CWE:         "CWE-400",
		Title:       "Legacy Protocol 1 or unbounded MaxSessions (>4)",
		Description: "SSH Protocol 1 is broken, and high MaxSessions allows multiplexed connection exhaustion.",
		Fix:         "Remove Protocol 1 and set `MaxSessions 4` (or lower).",
	},
}

var ruleByID = func() map[string]Rule {
	m := make(map[string]Rule, len(Rules))
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()

// GetRule returns a rule definition by ID.
func GetRule(id string) (Rule, bool) {
	r, ok := ruleByID[id]
	return r, ok
}
