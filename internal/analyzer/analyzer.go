package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Options controls rule suppression.
type Options struct {
	Ignore map[string]bool
}

// Result aggregates findings and per-file CIS hardening scores.
type Result struct {
	FilesScanned int         `json:"files_scanned"`
	Findings     []Finding   `json:"findings"`
	Scores       []FileScore `json:"scores"`
}

// Summary counts findings by severity.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// Summarize counts findings by severity.
func (r Result) Summarize() Summary {
	var s Summary
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		}
		s.Total++
	}
	return s
}

// ShouldFail reports whether any finding meets or exceeds failOn.
func (r Result) ShouldFail(failOn Severity) bool {
	threshold := SeverityRank(failOn)
	if threshold == 0 {
		return false
	}
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= threshold {
			return true
		}
	}
	return false
}

// IsSSHDConfig reports whether path looks like an OpenSSH server config or drop-in file.
func IsSSHDConfig(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	if base == "sshd_config" || strings.HasPrefix(base, "sshd_config.") || strings.HasSuffix(base, ".sshd_config") {
		return true
	}
	if strings.HasSuffix(base, ".conf") {
		dir := strings.ToLower(filepath.Base(filepath.Dir(path)))
		return dir == "sshd_config.d"
	}
	return false
}

// AnalyzePaths scans files and directories recursively for sshd_config files.
func AnalyzePaths(paths []string, opts Options) (Result, error) {
	var files []string
	seen := make(map[string]bool)

	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return Result{}, err
		}
		if !info.IsDir() {
			if !seen[p] {
				seen[p] = true
				files = append(files, p)
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if IsSSHDConfig(path) && !seen[path] {
				seen[path] = true
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return Result{}, err
		}
	}

	sort.Strings(files)

	var res Result
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return Result{}, err
		}
		sub := AnalyzeContent(f, string(data), opts)
		res.FilesScanned += sub.FilesScanned
		res.Findings = append(res.Findings, sub.Findings...)
		res.Scores = append(res.Scores, sub.Scores...)
	}
	sortFindings(res.Findings)
	return res, nil
}

type directive struct {
	key   string // lowercased
	raw   string
	val   string
	line  int
	match bool // inside a Match block
}

var (
	weakCipherRe = regexp.MustCompile(`(?i)(^|,)(3des|arcfour|blowfish|cast128|rijndael|.*-cbc)($|,)`)
	weakMACRe    = regexp.MustCompile(`(?i)(^|,)(hmac-md5|hmac-sha1|umac-64@|.*-96)`)
	weakKexRe    = regexp.MustCompile(`(?i)(^|,)(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1|gss-gex-sha1|gss-group1-sha1)`)
)

// AnalyzeContent parses and audits an OpenSSH sshd_config file respecting first-match-wins semantics.
func AnalyzeContent(file, content string, opts Options) Result {
	fileIg, lineIg := parseIgnores(content)

	var findings []Finding
	emit := func(ruleID string, line int, msg string) {
		if opts.Ignore[ruleID] || fileIg[ruleID] || fileIg["*"] {
			return
		}
		if li := lineIg[line]; li != nil && (li[ruleID] || li["*"]) {
			return
		}
		if li := lineIg[line-1]; li != nil && (li[ruleID] || li["*"]) {
			return
		}
		rule, ok := GetRule(ruleID)
		if !ok {
			return
		}
		findings = append(findings, Finding{
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Severity: rule.Severity,
			Category: rule.Category,
			CWE:      rule.CWE,
			File:     file,
			Line:     line,
			Message:  msg,
			Fix:      rule.Fix,
		})
	}

	isDropIn := strings.ToLower(filepath.Base(filepath.Dir(file))) == "sshd_config.d"

	// Parse directives (OpenSSH syntax: Keyword Value or Keyword=Value, case-insensitive keys)
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	globalFirst := make(map[string]directive)
	var allDirs []directive
	inMatch := false

	for i, raw := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Strip trailing inline comment
		clean := stripInlineComment(trimmed)
		key, val := splitSSHDirective(clean)
		if key == "" {
			continue
		}
		lk := strings.ToLower(key)
		if lk == "match" {
			inMatch = true
			continue
		}
		d := directive{key: lk, raw: key, val: val, line: lineNo, match: inMatch}
		allDirs = append(allDirs, d)
		if !inMatch {
			if _, exists := globalFirst[lk]; !exists {
				globalFirst[lk] = d
			}
		}
	}

	// Check explicit crypto weaknesses across all directives (global + Match)
	for _, d := range allDirs {
		switch d.key {
		case "ciphers":
			if weakCipherRe.MatchString(d.val) {
				emit("SSH004", d.line, fmt.Sprintf("Weak cipher configured in `Ciphers %s`", d.val))
			}
		case "macs":
			if weakMACRe.MatchString(d.val) {
				emit("SSH004", d.line, fmt.Sprintf("Weak MAC algorithm configured in `MACs %s`", d.val))
			}
		case "kexalgorithms":
			if weakKexRe.MatchString(d.val) {
				emit("SSH004", d.line, fmt.Sprintf("Weak key exchange configured in `KexAlgorithms %s`", d.val))
			}
		case "protocol":
			if strings.Contains(d.val, "1") {
				emit("SSH014", d.line, fmt.Sprintf("Legacy insecure SSH Protocol 1 enabled (`Protocol %s`)", d.val))
			}
		}
		// Flag explicit weakenings inside Match blocks too
		if d.match {
			checkExplicitWeakening(d, emit)
		}
	}

	// Check effective global directives (first-match-wins)
	for _, d := range globalFirst {
		checkExplicitWeakening(d, emit)
	}

	// Missing-directive CIS checks (skipped for partial drop-in .conf files)
	if !isDropIn {
		if _, ok := globalFirst["permitrootlogin"]; !ok {
			emit("SSH001", 1, "PermitRootLogin is not explicitly set to `no`")
		}
		if _, ok := globalFirst["passwordauthentication"]; !ok {
			emit("SSH003", 1, "PasswordAuthentication is not explicitly set to `no` (OpenSSH defaults to `yes`)")
		}
		if _, ok := globalFirst["maxauthtries"]; !ok {
			emit("SSH009", 1, "MaxAuthTries is not explicitly bounded (OpenSSH defaults to 6; recommend <= 4)")
		}
		_, hasAllowUsers := globalFirst["allowusers"]
		_, hasAllowGroups := globalFirst["allowgroups"]
		_, hasDenyUsers := globalFirst["denyusers"]
		_, hasDenyGroups := globalFirst["denygroups"]
		if !hasAllowUsers && !hasAllowGroups && !hasDenyUsers && !hasDenyGroups {
			emit("SSH010", 1, "Neither AllowUsers nor AllowGroups is configured to restrict SSH login accounts")
		}
		if _, ok := globalFirst["clientaliveinterval"]; !ok {
			emit("SSH011", 1, "ClientAliveInterval is not set (idle SSH sessions never time out)")
		}
		if _, ok := globalFirst["loglevel"]; !ok {
			emit("SSH013", 1, "LogLevel is not explicitly set (recommend `LogLevel VERBOSE` for key fingerprint logging)")
		}
	}

	sortFindings(findings)
	score := computeScore(file, findings)
	return Result{
		FilesScanned: 1,
		Findings:     findings,
		Scores:       []FileScore{score},
	}
}

func checkExplicitWeakening(d directive, emit func(string, int, string)) {
	lv := strings.ToLower(strings.TrimSpace(d.val))
	switch d.key {
	case "permitrootlogin":
		if lv != "no" {
			emit("SSH001", d.line, fmt.Sprintf("`PermitRootLogin %s` permits root SSH logins", d.val))
		}
	case "permitemptypasswords":
		if lv == "yes" {
			emit("SSH002", d.line, "`PermitEmptyPasswords yes` permits login with blank passwords")
		}
	case "passwordauthentication":
		if lv == "yes" {
			emit("SSH003", d.line, "`PasswordAuthentication yes` enables password-based SSH brute force")
		}
	case "pubkeyauthentication":
		if lv == "no" {
			emit("SSH005", d.line, "`PubkeyAuthentication no` disables SSH public-key authentication")
		}
	case "kbdinteractiveauthentication", "challengeresponseauthentication":
		if lv == "yes" {
			emit("SSH005", d.line, fmt.Sprintf("`%s yes` allows interactive/PAM password authentication", d.raw))
		}
	case "allowtcpforwarding", "gatewayports", "permittunnel":
		if lv != "no" {
			emit("SSH006", d.line, fmt.Sprintf("`%s %s` enables SSH network tunneling/port forwarding", d.raw, d.val))
		}
	case "x11forwarding", "allowagentforwarding":
		if lv == "yes" {
			emit("SSH007", d.line, fmt.Sprintf("`%s yes` exposes SSH agent socket or X11 display forwarding", d.raw))
		}
	case "ignorerhosts":
		if lv == "no" {
			emit("SSH008", d.line, "`IgnoreRhosts no` enables legacy .rhosts trust files")
		}
	case "hostbasedauthentication", "permituserenvironment":
		if lv == "yes" {
			emit("SSH008", d.line, fmt.Sprintf("`%s yes` weakens authentication or environment isolation", d.raw))
		}
	case "maxauthtries":
		if n, err := strconv.Atoi(lv); err == nil && n > 4 {
			emit("SSH009", d.line, fmt.Sprintf("`MaxAuthTries %d` exceeds CIS limit of 4", n))
		}
	case "clientaliveinterval":
		if n, err := strconv.Atoi(lv); err == nil && n == 0 {
			emit("SSH011", d.line, "`ClientAliveInterval 0` disables idle session timeouts")
		}
	case "clientalivecountmax":
		if n, err := strconv.Atoi(lv); err == nil && n > 3 {
			emit("SSH011", d.line, fmt.Sprintf("`ClientAliveCountMax %d` exceeds recommended maximum of 3", n))
		}
	case "logingracetime":
		if sec, ok := parseSSHSeconds(lv); ok && (sec == 0 || sec > 60) {
			emit("SSH011", d.line, fmt.Sprintf("`LoginGraceTime %s` exceeds 60s or disables login timeout", d.val))
		}
	case "strictmodes":
		if lv == "no" {
			emit("SSH012", d.line, "`StrictModes no` skips permission validation on ~/.ssh and authorized_keys")
		}
	case "loglevel":
		if lv == "quiet" || lv == "fatal" || lv == "error" {
			emit("SSH013", d.line, fmt.Sprintf("`LogLevel %s` suppresses authentication audit logs", d.val))
		}
	case "maxsessions":
		if n, err := strconv.Atoi(lv); err == nil && n > 4 {
			emit("SSH014", d.line, fmt.Sprintf("`MaxSessions %d` exceeds recommended limit of 4", n))
		}
	}
}

func splitSSHDirective(line string) (string, string) {
	// OpenSSH allows either whitespace or '=' between keyword and arguments.
	for i := 0; i < len(line); i++ {
		if line[i] == ' ' || line[i] == '\t' || line[i] == '=' {
			k := strings.TrimSpace(line[:i])
			v := strings.TrimSpace(strings.TrimLeft(line[i:], " \t="))
			return k, v
		}
	}
	return strings.TrimSpace(line), ""
}

func parseSSHSeconds(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	mult := 1
	last := s[len(s)-1]
	switch last {
	case 's':
		s = s[:len(s)-1]
	case 'm':
		mult = 60
		s = s[:len(s)-1]
	case 'h':
		mult = 3600
		s = s[:len(s)-1]
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	return n * mult, true
}

func stripInlineComment(s string) string {
	if idx := strings.Index(s, " #"); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return s
}

func computeScore(file string, findings []Finding) FileScore {
	score := 100
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			score -= 25
		case SeverityHigh:
			score -= 12
		case SeverityMedium:
			score -= 8
		case SeverityLow:
			score -= 4
		}
	}
	if score < 0 {
		score = 0
	}
	grade := "HARDENED"
	switch {
	case score < 40:
		grade = "CRITICAL"
	case score < 65:
		grade = "WEAK"
	case score < 85:
		grade = "MODERATE"
	}
	return FileScore{
		File:     file,
		Score:    score,
		Grade:    grade,
		Findings: len(findings),
	}
}

func parseIgnores(content string) (map[string]bool, map[int]map[string]bool) {
	fileIg := make(map[string]bool)
	lineIg := make(map[int]map[string]bool)
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, raw := range lines {
		idx := strings.IndexByte(raw, '#')
		if idx < 0 {
			continue
		}
		comment := raw[idx+1:]
		lower := strings.ToLower(comment)
		if pos := strings.Index(lower, "sshdvet:ignore-file"); pos >= 0 {
			for _, id := range parseRuleIDs(comment[pos+len("sshdvet:ignore-file"):]) {
				fileIg[id] = true
			}
			continue
		}
		if pos := strings.Index(lower, "sshdvet:ignore"); pos >= 0 {
			ids := parseRuleIDs(comment[pos+len("sshdvet:ignore"):])
			if len(ids) == 0 {
				ids = []string{"*"}
			}
			if lineIg[i+1] == nil {
				lineIg[i+1] = make(map[string]bool)
			}
			for _, id := range ids {
				lineIg[i+1][id] = true
			}
		}
	}
	return fileIg, lineIg
}

func parseRuleIDs(raw string) []string {
	raw = strings.TrimLeft(raw, ":= ")
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	var out []string
	for _, p := range parts {
		p = strings.ToUpper(strings.TrimSpace(p))
		if strings.HasPrefix(p, "SSH") || p == "*" {
			out = append(out, p)
		}
	}
	return out
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		ri, rj := SeverityRank(findings[i].Severity), SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
}
