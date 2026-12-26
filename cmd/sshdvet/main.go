package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zhaizhoux/sshdvet/internal/analyzer"
	"github.com/zhaizhoux/sshdvet/internal/report"
)

const version = "0.1.0"

const demoSSHD = `# Legacy bastion sshd_config
Protocol 1,2
PermitRootLogin yes
PermitEmptyPasswords yes
PasswordAuthentication yes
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

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sshdvet", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "table", "Output format: table, json, sarif")
	failOn := fs.String("fail-on", "high", "Exit 1 on findings at or above severity: critical, high, medium, low, none")
	ignore := fs.String("ignore", "", "Comma-separated rule IDs to ignore (e.g. SSH010,SSH013)")
	listRules := fs.Bool("list-rules", false, "Print all built-in rules and exit")
	demo := fs.Bool("demo", false, "Run against a built-in insecure sample sshd_config")
	showVersion := fs.Bool("version", false, "Print version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "sshdvet %s — Zero-dependency CIS-benchmark hardening linter for OpenSSH sshd_config\n\n", version)
		fmt.Fprintf(stderr, "Usage:\n  sshdvet [flags] [file|dir|- ...]\n\nFlags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(stderr, "\nExamples:\n  sshdvet --demo\n  sshdvet /etc/ssh/sshd_config\n  sshdvet --format sarif --fail-on medium ./ansible/ssh/\n  cat sshd_config | sshdvet -\n")
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "sshdvet %s\n", version)
		return 0
	}

	if *listRules {
		for _, r := range analyzer.Rules {
			cwe := r.CWE
			if cwe == "" {
				cwe = "-"
			}
			fmt.Fprintf(stdout, "%-6s %-8s %-14s %-8s %s\n", r.ID, strings.ToUpper(string(r.Severity)), r.Category, cwe, r.Title)
		}
		return 0
	}

	sev, ok := parseSeverity(*failOn)
	if !ok {
		fmt.Fprintf(stderr, "error: invalid --fail-on value %q (expected critical, high, medium, low, or none)\n", *failOn)
		return 2
	}

	ignoreMap := make(map[string]bool)
	for _, id := range strings.Split(*ignore, ",") {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id != "" {
			ignoreMap[id] = true
		}
	}
	opts := analyzer.Options{Ignore: ignoreMap}

	var res analyzer.Result
	var err error

	switch {
	case *demo:
		res = analyzer.AnalyzeContent("demo/sshd_config", demoSSHD, opts)
	case fs.NArg() == 1 && fs.Arg(0) == "-":
		data, readErr := io.ReadAll(stdin)
		if readErr != nil {
			fmt.Fprintf(stderr, "error reading stdin: %v\n", readErr)
			return 2
		}
		res = analyzer.AnalyzeContent("stdin/sshd_config", string(data), opts)
	default:
		paths := fs.Args()
		if len(paths) == 0 {
			paths = []string{"."}
		}
		res, err = analyzer.AnalyzePaths(paths, opts)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "table":
		err = report.WriteTable(stdout, res)
	case "json":
		err = report.WriteJSON(stdout, res)
	case "sarif":
		err = report.WriteSARIF(stdout, res, version)
	default:
		fmt.Fprintf(stderr, "error: unsupported --format %q (expected table, json, or sarif)\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "error writing output: %v\n", err)
		return 2
	}

	if res.ShouldFail(sev) {
		return 1
	}
	return 0
}

func parseSeverity(s string) (analyzer.Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return analyzer.SeverityCritical, true
	case "high":
		return analyzer.SeverityHigh, true
	case "medium":
		return analyzer.SeverityMedium, true
	case "low":
		return analyzer.SeverityLow, true
	case "none":
		return "", true
	default:
		return "", false
	}
}
