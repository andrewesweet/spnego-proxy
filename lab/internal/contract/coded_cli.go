package contract

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/env"
)

type cliSpec struct {
	id          string
	catalogue   string
	catches     string
	args        func(cc *CaseContext) []string
	wantExit    int
	contains    []string
	notContain  []string
	stdoutEmpty bool
	stderrEmpty bool
	stdout      string // exact if non-empty
	timeout     time.Duration
	check       func(cc *CaseContext, code int, out, errText string) error
	helpFlags   []helpFlagCheck
}

type helpFlagCheck struct {
	name     string
	kind     string
	value    string
	duration time.Duration
	integer  int64
}

// splitHelpFlags maps each flag to the lines of its help block. A line that
// starts with spaces and -name opens a block; following lines belong to it
// until the next flag line.
func splitHelpFlags(text string) map[string]string {
	re := regexp.MustCompile(`^[ \t]+-([A-Za-z0-9][A-Za-z0-9-]*)(?:[ \t]|$)`)
	blocks := map[string]string{}
	var cur string
	var b strings.Builder
	flush := func() {
		if cur == "" {
			return
		}
		if _, seen := blocks[cur]; !seen {
			blocks[cur] = b.String()
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if m := re.FindStringSubmatch(line); m != nil {
			flush()
			cur = m[1]
			b.Reset()
			b.WriteString(line)
			b.WriteByte('\n')
			continue
		}
		if cur != "" {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	flush()
	return blocks
}

func helpFlagDefault(block string) (string, bool) {
	idx := strings.LastIndex(block, "(default ")
	if idx < 0 {
		return "", false
	}
	rest := block[idx+len("(default "):]
	end := strings.IndexByte(rest, ')')
	if end < 0 {
		return "", false
	}
	return rest[:end], true
}

func checkHelpFlags(errText string, checks []helpFlagCheck) error {
	blocks := splitHelpFlags(errText)
	for _, want := range checks {
		block, ok := blocks[want.name]
		if !ok {
			return fmt.Errorf("help: flag -%s has no block", want.name)
		}
		if want.kind == "present" {
			continue
		}
		raw, ok := helpFlagDefault(block)
		if !ok {
			return fmt.Errorf("help -%s: no default shown in block:\n%s", want.name, block)
		}
		switch want.kind {
		case "string":
			got := raw
			if unq, err := strconv.Unquote(raw); err == nil {
				got = unq
			}
			if got != want.value {
				return fmt.Errorf("help -%s: default %q, want %q (block:\n%s)", want.name, got, want.value, block)
			}
		case "int":
			got, err := strconv.ParseInt(strings.Trim(raw, `"`), 10, 64)
			if err != nil {
				return fmt.Errorf("help -%s: default %q is not an int: %v", want.name, raw, err)
			}
			if got != want.integer {
				return fmt.Errorf("help -%s: default %d, want %d", want.name, got, want.integer)
			}
		case "duration":
			got, err := time.ParseDuration(strings.Trim(raw, `"`))
			if err != nil {
				return fmt.Errorf("help -%s: default %q is not a duration: %v", want.name, raw, err)
			}
			if got != want.duration {
				return fmt.Errorf("help -%s: default %v, want %v (block:\n%s)", want.name, got, want.duration, block)
			}
		default:
			return fmt.Errorf("help -%s: unknown check kind %q", want.name, want.kind)
		}
	}
	return nil
}

func baseFlags(extra ...string) []string {
	if len(extra) == 0 {
		extra = []string{"-addr", "127.0.0.1:0", "-proxy", "127.0.0.1:1"}
	}
	return extra
}

func loginFlags(cc *CaseContext) []string {
	return []string{
		"-addr", "127.0.0.1:0",
		"-proxy", "127.0.0.1:1",
		"-config", cc.KDC.Krb5Conf,
		"-user", cc.KDC.User,
		"-realm", cc.KDC.Realm,
		"-password-file", cc.KDC.PasswordFile,
	}
}

func registerCLISpecs() {
	specs := []cliSpec{
		{
			id: "cli-cb-threshold-invalid", catalogue: "FEAT-CLI-14",
			catches: "accepts out-of-range -cb-threshold or uses the wrong exit code/message",
			args: func(cc *CaseContext) []string {
				return append(baseFlags(), "-cb-threshold=-1")
			},
			wantExit: 1,
			contains: []string{"-cb-threshold must be between 1 and 4294967295, got -1", "Usage of spnego-proxy:"},
		},
		{
			id: "cli-cb-threshold-zero-and-overflow", catalogue: "FEAT-CLI-14",
			catches: "accepts zero or uint32-overflowing -cb-threshold",
			args: func(cc *CaseContext) []string {
				return append(baseFlags(), "-cb-threshold=0")
			},
			wantExit: 1,
			contains: []string{"-cb-threshold must be between 1 and 4294967295, got 0"},
		},
		{
			id: "cli-cb-threshold-overflow", catalogue: "FEAT-CLI-14",
			catches: "accepts -cb-threshold above uint32",
			args: func(cc *CaseContext) []string {
				return append(baseFlags(), "-cb-threshold=4294967296")
			},
			wantExit: 1,
			contains: []string{"-cb-threshold must be between 1 and 4294967295, got 4294967296"},
		},
		{
			id: "cli-cb-timeout-zero", catalogue: "FEAT-CLI-15",
			catches: "accepts -cb-timeout 0 instead of exit 1",
			args: func(cc *CaseContext) []string {
				return append(baseFlags(), "-cb-timeout=0")
			},
			wantExit: 1,
			contains: []string{"-cb-timeout must be greater than 0, got 0s", "Usage of spnego-proxy:"},
		},
		{
			id: "cli-cb-timeout-negative", catalogue: "FEAT-CLI-15",
			catches: "accepts negative -cb-timeout instead of exit 1",
			args: func(cc *CaseContext) []string {
				return append(baseFlags(), "-cb-timeout=-1s")
			},
			wantExit: 1,
			contains: []string{"-cb-timeout must be greater than 0, got -1s"},
		},
		{
			id: "cli-missing-required", catalogue: "FEAT-CLI-28",
			catches:  "starts without -proxy or -addr instead of exit 1 with JSON error and usage",
			args:     func(cc *CaseContext) []string { return nil },
			wantExit: 1,
			contains: []string{"-addr and -proxy are required", "Usage of spnego-proxy:"},
		},
		{
			id: "cli-empty-addr", catalogue: "FEAT-CLI-28",
			catches: "accepts an empty -addr",
			args: func(cc *CaseContext) []string {
				return []string{"-proxy", "127.0.0.1:1", "-addr", ""}
			},
			wantExit: 1,
			contains: []string{"-addr and -proxy are required"},
		},
		{
			id: "cli-unknown-flag", catalogue: "FEAT-CLI-27",
			catches:  "unknown flag does not exit 2 with flag error and usage",
			args:     func(cc *CaseContext) []string { return []string{"-no-such-flag"} },
			wantExit: 2,
			contains: []string{"flag provided but not defined: -no-such-flag", "Usage of spnego-proxy:"},
		},
		{
			id: "cli-bad-duration", catalogue: "FEAT-CLI-27",
			catches:  "malformed duration does not exit 2",
			args:     func(cc *CaseContext) []string { return []string{"-dial-timeout", "notaduration"} },
			wantExit: 2,
			contains: []string{`invalid value "notaduration" for flag -dial-timeout`, "Usage of spnego-proxy:"},
		},
		{
			id: "cli-help", catalogue: "FEAT-CLI-26",
			catches:  "help does not exit 0 with usage/version on stderr and empty stdout",
			args:     func(cc *CaseContext) []string { return []string{"-h"} },
			wantExit: 0,
			contains: []string{"spnego-proxy version", "Usage of spnego-proxy:"},
			helpFlags: []helpFlagCheck{
				{name: "addr", kind: "string", value: "127.0.0.1:8080"},
				{name: "proxy", kind: "present"},
			},
			stdoutEmpty: true,
		},
		{
			id: "cli-help-long", catalogue: "FEAT-CLI-26",
			catches:     "-help does not exit 0 with usage",
			args:        func(cc *CaseContext) []string { return []string{"-help"} },
			wantExit:    0,
			contains:    []string{"Usage of spnego-proxy:"},
			stdoutEmpty: true,
		},
		{
			id: "cli-version", catalogue: "FEAT-CLI-25",
			catches:  "-version does not print version to stdout and exit 0 before required flags",
			args:     func(cc *CaseContext) []string { return []string{"-version"} },
			wantExit: 0,
			check: func(cc *CaseContext, code int, out, errText string) error {
				if !strings.HasPrefix(out, "spnego-proxy version ") || !strings.HasSuffix(out, "\n") {
					return fmt.Errorf("stdout: want `spnego-proxy version ...\\n`, got %q", out)
				}
				if errText != "" {
					return fmt.Errorf("stderr: want empty, got %q", errText)
				}
				return nil
			},
		},
		{
			id: "cli-version-flag-value", catalogue: "FEAT-CLI-31",
			catches:  "-version output format changed or exits non-zero",
			args:     func(cc *CaseContext) []string { return []string{"-version"} },
			wantExit: 0,
			check: func(cc *CaseContext, code int, out, errText string) error {
				if !strings.HasPrefix(out, "spnego-proxy version ") || strings.TrimSpace(out) == "spnego-proxy version (devel)" && false {
					return fmt.Errorf("unexpected version line %q", out)
				}
				return nil
			},
		},
		{
			id: "cli-addr-default", catalogue: "FEAT-CLI-1",
			catches:  "-addr default or help output changed",
			args:     func(cc *CaseContext) []string { return []string{"-h"} },
			wantExit: 0,
			helpFlags: []helpFlagCheck{
				{name: "addr", kind: "string", value: "127.0.0.1:8080"},
			},
		},
		{
			id: "cli-proxy-required", catalogue: "FEAT-CLI-2",
			catches:  "-proxy is not required",
			args:     func(cc *CaseContext) []string { return []string{"-addr", "127.0.0.1:0"} },
			wantExit: 1,
			contains: []string{"-addr and -proxy are required"},
		},
		{
			id: "cli-dial-timeout-default", catalogue: "FEAT-CLI-5",
			catches:  "-dial-timeout default 30s or invalid syntax handling changed",
			args:     func(cc *CaseContext) []string { return []string{"-h"} },
			wantExit: 0,
			helpFlags: []helpFlagCheck{
				{name: "dial-timeout", kind: "duration", duration: 30 * time.Second},
			},
		},
		{
			id: "cli-read-timeout-default", catalogue: "FEAT-CLI-6",
			catches:  "-read-timeout default or syntax handling changed",
			args:     func(cc *CaseContext) []string { return []string{"-h"} },
			wantExit: 0,
			helpFlags: []helpFlagCheck{
				{name: "read-timeout", kind: "duration", duration: 30 * time.Second},
			},
		},
		{
			id: "cli-drain-timeout-default", catalogue: "FEAT-CLI-7",
			catches:  "-drain-timeout default or syntax handling changed",
			args:     func(cc *CaseContext) []string { return []string{"-h"} },
			wantExit: 0,
			helpFlags: []helpFlagCheck{
				{name: "drain-timeout", kind: "duration", duration: 30 * time.Second},
			},
		},
		{
			id: "cli-keepalive-default", catalogue: "FEAT-CLI-8",
			catches:  "-keepalive default or syntax handling changed",
			args:     func(cc *CaseContext) []string { return []string{"-h"} },
			wantExit: 0,
			helpFlags: []helpFlagCheck{
				{name: "keepalive", kind: "duration", duration: 30 * time.Second},
			},
		},
		{
			id: "cli-idle-timeout-default", catalogue: "FEAT-CLI-9",
			catches:  "-idle-timeout default 5m or syntax handling changed",
			args:     func(cc *CaseContext) []string { return []string{"-h"} },
			wantExit: 0,
			helpFlags: []helpFlagCheck{
				{name: "idle-timeout", kind: "duration", duration: 5 * time.Minute},
			},
		},
		{
			id: "cli-max-conns-default", catalogue: "FEAT-CLI-10",
			catches:  "-max-conns default 512 or syntax handling changed",
			args:     func(cc *CaseContext) []string { return []string{"-h"} },
			wantExit: 0,
			helpFlags: []helpFlagCheck{
				{name: "max-conns", kind: "int", integer: 512},
			},
		},
		{
			id: "cli-connect-ports-default", catalogue: "FEAT-CLI-11",
			catches:  "-connect-ports default 443 changed",
			args:     func(cc *CaseContext) []string { return []string{"-h"} },
			wantExit: 0,
			helpFlags: []helpFlagCheck{
				{name: "connect-ports", kind: "string", value: "443"},
			},
		},
		{
			id: "d4-2-connect-ports-empty", catalogue: "STD-D4.2",
			catches: "starts with empty -connect-ports instead of exit 1",
			args: func(cc *CaseContext) []string {
				return append(loginFlags(cc), "-connect-ports", "")
			},
			wantExit: 1,
			timeout:  5 * time.Second,
		},
		{
			id: "cli-connect-ports-no-port", catalogue: "FEAT-CLI-11",
			catches: "starts with a -connect-ports list that has no port instead of exit 1",
			args: func(cc *CaseContext) []string {
				return append(loginFlags(cc), "-connect-ports", ",")
			},
			wantExit: 1,
			timeout:  5 * time.Second,
		},
		{
			id: "cli-connect-ports-whitespace", catalogue: "FEAT-CLI-11",
			catches: "counts white space between separators as a port",
			args: func(cc *CaseContext) []string {
				return append(loginFlags(cc), "-connect-ports", " , ")
			},
			wantExit: 1,
			timeout:  5 * time.Second,
		},
		{
			id: "cli-allowed-ips-invalid", catalogue: "FEAT-CLI-12",
			catches: "invalid -allowed-ips does not log invalid -allowed-ips and exit 1",
			args: func(cc *CaseContext) []string {
				return append(loginFlags(cc), "-allowed-ips", "not-an-ip")
			},
			wantExit: 1,
			contains: []string{"invalid -allowed-ips"},
			check: func(cc *CaseContext, code int, out, errText string) error {
				if !strings.Contains(errText, "invalid -allowed-ips") {
					return fmt.Errorf("stderr missing invalid -allowed-ips: %q", errText)
				}
				return nil
			},
		},
		{
			id: "cli-forwarded-bad-bool", catalogue: "FEAT-CLI-16",
			catches:  "invalid boolean for -forwarded does not exit 2",
			args:     func(cc *CaseContext) []string { return []string{"-forwarded=maybe"} },
			wantExit: 2,
			contains: []string{`invalid boolean value "maybe" for -forwarded`},
		},
		{
			id: "cli-xff-bad-bool", catalogue: "FEAT-CLI-17",
			catches:  "invalid boolean for -x-forwarded-for does not exit 2",
			args:     func(cc *CaseContext) []string { return []string{"-x-forwarded-for=maybe"} },
			wantExit: 2,
			contains: []string{`invalid boolean value "maybe" for -x-forwarded-for`},
		},
		{
			id: "cli-upstream-tls-bad-bool", catalogue: "FEAT-CLI-18",
			catches:  "invalid boolean for -upstream-tls does not exit 2",
			args:     func(cc *CaseContext) []string { return []string{"-upstream-tls=maybe"} },
			wantExit: 2,
			contains: []string{`invalid boolean value "maybe" for -upstream-tls`},
		},
		{
			id: "cli-upstream-ca-missing", catalogue: "FEAT-CLI-19",
			catches: "unreadable -upstream-ca does not log failed to build upstream TLS config and exit 1",
			args: func(cc *CaseContext) []string {
				return append(loginFlags(cc), "-upstream-ca", "/nonexistent/ca.pem")
			},
			wantExit: 1,
			contains: []string{"failed to build upstream TLS config"},
		},
		{
			id: "cli-upstream-insecure-bad-bool", catalogue: "FEAT-CLI-20",
			catches:  "invalid boolean for -upstream-tls-insecure does not exit 2",
			args:     func(cc *CaseContext) []string { return []string{"-upstream-tls-insecure=maybe"} },
			wantExit: 2,
			contains: []string{`invalid boolean value "maybe" for -upstream-tls-insecure`},
		},
		{
			id: "cli-config-realm-required", catalogue: "FEAT-CLI-21",
			catches: "-user without -config/-realm does not fail startup",
			args: func(cc *CaseContext) []string {
				return []string{"-addr", "127.0.0.1:0", "-proxy", "127.0.0.1:1", "-user", cc.KDC.User}
			},
			wantExit: 1,
			contains: []string{"-config and -realm are required"},
		},
		{
			id: "cli-user-required-linux", catalogue: "FEAT-CLI-22",
			catches: "Linux start without -user does not fail with native GSS-API error",
			args: func(cc *CaseContext) []string {
				return []string{"-addr", "127.0.0.1:0", "-proxy", "127.0.0.1:1"}
			},
			wantExit: 1,
			contains: []string{"native GSS-API is only available on macOS"},
		},
		{
			id: "cli-realm-required", catalogue: "FEAT-CLI-23",
			catches: "-user with -config but no -realm does not fail startup",
			args: func(cc *CaseContext) []string {
				return []string{"-addr", "127.0.0.1:0", "-proxy", "127.0.0.1:1", "-user", cc.KDC.User, "-config", cc.KDC.Krb5Conf}
			},
			wantExit: 1,
			contains: []string{"-config and -realm are required"},
		},
		{
			id: "cli-password-file-missing", catalogue: "FEAT-CLI-24",
			catches: "missing -password-file does not fail startup",
			args: func(cc *CaseContext) []string {
				return []string{"-addr", "127.0.0.1:0", "-proxy", "127.0.0.1:1", "-user", cc.KDC.User, "-realm", cc.KDC.Realm, "-config", cc.KDC.Krb5Conf, "-password-file", "/nonexistent/password"}
			},
			wantExit: 1,
			contains: []string{"failed to open password file"},
		},
		{
			id: "cli-config-missing", catalogue: "FEAT-CLI-21",
			catches: "missing -config file does not exit 1",
			args: func(cc *CaseContext) []string {
				return []string{"-addr", "127.0.0.1:0", "-proxy", "127.0.0.1:1", "-user", cc.KDC.User, "-realm", cc.KDC.Realm, "-config", "/nonexistent/krb5.conf", "-password-file", cc.KDC.PasswordFile}
			},
			wantExit: 1,
			contains: []string{"failed to load kerberos config"},
		},
		{
			id: "cli-provider-error", catalogue: "FEAT-CLI-30",
			catches: "provider creation failure does not log failed to create token provider and exit 1",
			args: func(cc *CaseContext) []string {
				return []string{"-addr", "127.0.0.1:0", "-proxy", "127.0.0.1:1", "-user", cc.KDC.User}
			},
			wantExit: 1,
			contains: []string{"failed to create token provider", "-config and -realm are required"},
		},
	}
	for _, d := range []struct{ name, catalogue string }{
		{"dial-timeout", "FEAT-CLI-5"},
		{"read-timeout", "FEAT-CLI-6"},
		{"drain-timeout", "FEAT-CLI-7"},
		{"keepalive", "FEAT-CLI-8"},
		{"idle-timeout", "FEAT-CLI-9"},
		{"response-timeout", "FEAT-LIMITS-4"},
		{"password-pause", "FEAT-RULE-31"},
		{"tunnel-setup-timeout", "FEAT-RULE-43"},
	} {
		d := d
		specs = append(specs, cliSpec{
			id: "cli-" + d.name + "-negative", catalogue: d.catalogue,
			catches: "accepts negative -" + d.name + " instead of exit 1",
			args: func(cc *CaseContext) []string {
				return append(loginFlags(cc), "-"+d.name+"=-1s")
			},
			wantExit: 1,
			timeout:  5 * time.Second,
		})
	}
	for _, sp := range specs {
		sp := sp
		registerCoded(CodedCase{
			ID: sp.id, Catalogue: sp.catalogue, Catches: sp.catches, Parallel: true,
			Run: func(ctx context.Context, cc *CaseContext) error {
				runCtx := ctx
				if sp.timeout > 0 {
					var cancel context.CancelFunc
					runCtx, cancel = context.WithTimeout(ctx, sp.timeout)
					defer cancel()
				}
				code, out, errText, err := runBinary(runCtx, cc.Bin, nil, sp.args(cc)...)
				if err != nil {
					return err
				}
				if code != sp.wantExit {
					return fmt.Errorf("exit code: want %d, got %d\nstdout: %s\nstderr: %s", sp.wantExit, code, out, errText)
				}
				for _, want := range sp.contains {
					if !strings.Contains(errText, want) {
						return fmt.Errorf("stderr: want substring %q, got:\n%s", want, errText)
					}
				}
				for _, bad := range sp.notContain {
					if strings.Contains(errText, bad) {
						return fmt.Errorf("stderr: want no %q, got:\n%s", bad, errText)
					}
				}
				if sp.stdoutEmpty && out != "" {
					return fmt.Errorf("stdout: want empty, got %q", out)
				}
				if sp.stderrEmpty && errText != "" {
					return fmt.Errorf("stderr: want empty, got %q", errText)
				}
				if sp.stdout != "" && out != sp.stdout {
					return fmt.Errorf("stdout: want %q, got %q", sp.stdout, out)
				}
				if len(sp.helpFlags) > 0 {
					if err := checkHelpFlags(errText, sp.helpFlags); err != nil {
						return err
					}
				}
				if sp.check != nil {
					if err := sp.check(cc, code, out, errText); err != nil {
						return err
					}
				}
				return nil
			},
		})
	}
	_ = env.Limits{}
}
