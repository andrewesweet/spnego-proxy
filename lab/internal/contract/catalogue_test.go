package contract

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func loadGoTestNames(t *testing.T) map[string]bool {
	t.Helper()
	root, err := RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	fn := regexp.MustCompile(`(?m)^func\s+(Test[A-Za-z0-9_]*|Fuzz[A-Za-z0-9_]*)\s*\(`)
	names := map[string]bool{}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "node_modules", "target":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		for _, m := range fn.FindAllStringSubmatch(string(data), -1) {
			names[m[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return names
}

func loadCLIFlags(t *testing.T) []string {
	t.Helper()
	root, err := RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "cli.go"))
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`fs\.(?:String|Bool|Duration|Int|Int64)Var\(&[^,]+,\s*"([^"]+)"`)
	var flags []string
	seen := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(string(data), -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			flags = append(flags, m[1])
		}
	}
	if len(flags) == 0 {
		t.Fatal("could not find any flags in cli.go")
	}
	return flags
}

// TestCatalogueRules ports docs/research/port-comparison/check_catalogue.py
// and adds the lab contract rules (gate, split suffixes, language-neutral
// wording, case metadata).
func TestCatalogueRules(t *testing.T) {
	dir, err := ContractDir()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "catalogue.json"))
	if err != nil {
		t.Fatal(err)
	}
	var raw []map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("catalogue is empty")
	}
	var entries []Entry
	if err := json.Unmarshal(data, &entries); err != nil {
		t.Fatalf("invalid entry schema: %v", err)
	}
	tests := loadGoTestNames(t)
	flags := loadCLIFlags(t)

	areas := map[string]bool{
		"CLI": true, "LOG": true, "AUTH": true, "BREAKER": true, "NOPROXY": true,
		"TUNNEL": true, "SHUTDOWN": true, "KEEPALIVE": true, "ALLOWLIST": true,
		"TLS": true, "ERRORS": true, "FORWARDED": true, "LIMITS": true, "RULE": true,
	}
	levels := map[string]bool{"MUST": true, "SHOULD": true, "MAY": true, "CONTRACT": true}
	priorities := map[string]bool{"P0": true, "P1": true, "P2": true}
	formals := map[string]bool{"m1": true, "m2": true, "m3": true, "m4": true, "m5": true, "m6": true}
	gates := map[string]bool{"wire": true, "native": true, "open": true}
	stdID := regexp.MustCompile(`^STD-[A-Z][0-9]+(?:\.[0-9]+|\.(?:wire|native|open))?$`)
	featID := regexp.MustCompile(`^FEAT-([A-Z]+)-[0-9]+(?:\.(?:wire|native|open))?$`)
	required := []string{"id", "gate", "kind", "source", "level", "statement", "stimulus", "expect", "go_tests", "formal", "blackbox", "needs_kdc", "priority", "go_deviates"}
	banned := []string{
		"GetToken", "appendHeaderValue", "sameHost", "connectionWillClose", "resp.Close", "req.Close",
		"readRequest", "relayDirect", "normalizeSPN", "isPasswordRejection", "generateObfuscatedID",
		"ReadRequest", "ReadResponse", "WriteProxy", "sanitizeHopByHop", "validateResponse",
		"goroutine", "FuzzReadThroughInterim", "inner provider",
	}

	var errs []string
	addErr := func(format string, args ...any) {
		errs = append(errs, strings.TrimSpace(fmt.Sprintf(format, args...)))
	}
	seen := map[string]bool{}
	mentioned := make([]string, len(entries))
	for idx, e := range entries {
		where := e.ID
		if where == "" {
			where = fmt.Sprintf("entry[%d]", idx)
			addErr("%s: missing/invalid id", where)
		}
		// Raw required-field check (catches explicit null too? null is still
		// present; the original script checks key presence).
		for _, key := range required {
			if _, ok := raw[idx][key]; !ok {
				addErr("%s: missing field %s", where, key)
			}
		}
		if seen[e.ID] {
			addErr("%s: duplicate id", where)
		}
		seen[e.ID] = true
		for _, s := range []string{e.Source, e.Statement, e.Stimulus, e.Expect, e.ID} {
			if strings.TrimSpace(s) == "" {
				addErr("%s: required string field is empty", where)
			}
		}
		if !gates[e.Gate] {
			addErr("%s: gate must be wire, native or open, got %q", where, e.Gate)
		}
		switch e.Kind {
		case "standard":
			if !stdID.MatchString(e.ID) {
				addErr("%s: bad standard id", where)
			}
		case "feature":
			m := featID.FindStringSubmatch(e.ID)
			if m == nil {
				addErr("%s: bad feature id", where)
			} else if !areas[m[1]] {
				addErr("%s: unknown feature area %s", where, m[1])
			}
		default:
			addErr("%s: kind must be standard or feature, got %q", where, e.Kind)
		}
		if !levels[e.Level] {
			addErr("%s: bad level %q", where, e.Level)
		}
		if !priorities[e.Priority] {
			addErr("%s: bad priority %q", where, e.Priority)
		}
		if e.Formal != nil && !formals[*e.Formal] {
			addErr("%s: bad formal %q", where, *e.Formal)
		}
		if e.GoDeviates != nil && strings.TrimSpace(*e.GoDeviates) == "" {
			addErr("%s: go_deviates must be null or non-empty", where)
		}
		if e.WhyNot != nil && strings.TrimSpace(*e.WhyNot) == "" {
			addErr("%s: why_not must be null or non-empty", where)
		}
		if e.Gate == "native" && !e.Blackbox && (e.WhyNot == nil || strings.TrimSpace(*e.WhyNot) == "") {
			addErr("%s: blackbox=false requires why_not", where)
		}
		if e.Blackbox && e.WhyNot != nil {
			addErr("%s: blackbox=true must not have why_not", where)
		}
		if e.Gate == "native" && !e.Blackbox && (e.WhyNot == nil) {
			addErr("%s: native gate needs why_not", where)
		}
		if !e.Blackbox && e.Gate != "native" && e.Gate != "open" {
			addErr("%s: blackbox=false must have gate native or open", where)
		}
		for _, name := range e.GoTests {
			if !tests[name] {
				addErr("%s: named Go test does not exist: %s", where, name)
			}
		}
		blob := e.Statement + "\n" + e.Stimulus + "\n" + e.Expect
		for _, bad := range banned {
			if strings.Contains(blob, bad) {
				addErr("%s: statement/stimulus/expect contain Go-internal wording %q", where, bad)
			}
		}
		mentioned[idx] = strings.Join([]string{e.Statement, e.Stimulus, e.Expect, e.Source, strVal(e.GoDeviates)}, "\n")
	}
	for _, flag := range flags {
		re := regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])-` + regexp.QuoteMeta(flag) + `(?:[^A-Za-z0-9_-]|$)`)
		found := false
		for _, blob := range mentioned {
			if re.MatchString(blob) {
				found = true
				break
			}
		}
		if !found {
			addErr("CLI flag -%s is not mentioned by any entry", flag)
		}
	}

	// Cases: catalogue references exist, ids unique, P0 cases note what they catch.
	casesDir := filepath.Join(dir, "cases")
	cases, err := LoadCaseFiles(casesDir)
	if err != nil {
		t.Fatal(err)
	}
	caseIDs := map[string]bool{}
	for _, c := range cases {
		if caseIDs[c.ID] {
			addErr("case %s: duplicate id", c.ID)
		}
		caseIDs[c.ID] = true
		var entry *Entry
		for i := range entries {
			if entries[i].ID == c.Catalogue {
				entry = &entries[i]
				break
			}
		}
		if entry == nil {
			addErr("case %s: unknown catalogue id %s", c.ID, c.Catalogue)
		} else if entry.Priority == "P0" && strings.TrimSpace(c.Catches) == "" {
			addErr("case %s: P0 case must note which misbehaviour it catches in catches", c.ID)
		}
	}
	// Coded cases: catalogue references exist and P0 ones note catches.
	for _, c := range CodedCases {
		var entry *Entry
		for i := range entries {
			if entries[i].ID == c.Catalogue {
				entry = &entries[i]
				break
			}
		}
		if entry == nil {
			addErr("coded case %s: unknown catalogue id %s", c.ID, c.Catalogue)
			continue
		}
		if entry.Priority == "P0" && strings.TrimSpace(c.Catches) == "" {
			addErr("coded case %s: P0 case must note catches", c.ID)
		}
	}

	if len(errs) > 0 {
		for _, e := range errs {
			t.Errorf("%s", e)
		}
	}
}

func strVal(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
