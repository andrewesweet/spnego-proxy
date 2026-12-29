//go:build darwin

package proxy

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// runGSSIntegrationSubprocess runs each fixture in a fresh process. Apple's
// Heimdal caches Kerberos contexts per OS thread, including configuration paths.
// Changing KRB5_CONFIG between tests cannot update those cached paths, and Go
// can reuse the same OS thread for different tests and proxy goroutines.
// It returns true in the parent after the child has completed the test.
func runGSSIntegrationSubprocess(t *testing.T) bool {
	t.Helper()
	const childEnv = "SPNEGO_GSS_TEST_CHILD"
	if os.Getenv(childEnv) == t.Name() {
		return false
	}
	args := append(append([]string{}, os.Args[1:]...),
		"-test.run=^"+regexp.QuoteMeta(t.Name())+"$", "-test.count=1")
	cmd := exec.Command(os.Args[0], args...) //nolint:gosec // G204: re-execute this test binary
	cmd.Env = append(os.Environ(), childEnv+"="+t.Name())
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("GSS integration subprocess: %v", err)
	}
	return true
}

const (
	ephemeralKDCRealm     = "TEST.SPNEGO"
	ephemeralKDCUser      = "testuser"
	ephemeralKDCPassword  = "testpass123"
	ephemeralKDCService   = "HTTP/localhost"
	ephemeralKDCMasterKey = "masterkey"
)

type EphemeralKDC struct {
	Realm      string
	KDCPort    int
	KRB5Conf   string
	CCachePath string

	kdcCmd *exec.Cmd
	closed bool
}

func NewEphemeralKDC(t *testing.T) *EphemeralKDC {
	t.Helper()

	krb5Prefix := findKrb5Prefix(t)
	binDir := filepath.Join(krb5Prefix, "bin")
	sbinDir := filepath.Join(krb5Prefix, "sbin")
	kdb5Util := filepath.Join(sbinDir, "kdb5_util")
	kadminLocal := filepath.Join(sbinDir, "kadmin.local")
	krb5kdcBin := filepath.Join(sbinDir, "krb5kdc")
	kinitBin := filepath.Join(binDir, "kinit")

	for _, bin := range []string{kdb5Util, kadminLocal, krb5kdcBin, kinitBin} {
		if _, err := os.Stat(bin); err != nil {
			t.Skipf("required binary not found: %s (install with: brew install krb5)", bin)
		}
	}

	tmpDir := t.TempDir()
	port := findFreePort(t)

	kdc := &EphemeralKDC{
		Realm:   ephemeralKDCRealm,
		KDCPort: port,
	}

	// The [realms] kdc entry must stay in bare host:port form: MIT krb5
	// (Homebrew, and every CI Linux image) parses a `tcp/` transport
	// prefix as part of the hostname and fails DNS resolution, making
	// kinit report "Cannot contact any KDC". The udp_preference_limit of
	// 1 already forces clients onto the KDC's TCP listener.
	kdcConfPath := filepath.Join(tmpDir, "kdc.conf")
	kdc.KRB5Conf = filepath.Join(tmpDir, "krb5.conf")
	aclPath := filepath.Join(tmpDir, "kadm5.acl")

	mustWriteFile(t, kdcConfPath, fmt.Sprintf(`[kdcdefaults]
    kdc_listen = %d
    kdc_tcp_listen = %d

[realms]
    %s = {
        database_name = %s/principal
        key_stash_file = %s/.k5.%s
        acl_file = %s/kadm5.acl
        max_life = 1h
        max_renewable_life = 7d
    }
`, port, port, ephemeralKDCRealm, tmpDir, tmpDir, ephemeralKDCRealm, tmpDir))

	mustWriteFile(t, kdc.KRB5Conf, fmt.Sprintf(`[libdefaults]
    default_realm = %s
    dns_lookup_realm = false
    dns_lookup_kdc = false
    udp_preference_limit = 1
    default_tgs_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96
    default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96
    permitted_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96

[realms]
    %s = {
        kdc = 127.0.0.1:%d
        admin_server = 127.0.0.1:%d
    }

[domain_realm]
    localhost = %s
    .localhost = %s
`, ephemeralKDCRealm, ephemeralKDCRealm, port, port, ephemeralKDCRealm, ephemeralKDCRealm))

	mustWriteFile(t, aclPath, "*/admin@"+ephemeralKDCRealm+" *\n")

	kdcEnv := append(os.Environ(),
		"KRB5_CONFIG="+kdc.KRB5Conf,
		"KRB5_KDC_PROFILE="+kdcConfPath,
	)

	mustRunCmd(t, kdb5Util, kdcEnv, "create", "-s", "-r", ephemeralKDCRealm, "-P", ephemeralKDCMasterKey)

	mustRunCmd(t, kadminLocal, kdcEnv, "-r", ephemeralKDCRealm, "-q",
		fmt.Sprintf("addprinc -pw %s %s@%s", ephemeralKDCPassword, ephemeralKDCUser, ephemeralKDCRealm))
	mustRunCmd(t, kadminLocal, kdcEnv, "-r", ephemeralKDCRealm, "-q",
		fmt.Sprintf("addprinc -randkey %s@%s", ephemeralKDCService, ephemeralKDCRealm))

	// -n keeps krb5kdc in the foreground.
	kdcLogPath := filepath.Join(tmpDir, "krb5kdc.log")
	kdcLogFile, err := os.Create(kdcLogPath) //nolint:gosec // G304: path built from t.TempDir()
	if err != nil {
		t.Fatalf("create KDC log file: %v", err)
	}
	kdc.kdcCmd = exec.Command(krb5kdcBin, "-n") //nolint:gosec // G204: binary path from Homebrew krb5
	kdc.kdcCmd.Env = kdcEnv
	kdc.kdcCmd.Stdout = kdcLogFile
	kdc.kdcCmd.Stderr = kdcLogFile
	if err := kdc.kdcCmd.Start(); err != nil {
		t.Fatalf("start krb5kdc: %v", err)
	}
	t.Logf("krb5kdc started (pid %d, port %d)", kdc.kdcCmd.Process.Pid, port)

	t.Cleanup(func() {
		kdc.Close()
		_ = kdcLogFile.Close()
		if logData, err := os.ReadFile(kdcLogPath); err == nil && len(logData) > 0 { //nolint:gosec // G304: path built from t.TempDir()
			t.Logf("krb5kdc log:\n%s", logData)
		}
	})

	time.Sleep(200 * time.Millisecond)
	if kdc.kdcCmd.ProcessState != nil {
		t.Fatalf("krb5kdc exited prematurely")
	}

	waitForPort(t, port, 5*time.Second)
	t.Logf("krb5kdc is listening on port %d", port)

	kdc.CCachePath = filepath.Join(tmpDir, "ccache")
	kinitCmd := exec.Command(kinitBin, ephemeralKDCUser+"@"+ephemeralKDCRealm) //nolint:gosec // G204: binary path from Homebrew krb5
	kinitCmd.Env = append(os.Environ(),
		"KRB5_CONFIG="+kdc.KRB5Conf,
		"KRB5CCNAME=FILE:"+kdc.CCachePath,
	)
	kinitCmd.Stdin = strings.NewReader(ephemeralKDCPassword + "\n")
	kinitOut, err := kinitCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("kinit failed: %v\noutput: %s", err, kinitOut)
	}

	// Apple Heimdal's GSS-API reads the FILE: cache MIT kinit writes; klist confirms it is complete.
	klistBin := filepath.Join(binDir, "klist")
	klistCmd := exec.Command(klistBin) //nolint:gosec // G204: binary path from Homebrew krb5
	klistCmd.Env = append(os.Environ(),
		"KRB5_CONFIG="+kdc.KRB5Conf,
		"KRB5CCNAME=FILE:"+kdc.CCachePath,
	)
	klistOut, err := klistCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("klist failed after kinit: %v\noutput: %s", err, klistOut)
	}
	t.Logf("credential cache populated:\n%s", klistOut)

	return kdc
}

func (k *EphemeralKDC) SetEnv(t *testing.T) {
	t.Helper()
	t.Setenv("KRB5_CONFIG", k.KRB5Conf)
	t.Setenv("KRB5CCNAME", "FILE:"+k.CCachePath)
}

func (k *EphemeralKDC) Close() {
	if k.closed {
		return
	}
	k.closed = true
	if k.kdcCmd != nil && k.kdcCmd.Process != nil {
		_ = k.kdcCmd.Process.Kill()
		_ = k.kdcCmd.Wait()
	}
}

func findKrb5Prefix(t *testing.T) string {
	t.Helper()

	if out, err := exec.Command("brew", "--prefix", "krb5").Output(); err == nil {
		prefix := strings.TrimSpace(string(out))
		if _, err := os.Stat(filepath.Join(prefix, "sbin", "krb5kdc")); err == nil {
			return prefix
		}
	}

	for _, prefix := range []string{
		"/opt/homebrew/opt/krb5", // Apple Silicon
		"/usr/local/opt/krb5",    // Intel
	} {
		if _, err := os.Stat(filepath.Join(prefix, "sbin", "krb5kdc")); err == nil {
			return prefix
		}
	}

	t.Skip("MIT krb5 not found (install with: brew install krb5)")
	return ""
}

func findFreePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("find free port: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

func waitForPort(t *testing.T, port int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	addr := "127.0.0.1:" + strconv.Itoa(port)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("port %d did not become ready within %v", port, timeout)
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func mustRunCmd(t *testing.T, name string, env []string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...) //nolint:gosec // G204: test helper launching MIT krb5 utilities
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s failed: %v\noutput: %s", filepath.Base(name), strings.Join(args, " "), err, out)
	}
	if testing.Verbose() {
		t.Logf("%s: %s", filepath.Base(name), strings.TrimSpace(string(out)))
	}
}
