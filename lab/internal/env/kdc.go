package env

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// KDC is one disposable MIT Kerberos KDC.
type KDC struct {
	Dir          string
	Realm        string
	User         string
	Password     string
	PasswordFile string
	Krb5Conf     string
	Keytab       string
	SPN          string

	port   int
	cmd    *exec.Cmd
	stderr *os.File
	done   chan struct{}
	wait   error

	mu       sync.Mutex
	stopOnce sync.Once
	stopErr  error
}

// KDCOptions customizes a disposable KDC. Zero values keep the defaults.
type KDCOptions struct {
	Realm          string        // an additional disposable realm for cross-realm cases
	Service        string        // service principal for this realm
	ClockOffset    int           // seconds on the KDC clock only
	Password       string        // user password; empty keeps the default
	TicketLifetime time.Duration // whole seconds; 0 keeps the default max_life
}

// StartKDC starts a disposable KDC in its own temporary directory on a free
// high port. The realm has one user requiring preauthentication and an
// exported keytab for HTTP/localhost.
func StartKDC(ctx context.Context) (*KDC, error) {
	return StartKDCWithOptions(ctx, KDCOptions{})
}

// StartKDCWithOptions starts a disposable KDC with the given settings.
func StartKDCWithOptions(ctx context.Context, opts KDCOptions) (*KDC, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	dir, err := os.MkdirTemp("", "lab-kdc-")
	if err != nil {
		return nil, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(dir)
		}
	}()

	port, err := FreePort()
	if err != nil {
		return nil, err
	}
	started := false
	defer func() {
		if !started {
			releasePort(port)
		}
	}()
	password := opts.Password
	if password == "" {
		password = "correct-horse-1"
	}
	maxLife := "1d 0h 0m 0s"
	ticketLifetime := ""
	if opts.TicketLifetime > 0 {
		secs := int(opts.TicketLifetime / time.Second)
		if secs < 1 {
			return nil, fmt.Errorf("KDC ticket lifetime %s is shorter than one second", opts.TicketLifetime)
		}
		maxLife = fmt.Sprintf("0d 0h 0m %ds", secs)
		ticketLifetime = fmt.Sprintf(" ticket_lifetime = 0d 0h 0m %ds\n", secs)
	}
	k := &KDC{
		Dir:          dir,
		Realm:        "TEST.LOCAL",
		User:         "alice",
		Password:     password,
		PasswordFile: filepath.Join(dir, "password.txt"),
		Krb5Conf:     filepath.Join(dir, "krb5.conf"),
		Keytab:       filepath.Join(dir, "http.keytab"),
		SPN:          "HTTP/localhost",
		port:         port,
		done:         make(chan struct{}),
	}

	if opts.Realm != "" {
		k.Realm = opts.Realm
	}
	if opts.Service != "" {
		k.SPN = opts.Service
	}

	kdcConf := fmt.Sprintf(`[kdcdefaults]
 kdc_listen = 127.0.0.1:%d
 kdc_tcp_listen = 127.0.0.1:%d

[realms]
 %s = {
  database_name = %s
  key_stash_file = %s
  acl_file = %s
  max_life = %s
  max_renewable_life = 7d 0h 0m 0s
  master_key_type = aes256-cts-hmac-sha1-96
  supported_enctypes = aes256-cts-hmac-sha1-96:normal
  kdc_listen = 127.0.0.1:%d
  kdc_tcp_listen = 127.0.0.1:%d
 }

[logging]
 kdc = FILE:%s
 admin_server = FILE:%s
 default = FILE:%s
`, port, port, k.Realm,
		filepath.Join(dir, "krb5kdc"),
		filepath.Join(dir, ".k5."+k.Realm),
		filepath.Join(dir, "kadm5.acl"),
		maxLife,
		port, port,
		filepath.Join(dir, "kdc.log"),
		filepath.Join(dir, "kadmin.log"),
		filepath.Join(dir, "krb5lib.log"))

	krb5Conf := fmt.Sprintf(`[libdefaults]
 default_realm = %s
 dns_lookup_realm = false
 dns_lookup_kdc = false
 udp_preference_limit = 1
 forwardable = true
 renew_lifetime = 7d
%s default_tkt_enctypes = aes256-cts-hmac-sha1-96
 default_tgs_enctypes = aes256-cts-hmac-sha1-96
 permitted_enctypes = aes256-cts-hmac-sha1-96

[realms]
 %s = {
  kdc = 127.0.0.1:%d
 }

[domain_realm]
 .localhost = %s
 localhost = %s
`, k.Realm, ticketLifetime, k.Realm, port, k.Realm, k.Realm)

	// A KDC unpacked into a home directory finds its database module here.
	if modules := os.Getenv("LAB_KDB_MODULE_DIR"); modules != "" {
		kdcConf += fmt.Sprintf("\n[dbmodules]\n db_module_dir = %s\n", modules)
	}

	kdcConfPath := filepath.Join(dir, "kdc.conf")
	if err := os.WriteFile(kdcConfPath, []byte(kdcConf), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(k.Krb5Conf, []byte(krb5Conf), 0o600); err != nil {
		return nil, err
	}
	for _, name := range []string{"kadm5.acl", "kdc.log"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(k.PasswordFile, []byte(k.Password), 0o600); err != nil {
		return nil, err
	}

	env := k.env(kdcConfPath)
	run := func(name string, args ...string) error {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	master := fmt.Sprintf("master-%d-%d", os.Getpid(), time.Now().UnixNano())
	if err := run("kdb5_util", "create", "-s", "-r", k.Realm, "-P", master); err != nil {
		return nil, err
	}
	if err := run("kadmin.local", "-r", k.Realm, "-q", fmt.Sprintf("addprinc -pw %s %s", kadminQuote(k.Password), k.User)); err != nil {
		return nil, err
	}
	if err := run("kadmin.local", "-r", k.Realm, "-q", "modprinc +requires_preauth "+k.User); err != nil {
		return nil, err
	}
	if err := run("kadmin.local", "-r", k.Realm, "-q", "addprinc -randkey "+k.SPN); err != nil {
		return nil, err
	}
	if err := run("kadmin.local", "-r", k.Realm, "-q", fmt.Sprintf("ktadd -norandkey -k %s %s", k.Keytab, k.SPN)); err != nil {
		return nil, err
	}
	if err := os.Chmod(k.Keytab, 0o600); err != nil {
		return nil, err
	}

	stderrPath := filepath.Join(dir, "kdc.stderr")
	stderr, err := os.OpenFile(stderrPath, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	k.stderr = stderr
	args := []string{"-n", "-P", filepath.Join(dir, "kdc.pid")}
	if opts.ClockOffset != 0 {
		args = append(args, "-T", fmt.Sprint(opts.ClockOffset))
	}
	cmd := exec.Command("krb5kdc", args...)
	cmd.Env = env
	cmd.Stdout = stderr
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		_ = stderr.Close()
		return nil, err
	}
	started = true // Stop owns the reservation from here.
	k.cmd = cmd
	go func() {
		k.wait = cmd.Wait()
		_ = stderr.Close()
		close(k.done)
	}()

	if err := k.waitReady(ctx); err != nil {
		_ = k.Stop()
		return nil, err
	}
	cleanup = false
	go func() {
		select {
		case <-ctx.Done():
			_ = k.Stop()
		case <-k.done:
		}
	}()
	return k, nil
}

func (k *KDC) env(kdcConf string) []string {
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "KRB5_CONFIG", "KRB5_KDC_PROFILE", "KRB5CCNAME", "KRB5_KTNAME", "KRB5RCACHETYPE":
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"KRB5_CONFIG="+k.Krb5Conf,
		"KRB5_KDC_PROFILE="+kdcConf,
		"KRB5CCNAME=FILE:"+filepath.Join(k.Dir, "ccache"),
		"KRB5_KTNAME="+k.Keytab,
	)
	return env
}

func (k *KDC) waitReady(ctx context.Context) error {
	deadline := time.Now().Add(10 * time.Second)
	addr := fmt.Sprintf("127.0.0.1:%d", k.port)
	for time.Now().Before(deadline) {
		select {
		case <-k.done:
			return fmt.Errorf("krb5kdc exited during startup: %v", k.wait)
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	if data, err := os.ReadFile(filepath.Join(k.Dir, "kdc.stderr")); err == nil && len(data) > 0 {
		return fmt.Errorf("KDC did not become ready: %s", strings.TrimSpace(string(data)))
	}
	return errors.New("KDC did not become ready")
}

func (k *KDC) count(kind string) (int, error) {
	select {
	case <-k.done:
		// Log remains readable while stopped, so keep counting.
	default:
	}
	f, err := os.Open(filepath.Join(k.Dir, "kdc.log"))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if strings.Contains(sc.Text(), kind) {
			n++
		}
	}
	if err := sc.Err(); err != nil && !errors.Is(err, io.EOF) {
		return n, err
	}
	return n, nil
}

// ASReqs counts AS_REQ lines seen in the KDC log so far.
func (k *KDC) ASReqs() (int, error) { return k.count("AS_REQ") }

// LogTail returns the last n lines of the KDC log, to explain a wrong count.
func (k *KDC) LogTail(n int) string {
	data, err := os.ReadFile(filepath.Join(k.Dir, "kdc.log"))
	if err != nil {
		return err.Error()
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], " | ")
}

// TGSReqs counts TGS_REQ lines seen in the KDC log so far.
func (k *KDC) TGSReqs() (int, error) { return k.count("TGS_REQ") }

// SetPassword changes the user's password in the running KDC. It does not
// modify PasswordFile.
func (k *KDC) SetPassword(p string) error {
	select {
	case <-k.done:
		return errors.New("KDC is not running")
	default:
	}
	cmd := exec.Command("kadmin.local", "-r", k.Realm, "-q",
		fmt.Sprintf("cpw -pw %s %s", kadminQuote(p), k.User))
	cmd.Env = k.env(filepath.Join(k.Dir, "kdc.conf"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("kadmin cpw: %w: %s", err, strings.TrimSpace(string(out)))
	}
	k.mu.Lock()
	k.Password = p
	k.mu.Unlock()
	return nil
}

func kadminQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\"'\\") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		if r == '"' || r == '\\' {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	b.WriteByte('"')
	return b.String()
}

// Stop kills the KDC process and removes its temporary directory. It is
// idempotent.
func (k *KDC) Stop() error {
	k.stopOnce.Do(func() {
		if k.cmd != nil && k.cmd.Process != nil {
			_ = k.cmd.Process.Kill()
		}
		if k.done != nil {
			select {
			case <-k.done:
				releasePort(k.port)
			case <-time.After(3 * time.Second):
				if k.cmd != nil && k.cmd.Process != nil {
					_ = k.cmd.Process.Kill()
				}
			}
		}
		if k.stderr != nil {
			_ = k.stderr.Close()
		}
		if k.Dir != "" {
			if err := os.RemoveAll(k.Dir); err != nil {
				k.stopErr = err
			}
		}
	})
	return k.stopErr
}
