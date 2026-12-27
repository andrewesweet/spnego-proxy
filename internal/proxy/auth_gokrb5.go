package proxy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/messages"
	"golang.org/x/term"
)

// passwordRejectWarnInterval rate-limits the warning that logins are refused
// after the KDC rejected the configured password. The rejection is terminal
// until the password file changes, so a warning per request would only add log
// noise while the condition persists.
const passwordRejectWarnInterval = 5 * time.Minute

// isPasswordRejection reports whether err is the KDC rejecting the configured
// password, as opposed to a transient failure such as an unreachable KDC.
func isPasswordRejection(err error) bool {
	var problem messages.KRBError
	return errors.As(err, &problem) && problem.ErrorCode == errorcode.KDC_ERR_PREAUTH_FAILED
}

// Gokrb5TokenProvider uses the pure-Go gokrb5 library for SPNEGO token acquisition.
// This is the fallback path used on non-macOS platforms or when -user is specified.
//
// A single request-driven attempt obtains tickets for all waiting clients.
// A usable service ticket remains available throughout a refresh. The client
// used to verify a login holds password strings that Go cannot reliably erase.
type Gokrb5TokenProvider struct {
	// Construction inputs for replacing a missing or near-expiry cached TGT.
	user         string
	realm        string
	cfg          *config.Config
	resolver     *net.Resolver // nil uses Go's default resolver
	spn          string
	passwordFile string
	settings     []func(*client.Settings)

	mu         sync.Mutex
	guard      ticketGuard
	flight     *ticketAttempt
	fileDone   chan struct{} // one file read shared by attempts and the warning timer
	tgt        *heldTicket
	service    *serviceTicket
	generation uint64
	// microsecond numbers the authenticators across ticket replacements.
	microsecond int
	clock       func() time.Time // nil uses the system clock
	// stdinPassword holds the password when it was typed at a terminal
	// (-password-file omitted): there is no file to re-read, so the provider
	// keeps it for the lifetime of the process.
	stdinPassword []byte
	closed        bool

	// passwordRejected records that the KDC rejected the configured password.
	// rejectedFingerprint is a keyed HMAC of the rejected password. A random
	// per-provider key prevents offline guessing from the fingerprint alone;
	// this is a transient change detector, not a stored password verifier.
	passwordRejected    bool
	correctionLogged    bool
	fingerprintKey      [sha256.Size]byte
	rejectedFingerprint [sha256.Size]byte
	rejectWarnTicker    *time.Ticker
	rejectWarnStop      chan struct{}
}

func getPassword(passwordFile string) ([]byte, error) {
	if passwordFile == "" {
		stdin := int(os.Stdin.Fd())
		if !term.IsTerminal(stdin) {
			return nil, errors.New("no password file specified and stdin is not a terminal")
		}
		fmt.Fprint(os.Stderr, "Password: ")
		password, err := term.ReadPassword(stdin)
		if err != nil {
			return nil, fmt.Errorf("failed to read password: %w", err)
		}
		fmt.Fprintln(os.Stderr)
		return password, nil
	}

	return readPasswordFile(passwordFile, time.Time{})
}

func readPasswordFile(passwordFile string, deadline time.Time) ([]byte, error) {
	// Startup may wait for a pipe writer. A later check must also
	// recover if an unattended pipe is replaced by a regular file.
	flags := os.O_RDONLY
	if !deadline.IsZero() {
		flags |= syscall.O_NONBLOCK
	}
	f, err := os.OpenFile(passwordFile, flags, 0) //nolint:gosec // path comes from a CLI flag, not user-controlled input
	if err != nil {
		return nil, fmt.Errorf("failed to open password file: %w", err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("failed to stat password file: %w", err)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return nil, fmt.Errorf("password file %s has insecure permissions %04o; must not be accessible by group or others (e.g. 0600)", passwordFile, mode)
	}

	const maxPasswordFileSize = 4096
	var password []byte
	if !deadline.IsZero() && info.Mode()&os.ModeNamedPipe != 0 {
		password, err = readPasswordPipe(f, deadline, maxPasswordFileSize+1)
	} else {
		password, err = io.ReadAll(io.LimitReader(f, maxPasswordFileSize+1))
	}
	if err != nil {
		clear(password)
		return nil, fmt.Errorf("failed to read password file: %w", err)
	}
	if len(password) > maxPasswordFileSize {
		clear(password)
		return nil, fmt.Errorf("password file %s is larger than %d bytes", passwordFile, maxPasswordFileSize)
	}
	return bytes.TrimRight(password, "\r\n"), nil
}

// Keep the recovery boundary around the library parser alone. Startup
// must fail before asking for a password if the configuration is invalid.
func loadKerberosConfig(path string) (_ *config.Config, err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("invalid Kerberos configuration")
		}
	}()
	return config.Load(path)
}

// NewGokrb5TokenProvider creates a token provider using gokrb5 with password-based auth.
func NewGokrb5TokenProvider(user, realm, cfgFile, passwordFile, proxy, explicitSPN string, debug bool) (*Gokrb5TokenProvider, error) {
	if cfgFile == "" || realm == "" {
		return nil, errors.New("-config and -realm are required when using password-based authentication")
	}

	spnVal := explicitSPN
	if spnVal == "" {
		spnVal = "HTTP/" + extractHost(proxy)
		slog.Info("inferred service principal name", "spn", spnVal)
		slog.Info("if it's not correct use the -spn flag")
	} else {
		spnVal = normalizeSPN(spnVal, '/', '@')
	}

	cfg, err := loadKerberosConfig(cfgFile)
	if err != nil {
		return nil, fmt.Errorf("failed to load kerberos config: %w", err)
	}
	// The parser drops unsupported types without reporting an empty list.
	// Refuse before prompting for a password or starting a login.
	if len(cfg.LibDefaults.DefaultTktEnctypeIDs) == 0 {
		return nil, errors.New("default_tkt_enctypes has no supported encryption types (use space-separated names)")
	}
	if len(cfg.LibDefaults.DefaultTGSEnctypeIDs) == 0 {
		return nil, errors.New("default_tgs_enctypes has no supported encryption types (use space-separated names)")
	}

	// Read the password once at start-up so a missing file, insecure
	// permissions, or a non-terminal stdin fail here rather than on the first
	// request.
	passwd, err := getPassword(passwordFile)
	if err != nil {
		return nil, fmt.Errorf("failed to get password: %w", err)
	}

	settings := []func(*client.Settings){
		client.DisablePAFXFAST(true),
	}
	if debug {
		settings = append(settings, client.Logger(slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)))
	}

	p := &Gokrb5TokenProvider{
		user:         user,
		realm:        realm,
		cfg:          cfg,
		spn:          spnVal,
		passwordFile: passwordFile,
		settings:     settings,
		guard:        ticketGuard{threshold: CBConsecutiveFailures, cooldown: CBTimeout, limit: 4, pause: 17 * time.Minute},
	}
	_, _ = rand.Read(p.fingerprintKey[:]) // Always fills the buffer and returns a nil error (Go 1.24+).
	var start [4]byte
	_, _ = rand.Read(start[:])
	p.microsecond = int(binary.BigEndian.Uint32(start[:]) % microsecondsPerSecond)
	if passwordFile == "" {
		// Nothing to re-read: keep the typed password for future logins.
		p.stdinPassword = passwd
	} else {
		// Zeroing the start-up validation copy narrows the window in which
		// plaintext credentials exist in process memory (CWE-316).
		clear(passwd)
	}
	return p, nil
}

// SetPasswordLimits configures the account guard before serving clients.
func (p *Gokrb5TokenProvider) SetPasswordLimits(limit uint32, pause time.Duration) {
	p.guard.limit, p.guard.pause = limit, pause
}

// GetToken makes a new authenticator, sharing a ticket acquisition if necessary.
func (p *Gokrb5TokenProvider) GetToken() (string, error) {
	g, err := p.grant(context.Background(), nil)
	return g.token, err
}

// tgtRefreshDeadline is when a cached TGT should be replaced: 5/6 through its
// lifetime, the point gokrb5's own session logic treats as needing renewal, so
// the cached client is replaced before its ticket stops being usable.
func tgtRefreshDeadline(part messages.EncKDCRepPart) time.Time {
	lifetime := part.EndTime.Sub(part.AuthTime)
	if part.AuthTime.IsZero() || lifetime <= 0 {
		lifetime = time.Until(part.EndTime)
	}
	return part.EndTime.Add(-lifetime / 6)
}

// passwordFingerprint detects password changes without keeping the password
// or an unkeyed digest that could be tested against a password dictionary.
func (p *Gokrb5TokenProvider) passwordFingerprint(passwd []byte) [sha256.Size]byte {
	mac := hmac.New(sha256.New, p.fingerprintKey[:])
	_, _ = mac.Write(passwd)
	return [sha256.Size]byte(mac.Sum(nil))
}

// rejectPassword records that the KDC rejected the password whose HMAC is
// fingerprint, starts periodic warnings, and stops further logins until the
// effective password changes.
func (p *Gokrb5TokenProvider) rejectPassword(fingerprint [sha256.Size]byte) {
	p.passwordRejected = true
	p.correctionLogged = false
	p.rejectedFingerprint = fingerprint
	p.warnPasswordRejected()
	if p.rejectWarnTicker != nil {
		p.rejectWarnTicker.Reset(passwordRejectWarnInterval)
		return
	}
	p.rejectWarnTicker = time.NewTicker(passwordRejectWarnInterval)
	p.rejectWarnStop = make(chan struct{})
	go p.repeatPasswordRejectionWarnings(p.rejectWarnTicker, p.rejectWarnStop)
}

// warnPasswordRejected logs that logins are refused.
func (p *Gokrb5TokenProvider) warnPasswordRejected() {
	slog.Warn("KDC rejected the configured password; refusing Kerberos logins until the password changes",
		"password_source", p.passwordSource(), "recheck_interval", passwordRejectWarnInterval.String())
}

func (p *Gokrb5TokenProvider) repeatPasswordRejectionWarnings(ticker *time.Ticker, stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			// The file can block. Recheck the mark under the lock once
			// the read has finished, including after Close.
			pass := p.attemptPassword(context.Background())
			p.mu.Lock()
			if !p.closed && p.passwordRejected {
				if len(pass) == 0 || p.passwordFingerprint(pass) == p.rejectedFingerprint {
					p.warnPasswordRejected()
				} else {
					p.logCorrection()
				}
			}
			clear(pass)
			p.mu.Unlock()
		}
	}
}

// A file edit does not erase the mark. The old value may return.
func (p *Gokrb5TokenProvider) logCorrection() {
	if !p.correctionLogged {
		slog.Info("password changed; resuming Kerberos logins", "password_source", p.passwordSource())
		p.correctionLogged = true
	}
}

// passwordSource names where the password comes from, for logs and errors.
func (p *Gokrb5TokenProvider) passwordSource() string {
	if p.passwordFile == "" {
		return "terminal input at start-up"
	}
	return "password file"
}

// Close stops further token acquisition, destroys the cached ticket client, and
// zeroes any password typed at a terminal. It is idempotent and safe for
// concurrent use.
func (p *Gokrb5TokenProvider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	if p.flight != nil {
		p.flight.cancel()
	}
	p.tgt, p.service = nil, nil
	if p.rejectWarnTicker != nil {
		p.rejectWarnTicker.Stop()
		close(p.rejectWarnStop)
		p.rejectWarnTicker = nil
	}
	clear(p.stdinPassword)
	p.stdinPassword = nil
	clear(p.fingerprintKey[:])
	clear(p.rejectedFingerprint[:])
	return nil
}
