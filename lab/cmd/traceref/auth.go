package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andrewesweet/spnego-proxy/lab/internal/krb"
)

// This file keeps the breaker rules of lab/spec/rules/breaker.md in password
// mode. It has a small Kerberos client of its own, for the lab profiles and one
// encryption type.

const limitL = 30 * time.Second

// ticket is a TGT or a service ticket.
type ticket struct {
	der, key   []byte
	start, end time.Time
	renewable  bool

	renewed bool // presented for renewal
	served  bool // the KDC has granted a service ticket for it
	doubted bool // error 31 or 44, and no login since
	early   bool // it is used only until it is old
}

func (t *ticket) usable() bool {
	return t != nil && time.Now().Before(t.end) && !(t.early && t.old())
}

// old reports whether 5/6 of the lifetime have passed.
func (t *ticket) old() bool { return !time.Now().Before(t.end.Add(-t.end.Sub(t.start) / 6)) }

func (t *ticket) due() bool { return !t.usable() || t.old() }

// attempt is one effort to get a service ticket.
type attempt struct {
	refusal refusal
	named   bool
	over    chan struct{}
	ok      bool
	refresh bool
	value   string // of the password, as it was read last
	sent    bool
	mine    int // proofs that count
	due     bool
	mark    int // 1 the KDC has rejected the value, -1 it has accepted it
	ends    time.Time
	silent  bool          // the KDC has given no answer, which ends the attempt but in the variant old-tgt
	nobody  chan struct{} // closed when a request leaves, for the cancellation faults
	left    sync.Once
	why     string // what the refusal of its requests says
}

// auth is the state of BREAKER.
type auth struct {
	emptyService                           bool
	fault, variant, file, user, realm, spn string
	kdcs                                   map[string][]string
	serviceRealm                           string
	skew                                   time.Duration

	goOn bool // the variant old-tgt

	n, m     int
	c, z     time.Duration
	lifetime time.Duration

	mu       sync.Mutex
	now      *attempt
	tgt      *ticket
	service  *ticket
	marked   string
	count    int
	open     time.Time // the breaker is closed from here on
	resume   time.Time // C after the last refresh
	proofs   int
	free     time.Time // when the proofs are forgotten
	last     time.Time // of the last authenticator
	seen     string    // the value of the last proof, for edit-clears
	first    []byte    // the first token, for same-authenticator
	watching bool
	log      *slog.Logger
	warned   bool // the log says that the password is marked
}

var (
	lifeLine = regexp.MustCompile(`(?m)^\s*ticket_lifetime\s*=\s*(\d+)s`)
)

func (a *auth) configure(path string) error {
	a.goOn = a.variant == "old-tgt"
	conf, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := a.profile(string(conf)); err != nil {
		return err
	}
	a.lifetime = 10 * time.Hour
	if l := lifeLine.FindSubmatch(conf); l != nil {
		n, _ := strconv.Atoi(string(l[1]))
		a.lifetime = time.Duration(n) * time.Second
	}
	return nil
}

// profile reads the small subset used in disposable lab configurations.
// In particular, the reference implements only the AES256 type it requests.
func (a *auth) profile(conf string) error {
	a.kdcs = make(map[string][]string)
	domains := make(map[string]string)
	var section, realm string
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch section {
		case "[libdefaults]":
			switch k {
			case "clockskew":
				if a.fault != "ignore-skew" {
					n, _ := strconv.Atoi(v)
					a.skew = time.Duration(n) * time.Second
				}
			case "default_tkt_enctypes", "default_tgs_enctypes":
				if k == "default_tkt_enctypes" && a.fault == "ignore-as-list" || k == "default_tgs_enctypes" && a.fault == "ignore-tgs-list" {
					continue
				}
				if !slices.Contains(strings.Fields(v), "aes256-cts-hmac-sha1-96") {
					if k == "default_tgs_enctypes" && (a.variant == "" || a.variant == "proof-first") {
						a.emptyService = true
						continue
					}
					return errors.New("no supported encryption type in " + k)
				}
			}
		case "[realms]":
			if v == "{" {
				realm = k
			}
			if k == "kdc" && (a.fault != "first-kdc" || len(a.kdcs[realm]) == 0) {
				a.kdcs[realm] = append(a.kdcs[realm], v)
			}
		case "[domain_realm]":
			domains[strings.ToLower(k)] = v
		}
	}
	a.serviceRealm = a.realm
	if a.fault != "ignore-map" {
		_, host, _ := strings.Cut(strings.ToLower(a.spn), "/")
		if domains[host] != "" && a.fault != "suffix-first" {
			a.serviceRealm = domains[host]
		} else {
			for i, ch := range host {
				if ch == '.' && domains[host[i:]] != "" {
					a.serviceRealm = domains[host[i:]]
					break
				}
			}
		}
	}
	if len(a.kdcs[a.realm]) == 0 {
		return errors.New("no kdc in the Kerberos configuration")
	}
	return nil
}

// password reads the value, which is empty if it is missing.
func (a *auth) password() string {
	if a.fault != "fifo-block" && a.fault != "fifo-stop" {
		if info, err := os.Stat(a.file); err != nil || !info.Mode().IsRegular() {
			return ""
		}
	}
	b, _ := os.ReadFile(a.file)
	if a.fault == "line-end" {
		return string(b)
	}
	return strings.TrimRight(string(b), "\r\n")
}

func (a *auth) spent() bool {
	if a.now == nil && a.proofs > 0 && !time.Now().Before(a.free) {
		a.proofs = 0
	}
	m := a.m
	if a.fault == "one-more-proof" {
		m++
	}
	return a.m > 0 && a.proofs >= m && a.fault != "no-proof-limit"
}

func (a *auth) barred(value string) bool {
	return value == "" || value == a.marked
}

// credential is what a request gets: a token, and the ticket that it is from.
type credential struct {
	refusal refusal
	token   []byte
	from    *ticket
	was     bool // the request was in an attempt
	why     string
}

// get serves a request that has arrived (BREAKER-1 and 10). ok is false if it is
// refused or if halt was closed.
func (a *auth) get(halt <-chan struct{}) (c credential, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fault == "background" && !a.watching {
		a.watching = true
		go a.watch()
	}
	inPath := a.fault == "path-refresh" && a.tgt.due() && (a.now != nil || a.mayRefresh())
	if a.service.usable() && !inPath {
		if a.fault != "no-refresh" && a.tgt.due() && a.mayRefresh() {
			a.start(true)
		}
		return credential{token: a.token(), from: a.service}, true
	}
	return a.judge(halt)
}

// mayRefresh reports whether a refresh is allowed now and could replace something.
func (a *auth) mayRefresh() bool {
	return a.now == nil && !time.Now().Before(a.open) && (!time.Now().Before(a.resume) || a.fault == "refresh-each") &&
		(a.fault == "empty-refresh" || a.canLogin() || a.tgt.usable() && a.tgt.renewable && !a.tgt.renewed)
}

func (a *auth) canLogin() bool { return !a.barred(a.password()) && !a.spent() }

// judge is the table of BREAKER-1. The lock is held.
func (a *auth) judge(halt <-chan struct{}) (credential, bool) {
	for {
		if a.now == nil {
			value := a.password()
			switch {
			case !a.tgt.usable() && (value != "" && value == a.marked || a.spent()), time.Now().Before(a.open):
				if a.fault == "count-refusals" {
					a.failed()
				}
				if time.Now().Before(a.open) && (a.tgt.usable() || !a.barred(value)) {
					return credential{refusal: a.refusal(value, false), why: "breaker"}, false
				}
				return credential{refusal: a.refusal(value, false), why: "credential"}, false
			}
			a.start(false)
		}
		at := a.now
		ok, left := a.wait(halt)
		switch {
		case left:
			return credential{}, false
		case ok:
			return credential{token: a.token(), from: a.service, was: true}, true
		case a.fault == "path-refresh" && a.service.usable():
			return credential{token: a.token(), from: a.service, was: true}, true
		case a.fault == "burst-retry" && time.Now().After(a.open):
			continue
		}
		return credential{was: true, why: at.why, refusal: at.refusal}, false
	}
}

// wait joins the running attempt and stays until its end. The lock is held
// before and after.
func (a *auth) wait(halt <-chan struct{}) (ok, left bool) {
	at := a.now
	a.mu.Unlock()
	defer a.mu.Lock()
	select {
	case <-at.over:
		return at.ok, false
	case <-halt:
		if a.fault == "setup-kills" || a.fault == "leave-relogin" {
			at.left.Do(func() { close(at.nobody) })
		}
		return false, true
	}
}

// again serves a CONNECT that has met its first 407 (BREAKER-16).
func (a *auth) again(had credential, halt <-chan struct{}) (credential, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fault == "drop-ticket" {
		a.service = nil
	}
	switch {
	case !a.service.usable():
		if had.was && a.fault != "expiry-again" {
			return credential{}, false
		}
		return a.judge(halt)
	case had.was && a.fault != "refresh-each" && a.fault != "refresh-after-login", a.service != had.from && a.fault != "refresh-replaced", a.fault == "connect-no-refresh":
	case a.now != nil, a.replaceable():
		if a.now == nil {
			a.start(true)
		}
		if _, left := a.wait(halt); left || !a.service.usable() {
			return credential{}, false
		}
	}
	return credential{token: a.token(), from: a.service, was: true}, true
}

// replaceable is case 4 of BREAKER-16, for the ticket that is held.
func (a *auth) replaceable() bool {
	return a.now == nil && !time.Now().Before(a.open) && (!time.Now().Before(a.resume) || a.fault == "refresh-each") &&
		(a.tgt.usable() || a.canLogin()) && a.fault != "no-refresh"
}

// denied notes a 407 to a request that is no CONNECT. Nobody waits for the refresh.
func (a *auth) denied(had credential) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fault != "post-no-refresh" && !had.was && a.service.usable() && a.service == had.from && a.replaceable() {
		a.start(true)
	}
}

// watch is the fault of a proxy that replaces its TGT when nobody asks.
func (a *auth) watch() {
	for {
		time.Sleep(50 * time.Millisecond)
		a.mu.Lock()
		if a.tgt != nil && a.tgt.due() && a.mayRefresh() {
			a.start(true)
		}
		a.mu.Unlock()
	}
}

// start admits an attempt. The lock is held.
func (a *auth) start(refresh bool) {
	a.now = &attempt{over: make(chan struct{}), refresh: refresh, value: a.password(), due: a.tgt.due(),
		ends: time.Now().Add(limitL), nobody: make(chan struct{}), why: "credential"}
	if a.warned && a.now.value != a.marked {
		a.warned = false
		a.log.Info("password changed; resuming Kerberos logins")
	}
	go a.run(a.now)
}

// errors of the KDC that BREAKER-7 names.
const (
	errRejected = 24
	errPreauth  = 25
)

func (a *auth) run(at *attempt) {
	service := a.seek(at)
	a.mu.Lock()
	defer a.mu.Unlock()
	if service != nil && !(a.fault == "old-service" && a.service.usable()) {
		a.service = service
	}
	at.ok = service != nil
	switch {
	case at.ok:
		a.count = 0
	case at.sent && (at.value != "" || a.fault != "missing-void") || a.fault == "count-missing":
		a.failed()
		if a.fault == "count-twice" && at.silent {
			a.failed()
		}
	}
	switch {
	case at.mark > 0 && a.fault != "forget-rejection":
		a.marked, a.warned = at.value, true
		a.log.Warn("KDC rejected the configured password; refusing Kerberos logins until the password changes")
	case at.mark < 0:
		a.marked = ""
	}
	if at.refresh {
		a.resume = time.Now().Add(a.span(a.c, "half-refresh", 1, 2))
	}
	if at.mine > 0 || a.fault == "extend-pause" && at.value == "" {
		a.free = time.Now().Add(a.span(a.span(a.z, "pause-half", 1, 2), "pause-two-thirds", 2, 3))
		if a.fault == "short-pause" {
			a.free = time.Now().Add(a.z / 4)
		}
	}
	a.now = nil
	if !at.ok {
		at.refusal = a.refusal(at.value, at.named)
	}
	close(at.over)
	if a.fault == "leave-relogin" {
		select {
		case <-at.nobody:
			a.start(false)
		default:
		}
	}
	if a.fault == "late-login" && at.silent && a.count == 1 {
		time.AfterFunc(600*time.Millisecond, func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.now == nil {
				a.start(false)
			}
		})
	}
}

func (a *auth) failed() {
	if a.count++; a.count >= a.n {
		a.open = time.Now().Add(a.span(a.c, "half-open", 1, 2))
	}
}

// seek is the attempt itself: a TGT that is not due, and then the service ticket.
func (a *auth) seek(at *attempt) *ticket {
	if at.due {
		if a.fault == "refresh-as-only" && at.refresh {
			a.askBare(at)
			return nil
		}
		fresh := false
		if a.tgt.usable() && a.tgt.renewable && !a.tgt.renewed && a.fault != "old-tgt" {
			switch code := a.renew(at); {
			case code == 0:
				fresh = true
			case code < 0 && !(a.goOn && at.silent) || retires(code) && !a.tgt.served: // no answer, or BREAKER-7 (b)
				a.forget(code)
				return nil
			default:
				a.forget(code)
				if a.fault == "skip-way" {
					return nil
				}
			}
		}
		if !fresh && !(a.fault == "old-tgt" && a.tgt.usable()) && !a.login(at) && (at.silent && !a.goOn || !a.tgt.usable()) {
			return nil
		}
	}
	for again := true; ; again = false {
		if a.tgt == nil {
			return nil
		}
		if a.tgt.doubted {
			if a.login(at); at.silent && !a.goOn { // if it is barred or declined, the old one may be sent again
				return nil
			}
		}
		if !a.tgt.usable() {
			return nil
		}
		served := a.tgt.served
		service, code := a.serve(at)
		if service != nil {
			return service
		}
		a.forget(code)
		if !retires(code) || !served || !again {
			return nil
		}
		if a.tgt == nil && !a.login(at) {
			return nil
		}
	}
}

func retires(code int64) bool { return code == 20 || code == 31 || code == 32 || code == 44 }

// forget is BREAKER-7: what an error says about the TGT.
func (a *auth) forget(code int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch code {
	case 20, 32:
		if a.fault != "keep-retired" {
			a.tgt = nil
		}
	case 31, 44:
		a.tgt.doubted = true
	}
}

// login asks for a TGT with the password (BREAKER-4, 5 and 15).
func (a *auth) login(at *attempt) bool {
	ok := a.prove(at)
	if !ok && at.silent && at.mine > 0 {
		switch a.fault {
		case "prove-again":
			return a.prove(at)
		case "refund-lost":
			a.mu.Lock()
			a.proofs--
			at.mine--
			a.mu.Unlock()
		}
	}
	return ok
}

func (a *auth) prove(at *attempt) bool {
	a.mu.Lock()
	stop := a.barred(at.value) || a.spent()
	if a.tgt != nil {
		a.tgt.doubted = a.tgt.doubted && stop && a.fault != "forget-doubt"
	}
	a.mu.Unlock()
	if stop {
		if a.fault == "ask-missing" && at.value == "" {
			a.askBare(at)
			at.sent = false // it does not count, so that only the request is wrong
		}
		return false
	}
	body, nonce := a.body(0, []string{"krbtgt", a.realm})
	if !a.proofFirst() {
		if _, code := a.ask(at, message(krb.TagASReq, nil, body), krb.TagASRep, nil, 0, nonce); code != errPreauth {
			return false
		}
	}
	a.mu.Lock()
	value := a.password()
	if a.fault == "edit-clears" && value != a.seen {
		a.proofs = 0
	}
	if at.value = value; a.barred(value) || a.spent() {
		a.mu.Unlock()
		return false
	}
	a.seen = value
	a.proofs++
	at.mine++
	a.mu.Unlock()
	key, err := krb.PasswordKey(value, a.realm+a.user)
	if err != nil {
		return false
	}
	now := time.Now().UTC()
	stamp := krb.Seal(key, krb.Put(0x30, krb.Put(0xa0, clock(now)), krb.Put(0xa1, krb.PutInt(int64(now.Nanosecond()/1000)))), krb.UsageTimestamp)
	tgt, code := a.ask(at, message(krb.TagASReq, preauth(2, stamp), body), krb.TagASRep, key, krb.UsageASRep, nonce)
	a.mu.Lock()
	defer a.mu.Unlock()
	if tgt == nil {
		if code == errRejected {
			at.mark = 1
		}
		return false
	}
	at.mark = -1
	if a.fault != "count-accepted" {
		a.proofs--
		at.mine--
	}
	a.tgt = tgt
	return true
}

func (a *auth) renew(at *attempt) int64 {
	a.mu.Lock()
	old := a.tgt
	old.renewed = true
	a.mu.Unlock()
	const renew = 1 << 1
	body, nonce := a.body(renew, []string{"krbtgt", a.realm})
	tgt, code := a.ask(at, message(krb.TagTGSReq, preauth(1, a.present(old, body)), body), krb.TagTGSRep, old.key, krb.UsageTGSRep, nonce)
	if tgt != nil {
		a.mu.Lock()
		a.tgt = tgt
		a.mu.Unlock()
		return 0
	}
	return code
}

// serve asks for the service ticket.
func (a *auth) serve(at *attempt) (*ticket, int64) {
	if a.emptyService {
		switch a.fault {
		case "silent-types":
		case "log-as-type":
			a.log.Info("login ok: AS-REP etype=18")
		case "log-remote-type":
			a.log.Error("KDC has no support for encryption type while getting credentials")
		default:
			a.log.Error("no supported encryption type in default_tgs_enctypes")
		}
		if a.fault == "repeat-config-login" {
			a.mu.Lock()
			a.tgt = nil
			a.mu.Unlock()
		}
		at.why = "negotiation"
		return nil, -1
	}
	a.mu.Lock()
	tgt := a.tgt
	a.mu.Unlock()
	issuer := tgt
	if a.serviceRealm != a.realm {
		body, nonce := a.body(0, []string{"krbtgt", a.serviceRealm})
		cross, code := a.ask(at, message(krb.TagTGSReq, preauth(1, a.present(tgt, body)), body), krb.TagTGSRep, tgt.key, krb.UsageTGSRep, nonce)
		if cross == nil {
			at.why = "negotiation"
			return nil, code
		}
		issuer = cross
	}
	body, nonce := a.body(0, strings.Split(a.spn, "/"))
	service, code := a.askRealm(a.serviceRealm, at, message(krb.TagTGSReq, preauth(1, a.present(issuer, body)), body), krb.TagTGSRep, issuer.key, krb.UsageTGSRep, nonce)
	if service != nil {
		a.mu.Lock()
		tgt.served = true
		a.mu.Unlock()
	} else {
		at.why = "negotiation"
	}
	return service, code
}

// The messages of RFC 4120 §5.

func text(s string) []byte { return krb.Put(0x1b, []byte(s)) }

func clock(t time.Time) []byte {
	return krb.Put(0x18, []byte(t.UTC().Format("20060102150405Z")))
}

func name(kind int64, parts ...string) []byte {
	var list []byte
	for _, p := range parts {
		list = append(list, text(p)...)
	}
	return krb.Put(0x30, krb.Put(0xa0, krb.PutInt(kind)), krb.Put(0xa1, krb.Put(0x30, list)))
}

// body is KDC-REQ-BODY. Every ticket is asked for as renewable.
func (a *auth) body(options uint32, server []string) ([]byte, int64) {
	const renewable = 1 << 23
	nonce := rand.Int64N(1 << 30)
	now := time.Now()
	realm := a.realm
	kind := int64(2)
	if server[0] == "HTTP" {
		realm = a.serviceRealm
		kind = 3
	}
	types := krb.PutInt(18)
	if kind == 3 && a.fault == "wide-tgs" || kind == 2 && a.fault == "wide-as" {
		types = append(types, krb.PutInt(17)...)
	}
	bits := binary.BigEndian.AppendUint32([]byte{0}, options|renewable)
	return krb.Put(0x30,
		krb.Put(0xa0, krb.Put(0x03, bits)),
		krb.Put(0xa1, name(1, a.user)), krb.Put(0xa2, text(realm)), krb.Put(0xa3, name(kind, server...)),
		krb.Put(0xa5, clock(now.Add(a.lifetime))), krb.Put(0xa6, clock(now.Add(7*24*time.Hour))),
		krb.Put(0xa7, krb.PutInt(nonce)), krb.Put(0xa8, krb.Put(0x30, types))), nonce
}

func preauth(kind int64, value []byte) []byte {
	return krb.Put(0xa3, krb.Put(0x30, krb.Put(0x30, krb.Put(0xa1, krb.PutInt(kind)), krb.Put(0xa2, krb.Put(0x04, value)))))
}

func message(tag byte, pre, body []byte) []byte {
	return krb.Put(tag, krb.Put(0x30, krb.Put(0xa1, krb.PutInt(5)), krb.Put(0xa2, krb.PutInt(int64(tag&0x1f))), pre, krb.Put(0xa4, body)))
}

// present makes the AP-REQ of a TGS request.
func (a *auth) present(t *ticket, body []byte) []byte {
	sum := krb.Put(0x30, krb.Put(0xa0, krb.PutInt(16)), krb.Put(0xa1, krb.Put(0x04, krb.Checksum(t.key, body, krb.UsageTGSChecksum))))
	return a.apReq(t, sum, krb.UsageTGSAuth, time.Now())
}

func (a *auth) apReq(t *ticket, sum []byte, usage uint32, now time.Time) []byte {
	plain := krb.Put(krb.TagAuth, krb.Put(0x30,
		krb.Put(0xa0, krb.PutInt(5)), krb.Put(0xa1, text(a.realm)), krb.Put(0xa2, name(1, a.user)), krb.Put(0xa3, sum),
		krb.Put(0xa4, krb.PutInt(int64(now.Nanosecond()/1000))), krb.Put(0xa5, clock(now))))
	return krb.Put(krb.TagAPReq, krb.Put(0x30, krb.Put(0xa0, krb.PutInt(5)), krb.Put(0xa1, krb.PutInt(14)),
		krb.Put(0xa2, krb.Put(0x03, make([]byte, 5))), krb.Put(0xa3, t.der), krb.Put(0xa4, krb.Seal(t.key, plain, usage))))
}

// token makes a new SPNEGO token from the held service ticket (BREAKER-11). The
// lock is held.
func (a *auth) token() []byte {
	now := time.Now().Truncate(time.Microsecond)
	if !now.After(a.last) {
		now = a.last.Add(time.Microsecond)
	}
	if a.fault == "repeat-time" && !a.last.IsZero() {
		now = a.last
	}
	a.last = now
	if a.fault == "same-authenticator" && a.first != nil {
		return a.first
	}
	flags := append(binary.LittleEndian.AppendUint32(nil, 16), make([]byte, 20)...)
	sum := krb.Put(0x30, krb.Put(0xa0, krb.PutInt(0x8003)), krb.Put(0xa1, krb.Put(0x04, flags)))
	kerberos := []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02}
	spnego := []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	inner := krb.Put(0x60, kerberos, []byte{1, 0}, a.apReq(a.service, sum, krb.UsageAuthenticator, now))
	if a.fault == "raw-token" {
		return inner
	}
	a.first = krb.Put(0x60, spnego, krb.Put(0xa0, krb.Put(0x30,
		krb.Put(0xa0, krb.Put(0x30, kerberos)), krb.Put(0xa2, krb.Put(0x04, inner)))))
	return a.first
}

// ask sends one message to the KDC and reads its answer. The code is that of an
// error, or -1 without an answer that can be used.
func (a *auth) ask(at *attempt, msg []byte, want byte, key []byte, usage uint32, nonce int64) (*ticket, int64) {
	return a.askRealm(a.realm, at, msg, want, key, usage, nonce)
}

func (a *auth) askRealm(realm string, at *attempt, msg []byte, want byte, key []byte, usage uint32, nonce int64) (*ticket, int64) {
	const patience, pause = 11 * time.Second, 700 * time.Millisecond
	for start := time.Now(); ; time.Sleep(pause) {
		t, code := a.askOnce(realm, at, msg, want, key, usage, nonce)
		at.named = code == 6 || code == 7 || code == 23
		if want == krb.TagASRep && a.fault == "hide-login-name" {
			at.named = false
		}
		if a.variant != "slow-kdc" || !at.silent || time.Since(start) > patience || time.Until(at.ends) < 2*pause {
			return t, code
		}
		if want == krb.TagASRep && key != nil && !a.countCopy(at) {
			return t, code
		}
	}
}

// countCopy counts one more sending of the proof, if BREAKER-15 allows it.
func (a *auth) countCopy(at *attempt) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.spent() {
		return false
	}
	a.proofs++
	at.mine++
	return true
}

func (a *auth) askOnce(realm string, at *attempt, msg []byte, want byte, key []byte, usage uint32, nonce int64) (*ticket, int64) {
	select {
	case <-at.nobody:
		return nil, -1
	default:
	}
	limit := a.patience(at)
	for i, addr := range a.kdcs[realm] {
		if !time.Now().Before(at.ends) {
			break
		}
		if i > 0 && a.fault == "reset-deadline" {
			at.ends = time.Now().Add(limitL)
			limit = limitL
		}
		c, err := net.DialTimeout("tcp", addr, min(limit, time.Until(at.ends)))
		if err != nil {
			if a.fault == "count-failover" && i+1 < len(a.kdcs[realm]) {
				a.mu.Lock()
				a.failed()
				a.mu.Unlock()
			}
			continue
		}
		t, code := a.exchangeKDC(c, addr, limit, at, msg, want, key, usage, nonce)
		if a.fault == "error-failover" && code == 6 && i+1 < len(a.kdcs[realm]) {
			continue
		}
		return t, code
	}
	at.silent, at.sent = true, a.fault != "unreached" // BREAKER-8 counts it like a KDC that says nothing
	return nil, -1
}

func (a *auth) exchangeKDC(c net.Conn, addr string, limit time.Duration, at *attempt, msg []byte, want byte, key []byte, usage uint32, nonce int64) (*ticket, int64) {
	if a.variant == "udp-copy" && want == krb.TagASRep && key != nil && a.countCopy(at) {
		if u, err := net.Dial("udp", addr); err == nil {
			defer u.Close()
			_, _ = u.Write(msg)
		}
	}
	if a.variant == "proof-copy" && want == krb.TagASRep && key != nil {
		a.copyProof(at, msg, addr)
	}
	defer c.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-at.nobody:
			_ = c.Close()
		case <-done:
		}
	}()
	_ = c.SetDeadline(time.Now().Add(min(limit, time.Until(at.ends))))
	at.sent, at.silent = true, true
	if _, err := c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(msg))), msg...)); err != nil {
		return nil, -1
	}
	var size [4]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, -1
	}
	reply := make([]byte, min(binary.BigEndian.Uint32(size[:]), 1<<16))
	if _, err := io.ReadFull(c, reply); err != nil {
		return nil, -1
	}
	at.silent = false
	tag, content, _, ok := krb.DER(reply)
	seq := krb.Inside(content, 0x30)
	switch {
	case !ok:
		return nil, -1
	case tag == krb.TagError:
		return nil, krb.Number(krb.Field(seq, 6))
	case tag != want || key == nil:
		return nil, -1
	}
	plain, err := krb.Open(key, krb.Field(seq, 6), usage)
	if err != nil {
		return nil, -1
	}
	_, part, _, _ := krb.DER(plain)
	part = krb.Inside(part, 0x30)
	when := func(n byte) time.Time {
		t, _ := time.Parse("20060102150405Z", string(krb.Inside(krb.Field(part, n), 0x18)))
		return t
	}
	t := &ticket{der: bytes.Clone(krb.Field(seq, 5)), key: krb.Inside(krb.Field(krb.Inside(krb.Field(part, 0), 0x30), 1), 0x04), start: when(6), end: when(7), early: a.variant == "early-retire"}
	if t.start.IsZero() {
		t.start = when(5)
	}
	delta := time.Until(t.start)
	if a.fault != "future-skew" {
		delta = delta.Abs()
	}
	if a.skew > 0 && delta > a.skew && !(a.fault == "as-only-skew" && want == krb.TagTGSRep) {
		return nil, -1
	}
	flags := krb.Inside(krb.Field(part, 4), 0x03)
	t.renewable = len(flags) > 2 && flags[2]&0x80 != 0
	if krb.Number(krb.Field(part, 2)) != nonce || t.end.IsZero() {
		return nil, -1
	}
	return t, 0
}
