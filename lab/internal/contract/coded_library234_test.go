package contract

import (
	"crypto/x509"
	"errors"
	"net"
	"testing"
	"time"
)

func TestLibraryNotYetValidLeaf(t *testing.T) {
	now := time.Now()
	root, err := newLibraryCA("test root", 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	future, err := makeLibraryLeaf(root, libraryLeafSpec{
		cn: "future", ips: []net.IP{net.ParseIP(libraryIP)},
		notBefore: now.Add(time.Hour), notAfter: now.Add(48 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	if err := verifyLibraryLeaf(parseLibraryLeaf(t, future.Certificate[0]), roots, nil, libraryIP); err == nil {
		t.Error("not-yet-valid certificate was accepted")
	}
}

func TestLibraryErrorTiming(t *testing.T) {
	ms := time.Millisecond
	for _, tc := range []struct {
		name        string
		early, late time.Duration
		want        string
	}{
		{"only one relay", 0, 0, VerdictPass},
		{"both already sent", 10 * ms, 12 * ms, VerdictPass},
		{"same timer across the answer", 150 * ms, 149 * ms, VerdictPass},
		{"timer after both answers", 300 * ms, 310 * ms, VerdictPass},
		{"follows the error", 65 * ms, 264 * ms, VerdictFail},
		{"one overlap", 65 * ms, 190 * ms, VerdictNotMeasured},
		{"inconsistent contact", 0, 280 * ms, VerdictNotMeasured},
		{"different delays", 75 * ms, 440 * ms, VerdictNotMeasured},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := judgeErrorTiming(errorTiming{60 * ms, tc.early}, errorTiming{260 * ms, tc.late})
			got := VerdictPass
			var nm *notMeasuredError
			if errors.As(err, &nm) {
				got = VerdictNotMeasured
			} else if err != nil {
				got = VerdictFail
			}
			if got != tc.want {
				t.Fatalf("got %s (%v), want %s", got, err, tc.want)
			}
		})
	}
}

func TestLibraryFailoverDeadline(t *testing.T) {
	for _, tc := range []struct {
		name    string
		elapsed time.Duration
		wantOK  bool
	}{
		{"exact limit", 30 * time.Second, true},
		{"one second tolerance", 31 * time.Second, true},
		{"past tolerance", 31*time.Second + time.Nanosecond, false},
		{"restarted deadline", 38 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := libraryFailoverDeadlineError(tc.elapsed)
			if (err == nil) != tc.wantOK {
				t.Fatalf("elapsed %s: got %v, want ok=%t", tc.elapsed, err, tc.wantOK)
			}
		})
	}
}
