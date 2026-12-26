package bench

import (
	"testing"

	"github.com/andrewesweet/spnego-proxy/lab/internal/load"
)

func TestValidateS7InvalidatesBadHashAndUpstreamMismatch(t *testing.T) {
	gen := &load.Result{Sent: 100, ProbeSent: 5, Success: 100}
	ok := Row{Valid: true, Metrics: map[string]float64{}}
	validateS7(&ok, gen, 105)
	if !ok.Valid {
		t.Fatalf("clean S7 row invalid: %s", ok.InvalidReason)
	}
	bad := Row{Valid: true, Metrics: map[string]float64{}}
	genBad := &load.Result{Sent: 100, ProbeSent: 5, Success: 99, Errors: load.Errors{BadHash: 1}}
	validateS7(&bad, genBad, 105)
	if bad.Valid {
		t.Fatal("S7 row with a bad body hash stayed valid")
	}
	short := Row{Valid: true, Metrics: map[string]float64{}}
	validateS7(&short, gen, 104)
	if short.Valid {
		t.Fatal("S7 row with an upstream count mismatch stayed valid")
	}
}
