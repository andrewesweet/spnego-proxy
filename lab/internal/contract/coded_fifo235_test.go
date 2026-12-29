package contract

import "testing"

func b235FIFOLoginGood() b235FIFOLoginObservation {
	return b235FIFOLoginObservation{
		WriterWrites:     1,
		Status:           200,
		Body:             "OK",
		UpstreamRequests: 1,
		TokenValid:       true,
		Proofs:           1,
		ASGranted:        1,
	}
}

func TestB235FIFOLoginJudge(t *testing.T) {
	if err := judgeB235FIFOLogin(b235FIFOLoginGood()); err != nil {
		t.Fatalf("good observation rejected: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*b235FIFOLoginObservation)
	}{
		{"pipe value never read", func(o *b235FIFOLoginObservation) { o.WriterWrites = 0 }},
		{"login refused", func(o *b235FIFOLoginObservation) { o.Status = 500; o.Body = "" }},
		{"wrong body", func(o *b235FIFOLoginObservation) { o.Body = "BAD" }},
		{"not forwarded", func(o *b235FIFOLoginObservation) { o.UpstreamRequests = 0 }},
		{"forwarded twice", func(o *b235FIFOLoginObservation) { o.UpstreamRequests = 2 }},
		{"invalid token", func(o *b235FIFOLoginObservation) { o.TokenValid = false }},
		{"no proof", func(o *b235FIFOLoginObservation) { o.Proofs = 0; o.ASGranted = 0 }},
		{"two proofs", func(o *b235FIFOLoginObservation) { o.Proofs = 2 }},
		{"no TGT", func(o *b235FIFOLoginObservation) { o.ASGranted = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obs := b235FIFOLoginGood()
			tc.edit(&obs)
			if err := judgeB235FIFOLogin(obs); err == nil {
				t.Fatal("planted wrong observation passed the case")
			}
		})
	}
}

func b235FIFORefreshGood() b235FIFORefreshObservation {
	return b235FIFORefreshObservation{
		WriterWrites:          2,
		Status:                200,
		Body:                  "OK",
		UpstreamRequestsDelta: 1,
		TokenValid:            true,
		ProofDelta:            1,
		ASGrantedDelta:        1,
		ServiceGrantedDelta:   1,
	}
}

func TestB235FIFORefreshJudge(t *testing.T) {
	if err := judgeB235FIFORefresh(b235FIFORefreshGood()); err != nil {
		t.Fatalf("good observation rejected: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*b235FIFORefreshObservation)
	}{
		{"pipe value never read", func(o *b235FIFORefreshObservation) { o.WriterWrites = 0 }},
		{"request refused", func(o *b235FIFORefreshObservation) { o.Status = 500; o.Body = "" }},
		{"wrong body", func(o *b235FIFORefreshObservation) { o.Body = "BAD" }},
		{"not forwarded", func(o *b235FIFORefreshObservation) { o.UpstreamRequestsDelta = 0 }},
		{"forwarded twice", func(o *b235FIFORefreshObservation) { o.UpstreamRequestsDelta = 2 }},
		{"invalid token", func(o *b235FIFORefreshObservation) { o.TokenValid = false }},
		{"refresh sent no proof", func(o *b235FIFORefreshObservation) { o.ProofDelta = 0 }},
		{"refresh sent two proofs", func(o *b235FIFORefreshObservation) { o.ProofDelta = 2 }},
		{"refresh got no TGT", func(o *b235FIFORefreshObservation) { o.ASGrantedDelta = 0 }},
		{"refresh got no service ticket", func(o *b235FIFORefreshObservation) { o.ServiceGrantedDelta = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obs := b235FIFORefreshGood()
			tc.edit(&obs)
			if err := judgeB235FIFORefresh(obs); err == nil {
				t.Fatal("planted wrong observation passed the case")
			}
		})
	}
}

func b235FIFOTimeoutGood() b235FIFOTimeoutObservation {
	return b235FIFOTimeoutObservation{
		PartialOpened:            true,
		PartialWritten:           true,
		FirstAnswered:            true,
		FirstStatus:              500,
		FirstChallenge:           false,
		ProofsDuringHold:         0,
		ASDuringHold:             0,
		UpstreamDuringHold:       0,
		RecoveryWriterWrites:     1,
		RecoveryStatus:           200,
		RecoveryBody:             "OK",
		RecoveryUpstreamRequests: 1,
		RecoveryTokenValid:       true,
		RecoveryProofs:           1,
		RecoveryASGranted:        1,
	}
}

func TestB235FIFOTimeoutJudge(t *testing.T) {
	if err := judgeB235FIFOTimeout(b235FIFOTimeoutGood()); err != nil {
		t.Fatalf("good observation rejected: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*b235FIFOTimeoutObservation)
	}{
		{"pipe read never began", func(o *b235FIFOTimeoutObservation) { o.PartialOpened = false }},
		{"partial value not written", func(o *b235FIFOTimeoutObservation) { o.PartialWritten = false }},
		{"request stayed unanswered past limit", func(o *b235FIFOTimeoutObservation) { o.FirstAnswered = false }},
		{"partial value accepted", func(o *b235FIFOTimeoutObservation) { o.FirstStatus = 200 }},
		{"refusal carried challenge", func(o *b235FIFOTimeoutObservation) { o.FirstChallenge = true }},
		{"partial value sent as proof", func(o *b235FIFOTimeoutObservation) { o.ProofsDuringHold = 1 }},
		{"AS request sent without value", func(o *b235FIFOTimeoutObservation) { o.ASDuringHold = 1 }},
		{"request forwarded without value", func(o *b235FIFOTimeoutObservation) { o.UpstreamDuringHold = 1 }},
		{"fresh pipe value not read", func(o *b235FIFOTimeoutObservation) { o.RecoveryWriterWrites = 0 }},
		{"recovery refused", func(o *b235FIFOTimeoutObservation) { o.RecoveryStatus = 500; o.RecoveryBody = "" }},
		{"recovery wrong body", func(o *b235FIFOTimeoutObservation) { o.RecoveryBody = "BAD" }},
		{"recovery not forwarded", func(o *b235FIFOTimeoutObservation) { o.RecoveryUpstreamRequests = 0 }},
		{"recovery valid token missing", func(o *b235FIFOTimeoutObservation) { o.RecoveryTokenValid = false }},
		{"recovery sent late or partial proof", func(o *b235FIFOTimeoutObservation) { o.RecoveryProofs = 2 }},
		{"recovery sent no proof", func(o *b235FIFOTimeoutObservation) { o.RecoveryProofs = 0; o.RecoveryASGranted = 0 }},
		{"recovery got no TGT", func(o *b235FIFOTimeoutObservation) { o.RecoveryASGranted = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obs := b235FIFOTimeoutGood()
			tc.edit(&obs)
			if err := judgeB235FIFOTimeout(obs); err == nil {
				t.Fatal("planted wrong observation passed the case")
			}
		})
	}
}

func TestPipeReaderTurnover(t *testing.T) {
	w := b235CyclingWriter{ambiguous: true, stop: make(chan struct{}), done: make(chan struct{})}
	close(w.done)
	if w.verdict(nil) != nil || !isNotMeasured(w.verdict(judgeB235FIFOLogin(b235FIFOLoginObservation{}))) {
		t.Fatal("uncertain reader turnover must not condemn the port")
	}
}
