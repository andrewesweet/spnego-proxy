package trace

import (
	"strings"
	"testing"
)

// Check that each extra scenario supplies the events that distinguish
// the rare outcomes. A direct link has no upstream refusal.
func TestExtraScenarios(t *testing.T) {
	for _, seed := range []uint64{1, 2, 3} {
		for i := tunnelDraws; i < tunnelCount; i++ {
			s := Generate(seed, i, Focus{Links: []string{"tls12"}})
			steps := s.Steps
			if s.Mode != "upstream" || s.Link != "tls12" || len(steps) < 2 || steps[0].Arg != "403close" ||
				steps[len(steps)-1].Op != "rst" || steps[len(steps)-1].Wait != "answered" {
				t.Errorf("%d/%d: want a cut refusal, got %+v", seed, i, s)
			}
			if Generate(seed, i, Focus{Modes: []string{"direct"}}).Mode != "direct" {
				t.Errorf("%d/%d: ignored direct mode", seed, i)
			}
		}
		for i := breakerDraws; i < breakerCount; i++ {
			s := GenerateBreaker(seed, i, Focus{})
			var ops []string
			for _, st := range s.Steps {
				ops = append(ops, st.Op)
			}
			ok := false
			switch strings.Join(ops, " ") {
			case "arrive write proof arrive proof arrive":
				ok = s.Tries == 2 && s.Threshold == 3 && s.First == "wrong" &&
					s.Steps[1].Arg == "right" && s.Steps[2].Arg != "ok" && s.Steps[4].Arg == "ok"
			case "deny arrive":
				ok = s.First == "right" && s.Steps[1].Arg == "connect"
			case "arrive tgs deny arrive":
				ok = s.First == "right" && s.Steps[1].Arg != "ok" && s.Steps[3].Arg == "connect"
			}
			if !ok {
				t.Errorf("%d/%d: want a proof limit or a challenged CONNECT, got %+v", seed, i, s)
			}
		}
	}
}
