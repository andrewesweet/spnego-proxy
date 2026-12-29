package trace

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestMergedLinesKeepCauseBeforeEffect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, c := range []struct {
			kind string
			want time.Duration
		}{{EvSend, 0}, {EvArr, 10 * time.Millisecond}} {
			r := newRecord(&Scenario{}, 1)
			r.add(Event{Conn: "c", Kind: c.kind, Dir: "up", Off: 5})
			time.Sleep(10 * time.Millisecond)
			r.add(Event{Conn: "c", Kind: c.kind, Dir: "up", Off: 9})
			if len(r.Events) != 1 || r.Events[0].T != c.want || r.Events[0].Off != 9 {
				t.Errorf("%s: %+v, want one line at %s with 9 bytes", c.kind, r.Events, c.want)
			}
			time.Sleep(20 * time.Millisecond)
			r.add(Event{Conn: "c", Kind: c.kind, Dir: "up", Off: 12})
			if len(r.Events) != 2 {
				t.Errorf("%s: merged a line that came 20 ms later: %+v", c.kind, r.Events)
			}
		}
	})
}
