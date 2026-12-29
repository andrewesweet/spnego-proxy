package bench

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestOnlyTheLoadOfOthersRepeatsARun(t *testing.T) {
	decisive := []string{"Scenario", "OtherCPUCores", "OtherCPUSeconds", "Unlocked"}
	runs := func(row Row) int { return len(repeatHits(func() Row { return row })) }
	for _, quiet := range []bool{true, false} {
		plain := Row{Scenario: "S2", OtherCPUSeconds: maxGuestSeconds}
		if quiet {
			plain.OtherCPUSeconds = maxGuestSeconds - 0.01
		}
		want := runs(plain)
		for i := range reflect.TypeFor[Row]().NumField() {
			field := reflect.TypeFor[Row]().Field(i)
			if slices.Contains(decisive, field.Name) {
				continue
			}
			row := plain
			fillField(t, reflect.ValueOf(&row).Elem().Field(i))
			if got := runs(row); got != want {
				t.Errorf("with %s set the program ran %d times and not %d", field.Name, got, want)
			}
		}
	}
}

func fillField(t *testing.T, v reflect.Value) {
	t.Helper()
	switch v.Kind() {
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int64:
		v.SetInt(1 << 40)
	case reflect.Float64:
		v.SetFloat(1e9)
	case reflect.String:
		v.SetString("x")
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		value := reflect.New(v.Type().Elem()).Elem()
		fillField(t, value)
		for _, key := range []string{"p50_ms", "p99_ms", "cpu_per_1k", "cpu_ms_per_tunnel", "go"} {
			v.SetMapIndex(reflect.ValueOf(key), value)
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 3, 3))
	case reflect.Struct:
		for i := range v.NumField() {
			fillField(t, v.Field(i))
		}
	default:
		t.Fatalf("no value for a %s", v.Kind())
	}
}

func TestRepeatHits(t *testing.T) {
	for _, tc := range []struct {
		name     string
		scenario string
		unlocked bool
		cores    float64
		seconds  []float64
		runs     int
		still    bool
	}{
		{"quiet", "S1", false, 0.05, []float64{0.49}, 1, false},
		{"hit once", "S1", false, 0.2, []float64{0.5, 0.1}, 2, false},
		{"hit twice", "S6", false, 0.2, []float64{1, 1, 0}, 3, false},
		{"always hit", "S2", false, 0.2, []float64{1, 1, 1}, 3, true},
		{"another scenario", "S4", false, 0.2, []float64{1}, 1, false},
		{"the block rule applies", "S2", false, 1.1, []float64{6}, 1, false},
		{"unlocked", "S2", true, 0.2, []float64{1}, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := 0
			rows := repeatHits(func() Row {
				next++
				return Row{Scenario: tc.scenario, Unlocked: tc.unlocked, OtherCPUCores: tc.cores, OtherCPUSeconds: tc.seconds[next-1]}
			})
			if len(rows) != tc.runs {
				t.Fatalf("%d runs, want %d", len(rows), tc.runs)
			}
			for i, row := range rows {
				last := i == len(rows)-1
				if row.Repeat != i || row.Discarded == last || row.CountsThoughHit != (last && tc.still) {
					t.Errorf("run %d: repeat %d, discarded %t, counts though hit %t", i, row.Repeat, row.Discarded, row.CountsThoughHit)
				}
			}
		})
	}
}

func TestReportCountsRepeats(t *testing.T) {
	rows := plantedRows(12)
	hit := rows[0]
	hit.Discarded, hit.Metrics = true, map[string]float64{"cpu_per_1k": 9, "p50_ms": 9, "p99_ms": 900}
	rows[0].Repeat = 1
	rows[3].Repeat, rows[3].CountsThoughHit = 2, true
	report, err := PoolReport([]string{plantedSession(t, append(rows, hit))}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"| new | 13 | 1 | 0 |", "| old | 12 | 1 | 1 |", "| p99_ms | new/old | 12 |"} {
		if !strings.Contains(report, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	if strings.Contains(report, "900") {
		t.Error("a discarded run reached the report")
	}
}
