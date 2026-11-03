package app

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"metis/tui/internal/protocol"
)

func TestFormatDuration(t *testing.T) {
	for _, tc := range []struct {
		sec  float64
		want string
	}{
		{0, "0s"},
		{45, "45s"},
		{60, "1m"},
		{90, "1m 30s"},
		{3600, "1h 00m"},
		{5400, "1h 30m"},
		{7290, "2h 01m 30s"},
	} {
		got := formatDuration(tc.sec)
		if got != tc.want {
			t.Errorf("formatDuration(%v) = %q, want %q", tc.sec, got, tc.want)
		}
	}
}

func TestIsPrecededByExclusion(t *testing.T) {
	fields := strings.Fields("Scan https://in-scope.com but exclude https://out-of-scope.com from the scan")
	// idx 1 is https://in-scope.com
	if isPrecededByExclusion(fields, 1) {
		t.Fatalf("expected https://in-scope.com NOT to be preceded by exclusion")
	}
	// idx 4 is https://out-of-scope.com (preceded by 'exclude')
	if !isPrecededByExclusion(fields, 4) {
		t.Fatalf("expected https://out-of-scope.com TO be preceded by exclusion")
	}
}

func TestStatsViewRendersHuntClock(t *testing.T) {
	m := New(nil)
	m.snapshot.Model = "gpt-5"
	dur := 7200.0
	rem := 4500.0
	pct := 37.5
	wave := 3
	m.snapshot.HuntStatus = &protocol.HuntStatus{
		HasDuration:      true,
		DurationSeconds:  &dur,
		RemainingSeconds: &rem,
		PctElapsed:       &pct,
		ActiveWave:       &wave,
		Wave:             "Wave 3: Parallel Leaf Worker Assault",
		IsTimeGateActive: true,
	}

	stats := ansi.Strip(m.statsView())
	if !strings.Contains(stats, "Remaining: 1h 15m (38%)") {
		t.Fatalf("stats missing remaining duration line, got:\n%s", stats)
	}
	if !strings.Contains(stats, "Wave 3: Parallel Leaf Worker Assault") {
		t.Fatalf("stats missing wave name, got:\n%s", stats)
	}
}

func TestStatusViewRendersHuntBanner(t *testing.T) {
	m := New(nil)
	m.snapshot.Agents = []protocol.Agent{
		{ID: "agent-1", Name: "Root", Status: "running"},
	}
	rem := 3600.0
	wave := 2
	dur := 7200.0
	m.snapshot.HuntStatus = &protocol.HuntStatus{
		HasDuration:      true,
		DurationSeconds:  &dur,
		RemainingSeconds: &rem,
		ActiveWave:       &wave,
		Wave:             "Wave 2: Auth Grounding",
	}

	row := ansi.Strip(m.statusView(100))
	if !strings.Contains(row, "1h 00m left") {
		t.Fatalf("statusView missing remaining time banner, got: %q", row)
	}
	if !strings.Contains(row, "W2") {
		t.Fatalf("statusView missing active wave indicator, got: %q", row)
	}
}

func TestWindowTitleWithHuntStatus(t *testing.T) {
	rem := 5400.0
	dur := 7200.0
	hs := &protocol.HuntStatus{
		HasDuration:      true,
		DurationSeconds:  &dur,
		RemainingSeconds: &rem,
	}

	title := windowTitle([]string{"https://example.com"}, hs)
	if !strings.Contains(title, "[1h 30m left]") {
		t.Fatalf("windowTitle missing remaining time prefix: %q", title)
	}
	if !strings.Contains(title, "https://example.com") {
		t.Fatalf("windowTitle missing target: %q", title)
	}
}
