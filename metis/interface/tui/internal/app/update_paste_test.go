package app

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// Windows console input delivers a paste as one key record per character, so
// every newline inside pasted text arrives as an Enter key a few milliseconds
// after the previous record. The composer must insert those as newlines and
// only submit on an Enter a human actually typed.

func TestPasteBurstEnterInsertsInsteadOfSubmitting(t *testing.T) {
	model := inputModel(t)
	model.focus = focusInput
	model.input.SetValue("first line")

	// The trailing character of a pasted line, then its newline: delivered
	// back-to-back by the console reader, far inside pasteEnterGap.
	m, _ := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x")})
	m2, _ := m.(Model).Update(tea.KeyMsg{Type: tea.KeyEnter})

	got := m2.(Model).input.Value()
	if !strings.HasSuffix(got, "x\n") {
		t.Fatalf("paste-burst enter inserted %q, want a trailing newline and no submit", got)
	}
}

func TestMultiLinePasteKeepsEverythingInTheComposer(t *testing.T) {
	model := inputModel(t)
	model.focus = focusInput

	keys := []tea.KeyMsg{
		{Type: tea.KeyRunes, Runes: []rune("line one")},
		{Type: tea.KeyEnter},
		{Type: tea.KeyRunes, Runes: []rune("line two")},
		{Type: tea.KeyEnter},
	}
	m := tea.Model(model)
	for _, key := range keys {
		m, _ = m.Update(key)
	}

	got := m.(Model).input.Value()
	if got != "line one\nline two\n" {
		t.Fatalf("multiline paste produced %q, want both lines with newlines and nothing submitted", got)
	}
}

func TestDeliberateEnterStillSubmits(t *testing.T) {
	model := inputModel(t)
	model.focus = focusInput
	model.input.SetValue("scan this")

	m, _ := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x")})
	// A human cannot follow a keystroke with Enter inside pasteEnterGap.
	time.Sleep(2 * pasteEnterGap)
	m2, _ := m.(Model).Update(tea.KeyMsg{Type: tea.KeyEnter})

	if got := m2.(Model).input.Value(); got != "" {
		t.Fatalf("deliberate enter left %q in the composer, want a submit that clears it", got)
	}
}

func TestFirstKeyNeverCountsAsPaste(t *testing.T) {
	model := inputModel(t)
	model.focus = focusInput
	model.input.SetValue("ready")

	// No key preceded this Enter in the process lifetime: it is a submit
	// even though the model has never seen a key before.
	m2, _ := model.Update(tea.KeyMsg{Type: tea.KeyEnter})

	if got := m2.(Model).input.Value(); got != "" {
		t.Fatalf("first-key enter left %q in the composer, want a submit", got)
	}
}
