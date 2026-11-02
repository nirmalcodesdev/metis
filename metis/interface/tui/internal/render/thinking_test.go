package render

import (
	"strings"
	"testing"
)

func TestRenderThinkingStreaming(t *testing.T) {
	data := map[string]any{
		"status":      "streaming",
		"duration_ms": 1400.0,
		"content":     "Analyzing the DOM structure for potential injection sinks...",
	}

	out, expandable := RenderThinkingBlockWithWidth(data, false, 80)
	if expandable {
		t.Fatal("streaming thinking block should not be expandable")
	}

	requireContains(t, out, "💭", "Thinking... (1.4s)", "Analyzing the DOM structure", SpinnerMarker)

	// AnimateSpinners should animate the marker
	animated := AnimateSpinners(out, 0)
	if strings.Contains(animated, SpinnerMarker) {
		t.Fatal("AnimateSpinners did not replace SpinnerMarker")
	}

	// StopSpinners should freeze the spinner
	stopped := StopSpinners(out)
	if strings.Contains(stopped, SpinnerMarker) {
		t.Fatal("StopSpinners did not replace SpinnerMarker")
	}
	if !strings.Contains(stopped, "○") {
		t.Fatal("StopSpinners should replace marker with circle")
	}
}

func TestRenderThinkingCompletedCollapsedAndExpanded(t *testing.T) {
	data := map[string]any{
		"status":      "completed",
		"duration_ms": 3200.0,
		"content":     "Step 1: Check source\nStep 2: Check sink\nStep 3: Test bypass\nStep 4: Craft payload\nStep 5: Verify execution",
	}

	// Collapsed
	collapsed, expandable := RenderThinkingBlockWithWidth(data, false, 80)
	if !expandable {
		t.Fatal("multi-line completed thinking block must be expandable")
	}
	requireContains(t, collapsed, "💭", "Thought for 3.2s", "▼", "Step 1", "Step 2", "Step 3", "… +2 lines — click to expand")
	if strings.Contains(collapsed, "Step 5") {
		t.Fatal("collapsed thinking block should not contain Step 5")
	}

	// Expanded
	expanded, expandable2 := RenderThinkingBlockWithWidth(data, true, 80)
	if !expandable2 {
		t.Fatal("multi-line thinking block must remain expandable when expanded")
	}
	requireContains(t, expanded, "💭", "Thought for 3.2s", "▲", "Step 1", "Step 2", "Step 3", "Step 4", "Step 5", "▲ click to collapse")
}

func TestRenderThinkingCompletedShort(t *testing.T) {
	data := map[string]any{
		"status":      "completed",
		"duration_ms": 500.0,
		"content":     "Direct reflected parameter found in href attribute.",
	}

	out, expandable := RenderThinkingBlockWithWidth(data, false, 80)
	if expandable {
		t.Fatal("short thinking block (<= 3 lines) should not be expandable")
	}
	requireContains(t, out, "💭", "Thought for 0.5s", "Direct reflected parameter found")
}

func TestChatWithThinkingRole(t *testing.T) {
	data := map[string]any{
		"role":        "thinking",
		"status":      "completed",
		"duration_ms": 2100.0,
		"content":     "Considering CSP bypass vectors.",
	}

	out := Chat(data)
	requireContains(t, out, "💭", "Thought for 2.1s", "Considering CSP bypass vectors")
}

func TestCollapseThinkingHelper(t *testing.T) {
	short := "Line 1\nLine 2\nLine 3"
	collapsed, expandable := CollapseThinking(short, false)
	if expandable || collapsed != short {
		t.Fatalf("short text should not collapse: %v", expandable)
	}

	long := strings.Repeat("A long thought line\n", 10)
	collapsedLong, expandableLong := CollapseThinking(long, false)
	if !expandableLong {
		t.Fatal("long text should be expandable")
	}
	requireContains(t, collapsedLong, "click to expand")

	expandedLong, _ := CollapseThinking(long, true)
	requireContains(t, expandedLong, "click to collapse")
}
