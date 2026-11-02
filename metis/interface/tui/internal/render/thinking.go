package render

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// ---------------------------------------------------------------------------
// Thinking / Reasoning Block Renderer
// ---------------------------------------------------------------------------

const (
	thinkingDefaultWidth = 80
	thinkingPreviewLines = 3
)

var thinkingWidth = thinkingDefaultWidth

// SetThinkingWidth sizes thinking blocks to the chat content width.
func SetThinkingWidth(w int) {
	if w > 0 {
		thinkingWidth = w
	}
}

func formatThinkingDuration(ms float64) string {
	if ms <= 0 {
		return ""
	}
	sec := ms / 1000.0
	if sec < 60 {
		return fmt.Sprintf("%.1fs", sec)
	}
	mins := int(sec) / 60
	remSec := sec - float64(mins*60)
	return fmt.Sprintf("%dm %.1fs", mins, remSec)
}

func extractDurationMS(data map[string]any) float64 {
	if val, ok := data["duration_ms"]; ok {
		if num, ok := NumericValue(val); ok {
			return num
		}
		if n, ok := val.(interface{ Float64() (float64, error) }); ok {
			if f, err := n.Float64(); err == nil {
				return f
			}
		}
	}
	return 0
}

// RenderThinkingBlockWithWidth renders a professional thinking/reasoning block with
// a sleek vertical left rail, top/bottom container connectors, animated spinner, elapsed timer,
// and smooth expand/collapse capability.
func RenderThinkingBlockWithWidth(data map[string]any, expanded bool, width int) (string, bool) {
	status := strings.ToLower(strings.TrimSpace(StringValue(data["status"])))
	isStreaming := status == "running" || status == "streaming"

	durMS := extractDurationMS(data)
	durStr := formatThinkingDuration(durMS)

	budget := width
	if budget <= 0 {
		budget = thinkingWidth
	}

	content := StripControls(StringValue(data["content"]))
	trimmed := strings.TrimRight(content, "\r\n ")

	var railStyle lipgloss.Style
	var topConnector string
	var bottomConnector string

	if isStreaming {
		railStyle = lipgloss.NewStyle().Foreground(Purple)
		topConnector = Col(Purple).Render("╭─")
		bottomConnector = Col(Purple).Render("╰─")
	} else {
		railStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#4b5563"))
		topConnector = lipgloss.NewStyle().Foreground(lipgloss.Color("#4b5563")).Render("╭─")
		bottomConnector = lipgloss.NewStyle().Foreground(lipgloss.Color("#4b5563")).Render("╰─")
	}
	rail := railStyle.Render("│")

	var header string
	expandable := false

	if isStreaming {
		headerText := "Thinking..."
		if durStr != "" {
			headerText = fmt.Sprintf("Thinking... (%s)", durStr)
		}
		header = topConnector + " 💭 " + Col(Purple).Bold(true).Render(headerText) + " " + Col(Purple).Render(SpinnerMarker)
	} else {
		headerText := "Thought"
		if durStr != "" {
			headerText = fmt.Sprintf("Thought for %s", durStr)
		}

		rawLines := []string{}
		if trimmed != "" {
			rawLines = strings.Split(trimmed, "\n")
		}
		if len(rawLines) > thinkingPreviewLines {
			expandable = true
		}

		arrow := ""
		if expandable {
			if expanded {
				arrow = " " + Dim().Render("▲")
			} else {
				arrow = " " + Dim().Render("▼")
			}
		}
		header = topConnector + " 💭 " + lipgloss.NewStyle().Foreground(Lavender).Render(headerText) + arrow
	}

	thoughtStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#9ca3af")).Italic(true)
	var bodyLines []string

	textBudget := max(10, budget-4)

	wrapAndPrefix := func(text string) []string {
		if text == "" {
			return []string{rail}
		}
		var lines []string
		for _, rawLine := range strings.Split(text, "\n") {
			if ansi.StringWidth(rawLine) <= textBudget {
				lines = append(lines, rail+"  "+thoughtStyle.Render(rawLine))
			} else {
				wrappedSub := strings.Split(ansi.Wrap(rawLine, textBudget, " -"), "\n")
				for _, sub := range wrappedSub {
					lines = append(lines, rail+"  "+thoughtStyle.Render(sub))
				}
			}
		}
		return lines
	}

	if isStreaming {
		if trimmed != "" {
			bodyLines = wrapAndPrefix(trimmed)
		}
	} else {
		if trimmed != "" {
			lines := strings.Split(trimmed, "\n")
			if len(lines) > thinkingPreviewLines {
				if !expanded {
					preview := strings.Join(lines[:thinkingPreviewLines], "\n")
					bodyLines = wrapAndPrefix(preview)
					hidden := len(lines) - thinkingPreviewLines
					plural := "s"
					if hidden == 1 {
						plural = ""
					}
					hint := Dim().Italic(true).Render(fmt.Sprintf("… +%d line%s — click to expand", hidden, plural))
					bodyLines = append(bodyLines, rail+"  "+hint)
				} else {
					bodyLines = wrapAndPrefix(trimmed)
					bodyLines = append(bodyLines, rail+"  "+Dim().Italic(true).Render("▲ click to collapse"))
				}
			} else {
				bodyLines = wrapAndPrefix(trimmed)
			}
		}
	}

	var out strings.Builder
	out.WriteString(header)
	if len(bodyLines) > 0 {
		out.WriteString("\n")
		out.WriteString(strings.Join(bodyLines, "\n"))
	}
	out.WriteString("\n")
	out.WriteString(bottomConnector)

	return out.String(), expandable
}

// RenderThinkingBlock renders a thinking block using the default width.
func RenderThinkingBlock(data map[string]any, expanded bool) (string, bool) {
	return RenderThinkingBlockWithWidth(data, expanded, thinkingWidth)
}

// RenderThinking is the primary dispatcher entry for thinking blocks.
func RenderThinking(data map[string]any) string {
	block, _ := RenderThinkingBlock(data, false)
	return block
}

// CollapseThinking provides a standalone helper to collapse/truncate raw thinking text.
func CollapseThinking(content string, expanded bool) (string, bool) {
	trimmed := strings.TrimRight(content, "\r\n ")
	if trimmed == "" {
		return "", false
	}
	lines := strings.Split(trimmed, "\n")
	if len(lines) <= thinkingPreviewLines {
		return trimmed, false
	}
	if expanded {
		return fmt.Sprintf("%s\n▲ click to collapse", trimmed), true
	}
	preview := strings.Join(lines[:thinkingPreviewLines], "\n")
	hidden := len(lines) - thinkingPreviewLines
	plural := "s"
	if hidden == 1 {
		plural = ""
	}
	return fmt.Sprintf("%s\n… +%d line%s — click to expand", preview, hidden, plural), true
}
