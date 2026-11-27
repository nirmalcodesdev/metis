package render

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// The recipe tools are the one place where a scan's *procedure* is visible in
// the transcript rather than only its traffic. get_recipe_playbook is the agent
// asking "what do I do next", and record_recipe_observation is the runtime's
// verdict on what it did: advanced, branched, or refused with an action.
//
// Rendering them generically throws that away. The generic widget prints the
// argument and hides the result on the grounds that a multi-kilobyte JSON
// payload is noise — true for a database tool, wrong here, because the result
// IS the decision. An operator watching a run should be able to see the class,
// the stage it is on, the gate it must satisfy and which branch it took, and
// that is exactly the chain of facts the run log reconstructs afterwards.

// recipeStageOrder is not needed for ordering — the payload carries stage_order.
// It exists so the stage line can show which shapes are walkable at a glance.

// recipeColor tints a stage whose name signals the kind of work it does, so a
// run of stages reads as a shape: surface/fingerprint are reconnaissance,
// verify/impact are proof, capture is the hand-off.
func recipeStageColor(stage string) lipgloss.Color {
	switch stage {
	case "surface", "fingerprint", "probes", "channel", "principals", "matrix":
		return Cyan
	case "verify", "verify_impact":
		return Green
	case "impact":
		return AmberY
	case "capture":
		return Emerald
	}
	return Blue
}

// recipeStageKind is the one-word job of a stage, shown next to its name.
func recipeStageKind(stage string) string {
	switch stage {
	case "surface":
		return "find the boundary"
	case "fingerprint":
		return "one harmless probe names the defense"
	case "probes":
		return "paired probes"
	case "channel":
		return "cheapest channel first"
	case "principals":
		return "two identities before any authz claim"
	case "matrix":
		return "build the matrix"
	case "ladder":
		return "climb rungs until one fires"
	case "verify":
		return "prove it, or demote"
	case "impact":
		return "one more hop"
	case "capture":
		return "hand the capability to the chain engine"
	}
	return ""
}

// recipeStageStrip draws every stage with the current one marked. It answers
// "how far along is this class" without opening the run log.
func recipeStageStrip(stages []string, current string, reached map[string]any) string {
	if len(stages) == 0 {
		return ""
	}
	var parts []string
	for _, stage := range stages {
		label := stage
		done := false
		if reached != nil {
			_, done = reached[stage]
		}
		switch {
		case stage == current:
			parts = append(parts, lipgloss.NewStyle().
				Bold(true).
				Foreground(lipgloss.Color("#0B0B0B")).
				Background(recipeStageColor(stage)).
				Padding(0, 1).
				Render(label))
		case done:
			parts = append(parts, Col(Green).Render("✓"+label))
		default:
			parts = append(parts, Dim().Render(label))
		}
	}
	return strings.Join(parts, Dim().Render(" › "))
}

// intOrZero narrows a JSON number that arrived as float64.
func intOrZero(v any) int {
	if n, ok := NumericValue(v); ok {
		return int(n)
	}
	return 0
}

// renderRecipePlaybook renders the playbook an agent just fetched: which class,
// where it is, the gate it must satisfy, and what the stage handed back.
func renderRecipePlaybook(args map[string]any, result any) string {
	class := StringValue(args["class_name"])
	var b strings.Builder
	b.WriteString(Col(Emerald).Render("⚙ ") + Bold(Emerald).Render("recipe") + " " +
		Bold(Blue).Render(class))

	m, ok := result.(map[string]any)
	if !ok {
		// Still running, or the result has not landed yet.
		b.WriteString("\n  " + Dim().Render("fetching the gated playbook..."))
		return b.String()
	}
	if !truthy(m["success"]) {
		msg := StringValue(m["error"])
		if msg == "" {
			msg = "no recipe for this class"
		}
		b.WriteString("\n  " + Col(Red).Render(msg))
		if avail, ok := m["available_classes"].([]any); ok && len(avail) > 0 {
			b.WriteString("\n  " + Dim().Render("classes with a recipe: "))
			var names []string
			for _, n := range avail {
				names = append(names, StringValue(n))
			}
			b.WriteString(Dim().Render(strings.Join(names, ", ")))
		}
		return b.String()
	}

	if archetype := StringValue(m["archetype"]); archetype != "" {
		b.WriteString(Dim().Render("  (" + archetype + ")"))
	}
	if display := StringValue(m["display_name"]); display != "" {
		b.WriteString("\n  " + Dim().Render(display))
	}

	// Stage strip: the shape of the procedure and where the agent is in it.
	var stages []string
	if order, ok := m["stage_order"].([]any); ok {
		for _, s := range order {
			stages = append(stages, StringValue(s))
		}
	}
	current, _ := m["current_stage"].(map[string]any)
	currentID := ""
	if current != nil {
		currentID = StringValue(current["id"])
	}
	reached, _ := m["stages_completed"].([]any)
	reachedSet := map[string]any{}
	for _, r := range reached {
		reachedSet[StringValue(r)] = true
	}
	if strip := recipeStageStrip(stages, currentID, reachedSet); strip != "" {
		b.WriteString("\n  " + strip)
	}

	if current == nil {
		return b.String()
	}

	// The current stage: name, one-word job, and the gate the runtime will
	// actually evaluate. The gate is the contract — prose cannot satisfy it.
	if kind := recipeStageKind(currentID); kind != "" {
		b.WriteString("\n\n  " + Col(recipeStageColor(currentID)).Render("▸ "+currentID) +
			"  " + Dim().Render(kind))
	} else {
		b.WriteString("\n\n  " + Col(recipeStageColor(currentID)).Render("▸ "+currentID))
	}
	if gate := StringValue(current["gate"]); gate != "" {
		b.WriteString("\n    " + Dim().Render("gate   ") + Col(AmberY).Render(gate))
	}
	if onFail := StringValue(current["on_fail"]); onFail != "" {
		b.WriteString("\n    " + Dim().Render("on fail ") + Dim().Render(onFail))
	}
	if scope := StringValue(current["scope"]); scope != "" {
		b.WriteString("\n    " + Dim().Render("scope  ") + Dim().Render(scope))
	}

	// Branches: where the gate can send the agent next.
	if branches, ok := current["branches"].([]any); ok && len(branches) > 0 {
		b.WriteString("\n    " + Dim().Render("branches"))
		for _, raw := range branches {
			br, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			b.WriteString("\n      " + Dim().Render("if ") +
				StringValue(br["when"]) + Dim().Render(" → ") +
				Col(Blue).Render(StringValue(br["goto"])))
		}
	}

	// The decision table served to this stage, if any. Row ids only: the probes
	// themselves are in the agent's context, and repeating them here would push
	// the one thing the operator needs (which table, how many rows) off screen.
	if table, ok := current["table"].(map[string]any); ok {
		ref := StringValue(table["table_ref"])
		if ref != "" {
			// The row ids are shown rather than the probes: an operator scanning a
			// live run needs "which table, how many rows, which rungs" on one line,
			// and the probes are already in the agent's context and the event
			// payload for anyone who opens the trace.
			if truthy(table["available"]) {
				b.WriteString("\n    " + Dim().Render("table  ") + Col(Cyan).Render(ref) +
					Dim().Render(fmt.Sprintf("  %d of %d rows",
						intOrZero(table["rows_served"]), intOrZero(table["rows_total"]))))
				if truthy(table["has_more"]) {
					b.WriteString(Dim().Render(fmt.Sprintf("  +%d more",
						intOrZero(table["rows_total"])-intOrZero(table["rows_served"]))))
				}
				if ids, ok := table["rows"].([]any); ok && len(ids) > 0 {
					var names []string
					for _, r := range ids {
						if row, ok := r.(map[string]any); ok {
							if id := StringValue(row["id"]); id != "" {
								names = append(names, id)
							}
						}
					}
					if len(names) > 0 {
						b.WriteString("\n      " + Dim().Render(strings.Join(names, " · ")))
					}
				}
			} else {
				b.WriteString("\n    " + Dim().Render("table  ") + Col(SevCrit).Render(ref) +
					Dim().Render("  MISSING"))
			}
		}
	}

	// Prose served: which section of the skill this stage is reading. The slice
	// itself is already in the agent's context; naming the heading is what lets
	// an operator check the agent is reading the right part of the playbook.
	if sections, ok := current["reference_sections"].(map[string]any); ok && len(sections) > 0 {
		var heads []string
		for name, body := range sections {
			chars := 0
			if s, ok := body.(string); ok {
				chars = len(s)
			}
			heads = append(heads, fmt.Sprintf("%s (%d chars)", name, chars))
		}
		b.WriteString("\n    " + Dim().Render("prose  ") + Dim().Render(strings.Join(heads, "; ")))
	}

	// Where rows: how many priors this class carries. Not their text — the agent
	// has them — but the count tells an operator whether the recipe is thin.
	if where, ok := m["where"].([]any); ok && len(where) > 0 {
		b.WriteString("\n    " + Dim().Render(fmt.Sprintf("priors %d where-row(s) — each seeds a hypothesis", len(where))))
	}

	return b.String()
}

// renderRecipeObservation renders the runtime's verdict on a recorded stage.
// This is the line that makes an unattended run legible: it says whether the
// gate passed on evidence, and if it did not, which on_fail action fired.
func renderRecipeObservation(args map[string]any, result any) string {
	class := StringValue(args["class_name"])
	stage := StringValue(args["stage"])
	var b strings.Builder
	b.WriteString(Col(AmberY).Render("⚑ ") + Bold(AmberY).Render("recipe") + " " +
		Bold(Blue).Render(class) + Dim().Render(" / ") + Col(recipeStageColor(stage)).Render(stage))

	m, ok := result.(map[string]any)
	if !ok {
		b.WriteString("\n  " + Dim().Render("recording observation..."))
		return b.String()
	}

	// A refused probe is a distinct, important outcome: the hypothesis-first gate
	// rejected a test with no stated expectation behind it.
	if !truthy(m["success"]) {
		if code := StringValue(m["error"]); code != "" {
			b.WriteString("\n  " + Col(SevCrit).Render("✗ "+code))
			if guidance := StringValue(m["guidance"]); guidance != "" {
				b.WriteString("\n    " + Dim().Render(guidance))
			}
			return b.String()
		}
	}

	passed := truthy(m["gate_passed"])
	if passed {
		next := StringValue(m["next_stage"])
		branch := StringValue(m["branch_taken"])
		switch {
		case branch != "":
			b.WriteString("\n  " + Col(Green).Render("✓ gate passed") +
				Dim().Render("  branch → ") + Col(Blue).Render(branch))
		case next != "":
			b.WriteString("\n  " + Col(Green).Render("✓ gate passed") +
				Dim().Render("  next → ") + Col(Blue).Render(next))
		default:
			b.WriteString("\n  " + Col(Green).Render("✓ gate passed"))
		}
	} else {
		action := StringValue(m["on_fail"])
		b.WriteString("\n  " + Col(SevHigh).Render("• gate not met") +
			Dim().Render("  on_fail → ") + Col(AmberY).Render(action))
		if guidance := StringValue(m["guidance"]); guidance != "" {
			b.WriteString("\n    " + Dim().Render(guidance))
		}
	}

	if gate := StringValue(m["gate"]); gate != "" {
		b.WriteString("\n    " + Dim().Render("gate ") + Dim().Render(gate))
	}
	if scope := StringValue(m["scope"]); scope != "" {
		b.WriteString(Dim().Render("   scope ") + Dim().Render(scope))
	}

	// A capture that emitted a primitive is the moment a class becomes a
	// capability for the chain engine, so it gets its own line.
	if emitted, ok := m["primitive_emitted"].(map[string]any); ok {
		if truthy(emitted["success"]) {
			b.WriteString("\n  " + Col(Emerald).Render("◆ primitive captured") +
				Dim().Render("  id ") + StringValue(emitted["primitive_id"]))
			if caps, ok := emitted["capabilities"].([]any); ok && len(caps) > 0 {
				var names []string
				for _, c := range caps {
					names = append(names, StringValue(c))
				}
				b.WriteString("\n    " + Dim().Render("capabilities: ") + Col(Emerald).Render(strings.Join(names, ", ")))
			}
		} else if reason := StringValue(emitted["chain_guidance"]); reason != "" {
			b.WriteString("\n  " + Col(AmberY).Render("◇ capture did not emit") + Dim().Render("  "+reason))
		}
	}

	if seeded, ok := m["hypotheses_seeded"].([]any); ok && len(seeded) > 0 {
		b.WriteString("\n    " + Dim().Render(fmt.Sprintf("%d hypothesis(es) seeded from where rows", len(seeded))))
	}

	return b.String()
}
