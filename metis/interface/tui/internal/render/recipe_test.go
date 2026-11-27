package render

import (
	"strings"
	"testing"
)

// A played-back playbook payload, shaped exactly as
// metis/skills/recipes/runtime.py recipe_playbook() returns it.
func recipePlaybookResult() map[string]any {
	return map[string]any{
		"success":       true,
		"class":         "xss",
		"archetype":     "ladder",
		"display_name":  "XSS (Cross-Site Scripting - Reflected, Stored, DOM)",
		"principals":    []any{"anonymous", "user_a", "user_b", "admin"},
		"cost_profile":  "read",
		"stage_order":   []any{"surface", "fingerprint", "context", "mxss", "waf_bypass", "csti", "ladder", "verify", "impact", "capture"},
		"stages_completed": []any{"surface", "fingerprint"},
		"where": []any{
			map[string]any{"situation": "a value is reflected into html text"},
			map[string]any{"situation": "user content is rendered to another user"},
		},
		"current_stage": map[string]any{
			"id":      "context",
			"scope":   "surface",
			"gate":    "profile.context_identified == true",
			"on_fail": "back_to_fingerprint",
			"branches": []any{
				map[string]any{"when": "profile.context == 'script_block'", "goto": "ladder"},
				map[string]any{"when": "profile.context == 'attribute'", "goto": "ladder"},
			},
			"table": map[string]any{
				"table_ref":   "payloads/xss_ladders",
				"available":   true,
				"rows_total":  float64(10),
				"rows_served": float64(3),
				"rows": []any{
					map[string]any{"id": "html_text"},
					map[string]any{"id": "html_attribute_quoted"},
					map[string]any{"id": "script_block"},
				},
			},
			"reference_sections": map[string]any{
				"## 1. Modern Syntactic Contexts & Non-Destructive Probes": strings.Repeat("x", 1406),
			},
		},
	}
}

func TestRecipePlaybookRendersTheDecisionNotTheJSON(t *testing.T) {
	out := Tool(tool("get_recipe_playbook",
		map[string]any{"class_name": "xss"},
		recipePlaybookResult(), "completed"))

	requireContains(t, out,
		"recipe",                // tool identity
		"xss",                   // the class
		"ladder",                // archetype
		"context",               // the current stage
		"back_to_fingerprint",   // the on_fail action is the instruction
		"profile.context_identified == true", // the gate, verbatim
		"payloads/xss_ladders",  // the table served
		"3 of 10 rows",          // slice size, not the whole table
		"html_text",             // row ids
		"prose",                 // the skill slice it is reading
		"priors",
	)
	// The raw JSON must not leak into the trace.
	for _, banned := range []string{`"current_stage"`, `"emits_primitive"`, `{"`} {
		if strings.Contains(out, banned) {
			t.Fatalf("trace leaked raw JSON (%q):\n%s", banned, out)
		}
	}
}

func TestRecipePlaybookMarksATruncatedTableAsPageable(t *testing.T) {
	res := recipePlaybookResult()
	current := res["current_stage"].(map[string]any)
	table := current["table"].(map[string]any)
	table["rows_total"] = 16
	table["has_more"] = true
	out := Tool(tool("get_recipe_playbook", map[string]any{"class_name": "xss"}, res, "completed"))
	// An operator must see that the ladder continues, not read "3 of 16" as all of it.
	requireContains(t, out, "3 of 16", "+13 more")
}

func TestRecipePlaybookMarksAStageItHasAlreadyReached(t *testing.T) {
	out := Tool(tool("get_recipe_playbook",
		map[string]any{"class_name": "xss"}, recipePlaybookResult(), "completed"))
	// surface and fingerprint are completed, so they carry the tick; context is
	// the current stage and is highlighted rather than ticked.
	requireContains(t, out, "✓surface", "✓fingerprint")
}

func TestRecipePlaybookMissingTableIsCalledOut(t *testing.T) {
	res := recipePlaybookResult()
	current := res["current_stage"].(map[string]any)
	current["table"] = map[string]any{
		"table_ref": "payloads/does_not_exist",
		"available": false,
		"error":     "no data table",
	}
	out := Tool(tool("get_recipe_playbook", map[string]any{"class_name": "xss"}, res, "completed"))
	requireContains(t, out, "payloads/does_not_exist", "MISSING")
}

func TestRecipePlaybookUnknownClassShowsTheAlternatives(t *testing.T) {
	res := map[string]any{
		"success":           false,
		"error":             "No recipe for class 'nope'.",
		"available_classes": []any{"xss", "idor", "ssrf"},
	}
	out := Tool(tool("get_recipe_playbook", map[string]any{"class_name": "nope"}, res, "completed"))
	requireContains(t, out, "No recipe for class", "xss, idor, ssrf")
}

func TestRecipePlaybookStillRunning(t *testing.T) {
	out := Tool(tool("get_recipe_playbook", map[string]any{"class_name": "xss"}, nil, "running"))
	requireContains(t, out, "recipe", "xss")
}

func TestRecipeObservationGatePassedWithBranch(t *testing.T) {
	res := map[string]any{
		"success":      true,
		"class":        "xss",
		"stage":        "fingerprint",
		"scope":        "surface",
		"gate":         "encoding_profile.complete == true",
		"gate_passed":  true,
		"branch_taken": "context",
		"next_stage":   "context",
	}
	out := Tool(tool("record_recipe_observation",
		map[string]any{"class_name": "xss", "stage": "fingerprint"}, res, "completed"))
	requireContains(t, out, "gate passed", "branch", "context", "encoding_profile.complete == true")
}

func TestRecipeObservationGateNotMetShowsTheOnFailAction(t *testing.T) {
	res := map[string]any{
		"success":     true,
		"class":       "xss",
		"stage":       "fingerprint",
		"gate":        "encoding_profile.complete == true",
		"gate_passed": false,
		"on_fail":     "RECORD_INCONCLUSIVE",
		"guidance":    "The fingerprint is incomplete: the result is inconclusive, not negative.",
	}
	out := Tool(tool("record_recipe_observation",
		map[string]any{"class_name": "xss", "stage": "fingerprint"}, res, "completed"))
	requireContains(t, out, "gate not met", "RECORD_INCONCLUSIVE", "inconclusive")
}

func TestRecipeObservationRefusedProbeIsLoud(t *testing.T) {
	res := map[string]any{
		"success":  false,
		"error":    "PROBE_WITHOUT_HYPOTHESIS",
		"guidance": "every test probe needs a stated expectation",
	}
	out := Tool(tool("record_recipe_observation",
		map[string]any{"class_name": "xss", "stage": "fingerprint"}, res, "failed"))
	requireContains(t, out, "PROBE_WITHOUT_HYPOTHESIS", "stated expectation")
}

func TestRecipeObservationCaptureShowsCapabilities(t *testing.T) {
	res := map[string]any{
		"success":     true,
		"class":       "xss",
		"stage":       "capture",
		"gate_passed": true,
		"primitive_emitted": map[string]any{
			"success":      true,
			"primitive_id": "prim-1",
			"capabilities": []any{"browser:js_exec:dom", "browser:js_exec:stored"},
		},
	}
	out := Tool(tool("record_recipe_observation",
		map[string]any{"class_name": "xss", "stage": "capture"}, res, "completed"))
	requireContains(t, out, "primitive captured", "prim-1", "browser:js_exec:dom")
}

func TestRecipeObservationCaptureWithoutBindingSaysWhy(t *testing.T) {
	res := map[string]any{
		"success":     true,
		"class":       "idor",
		"stage":       "capture",
		"gate_passed": true,
		"primitive_emitted": map[string]any{
			"success":        false,
			"chain_guidance": "without a binding it cannot contribute to a chain",
		},
	}
	out := Tool(tool("record_recipe_observation",
		map[string]any{"class_name": "idor", "stage": "capture"}, res, "completed"))
	requireContains(t, out, "capture did not emit", "binding")
}

func TestRecipeStageStripIsInTheTrace(t *testing.T) {
	out := Tool(tool("get_recipe_playbook",
		map[string]any{"class_name": "xss"}, recipePlaybookResult(), "completed"))
	// The strip joins stages with an arrow separator.
	requireContains(t, out, "›")
}
