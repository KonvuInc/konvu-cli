package cmd

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/KonvuInc/konvu-cli/pkg/api"
	clierrors "github.com/KonvuInc/konvu-cli/pkg/errors"
	"github.com/KonvuInc/konvu-cli/pkg/output"
	"github.com/spf13/cobra"
)

const reportScopesPath = vulnerabilityReportsBase + "/coverage/report-scopes"

// reportsProduct is the finding type of vulnerability reports. Its scopes run
// on pentest environments, or on repositories picked in the dashboard.
const reportsProduct = "reports"

// fetchReportRows reads the Reports scopes; a company without reports has none.
func fetchReportRows(client *api.Client) ([]scopeRow, error) {
	data, err := client.Get(reportScopesPath, nil)
	var apiErr *api.APIError
	if errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusForbidden || apiErr.StatusCode == http.StatusNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var rows []scopeRow
	for _, s := range getSlice(data, "scopes") {
		if m, ok := s.(map[string]any); ok {
			rows = append(rows, reportRow(m))
		}
	}
	return rows, nil
}

// reportRow puts a Reports scope in the shape of the others: one row, whose
// only task is reproduction, with severities in their spelling.
func reportRow(scope map[string]any) scopeRow {
	if raw, ok := scope["severities"].([]any); ok {
		severities := make([]any, 0, len(raw))
		for _, s := range raw {
			text, _ := s.(string)
			severities = append(severities, strings.ReplaceAll(strings.ToUpper(text), "MEDIUM", "MODERATE"))
		}
		scope["severities"] = severities
	}
	return scopeRow{
		name: getStr(scope, "name"), product: reportsProduct,
		byStep: map[string]map[string]any{"reproduction": scope},
	}
}

// reportSeverities spells severities as the Reports scopes take them.
func reportSeverities(severities any) any {
	list, ok := severities.([]string)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, s := range list {
		out = append(out, strings.ReplaceAll(strings.ToLower(s), "moderate", "medium"))
	}
	return out
}

// environmentNames maps environment ids, without dashes, to names. Asked only when a row needs them.
func environmentNames(client *api.Client, rows []scopeRow) (map[string]string, error) {
	names := map[string]string{}
	needed := false
	for _, row := range rows {
		needed = needed || len(getSlice(row.byStep["reproduction"], "environment_ids")) > 0
	}
	if !needed {
		return names, nil
	}

	items, err := client.GetList(pentestEnvPath, nil)
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		if env, ok := item.(map[string]any); ok {
			names[hexID(getStr(env, "id"))] = getStr(env, "name")
		}
	}
	return names, nil
}

// reportJSON is the JSON of a Reports scope: where it runs, and on what.
func reportJSON(row scopeRow, names map[string]string) map[string]any {
	scope := row.byStep["reproduction"]
	environments := []map[string]any{}
	for _, v := range getSlice(scope, "environment_ids") {
		id, _ := v.(string)
		environments = append(environments, map[string]any{"id": id, "name": names[hexID(id)]})
	}

	tasks := map[string]any{}
	if !triageOnly(scope) {
		tasks["reproduction"] = map[string]any{"severities": scope["severities"], "target_kind": getStr(scope, "target_kind")}
	}
	return map[string]any{
		"name": row.name, "product": row.product, "tasks": tasks, "environments": environments,
		"all_repositories": scope["all_programs"] == true, "repository_count": len(getSlice(scope, "program_ids")),
	}
}

// reportCells renders a Reports scope as the dashboard's table does.
func reportCells(row scopeRow, names map[string]string) map[string]any {
	scope := row.byStep["reproduction"]
	cells := map[string]any{"scope": row.name, "product": "Reports", "repositories": len(getSlice(scope, "program_ids"))}
	for _, task := range coverageTasks {
		cells[task.column] = "—"
	}
	if scope["all_programs"] == true {
		cells["repositories"] = "All"
	}

	switch {
	case triageOnly(scope):
		cells["reproduction"] = "Triage only"
	case getStr(scope, "target_kind") == "live":
		cells["reproduction"] = severitiesDisplay(scope["severities"]) + ", live"
	default:
		cells["reproduction"] = severitiesDisplay(scope["severities"])
	}

	var shown []string
	for _, v := range getSlice(scope, "environment_ids") {
		id, _ := v.(string)
		shown = append(shown, cmp.Or(names[hexID(id)], id))
	}
	cells["environments"] = strings.Join(shown, ", ")
	return cells
}

func triageOnly(scope map[string]any) bool {
	return getStr(scope, "step") == "triage"
}

// reportScopeCreate is the call creating a Reports scope on environments: live
// with --reproduction, triage only without.
func reportScopeCreate(cmd *cobra.Command, client *api.Client, name string, format output.OutputFormat) scopeWrite {
	for _, flag := range []string{"repo", "analysis", "remediation"} {
		if cmd.Flags().Changed(flag) {
			handleCoverageError(usageError(fmt.Sprintf("A Reports scope takes --environment and --reproduction, not --%s.", flag)), format)
		}
	}
	body := map[string]any{
		"name": name, "step": "triage",
		"all_programs": false, "program_ids": []string{}, "environment_ids": environmentIDsOrExit(cmd, client, format),
	}
	if on, severities := taskFlag(cmd, coverageTasks[1], format); on {
		body["step"], body["target_kind"], body["severities"] = "reproduce", "live", reportSeverities(severities)
	}
	return scopeWrite{http.MethodPost, reportScopesPath, body}
}

// reportScopeMembers is the call adding or removing a scope's environments.
func reportScopeMembers(cmd *cobra.Command, client *api.Client, row scopeRow, format output.OutputFormat) scopeWrite {
	scope := row.byStep["reproduction"]
	sandbox := !triageOnly(scope) && getStr(scope, "target_kind") != "live"
	if sandbox || scope["all_programs"] == true || len(getSlice(scope, "program_ids")) > 0 {
		handleCoverageError(usageError(fmt.Sprintf("Scope %q covers repositories, not environments. Edit it in the dashboard.", row.name)), format)
	}
	key := "add_environment_ids"
	if cmd.Name() == "remove" {
		key = "remove_environment_ids"
	}
	return scopeWrite{http.MethodPatch, row.path(scope), map[string]any{key: environmentIDsOrExit(cmd, client, format)}}
}

func environmentIDsOrExit(cmd *cobra.Command, client *api.Client, format output.OutputFormat) []string {
	refs, _ := cmd.Flags().GetStringSlice("environment")
	if len(refs) == 0 {
		handleCoverageError(usageError("Pass the pentest environments with --environment."), format)
	}
	ids := make([]string, 0, len(refs))
	for _, ref := range refs {
		env, err := findPentestEnv(client, ref)
		if err != nil {
			handleCoverageError(err, format)
		}
		ids = append(ids, getStr(env, "id"))
	}
	return ids
}

// checkMembers refuses what the scope's finding type cannot hold.
func checkMembers(cmd *cobra.Command, product string, repos []string) *clierrors.CLIError {
	environments := cmd.Flags().Changed("environment")
	if product == reportsProduct && len(repos) > 0 {
		return usageError("A Reports scope takes environments: pass them with --environment.")
	}
	if product != reportsProduct && environments {
		return usageError("--environment needs --product reports.")
	}
	if product != reportsProduct && len(repos) == 0 {
		return usageError("Pass the repositories.")
	}
	return nil
}
