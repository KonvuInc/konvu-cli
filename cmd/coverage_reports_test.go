package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/KonvuInc/konvu-cli/pkg/api"
	"github.com/spf13/pflag"
)

const (
	coverageEnvStaging = "0190bbbb-0000-0000-0000-00000000000a"
	coverageEnvQA      = "0190bbbb-0000-0000-0000-00000000000b"
)

// serveCoverage answers the Coverage reads and records the writes. As the real
// API, it lists environments without dashes in their ids, and scopes with.
func serveCoverage(t *testing.T, writes *[]scopeWrite) {
	t.Helper()
	answers := map[string]string{
		coverageScopesPath: `{"scopes":[]}`,
		coverageConfigPath: `{"repositories":[]}`,
		pentestEnvPath:     `[{"id":"` + hexID(coverageEnvStaging) + `","name":"staging"},{"id":"` + hexID(coverageEnvQA) + `","name":"qa"}]`,
		pentestEnvPath + "/" + coverageEnvStaging: `{"id":"` + hexID(coverageEnvStaging) + `","name":"staging"}`,
		reportScopesPath: `{"scopes":[
			{"id":"s1","name":"Staging","step":"reproduce","target_kind":"live","severities":["critical","medium"],
			 "all_programs":false,"program_ids":[],"environment_ids":["` + coverageEnvStaging + `"]},
			{"id":"s2","name":"All","step":"triage","target_kind":"sandbox","severities":null,
			 "all_programs":true,"program_ids":[],"environment_ids":[]},
			{"id":"s3","name":"Triaged","step":"triage","target_kind":"sandbox","severities":null,
			 "all_programs":false,"program_ids":[],"environment_ids":["` + coverageEnvStaging + `"]}]}`,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(answers[r.URL.Path]))
			return
		}
		raw, _ := io.ReadAll(r.Body)
		write := scopeWrite{Method: r.Method, Path: r.URL.Path}
		_ = json.Unmarshal(raw, &write.Body)
		*writes = append(*writes, write)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(server.Close)
	t.Setenv("KONVU_API_URL", server.URL)
	t.Setenv("KONVU_ZITADEL_CLIENT_ID", "test-client")
	t.Setenv("KONVU_ACCESS_TOKEN", "test-token")
}

func TestReportScopeRows(t *testing.T) {
	serveCoverage(t, nil)
	client := api.NewClient("", "")
	defer client.Close()

	rows, err := fetchReportRows(client)
	if err != nil {
		t.Fatal(err)
	}
	names, err := environmentNames(client, rows)
	if err != nil {
		t.Fatal(err)
	}

	live := reportCells(rows[0], names)
	if live["reproduction"] != "Critical and Medium, live" || live["environments"] != "staging" {
		t.Errorf("live cells = %v", live)
	}
	triage := reportCells(rows[1], names)
	if triage["reproduction"] != "Triage only" || triage["repositories"] != "All" {
		t.Errorf("triage cells = %v", triage)
	}
	want := []map[string]any{{"id": coverageEnvStaging, "name": "staging"}}
	if got := reportJSON(rows[0], names)["environments"]; !reflect.DeepEqual(got, want) {
		t.Errorf("environments = %v, want %v", got, want)
	}
}

// resetCoverageFlags clears what a run left on the shared commands.
func resetCoverageFlags() {
	rootCmd.SetArgs(nil)
	for _, command := range coverageCmd.Commands() {
		command.Flags().VisitAll(func(flag *pflag.Flag) {
			if list, ok := flag.Value.(pflag.SliceValue); ok {
				_ = list.Replace(nil)
			} else {
				_ = flag.Value.Set(flag.DefValue)
			}
			flag.Changed = false
		})
	}
}

func TestReportScopeWrites(t *testing.T) {
	var writes []scopeWrite
	serveCoverage(t, &writes)
	t.Cleanup(resetCoverageFlags)
	for _, line := range []string{
		"create Live --environment staging,qa --reproduction CRITICAL,MEDIUM",
		"create Triage --environment qa",
		"add Staging --environment qa",
		"remove Staging --environment " + coverageEnvStaging,
		"add Triaged --environment qa",
		"remove Triaged --environment staging",
		"severities Staging --reproduction all",
		"delete Staging",
	} {
		resetCoverageFlags()
		rootCmd.SetArgs(append([]string{"coverage"}, append(strings.Fields(line), "--product", reportsProduct)...))
		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}

	scope, triaged := reportScopesPath+"/s1", reportScopesPath+"/s3"
	want := []scopeWrite{
		{http.MethodPost, reportScopesPath, map[string]any{
			"name": "Live", "step": "reproduce", "target_kind": "live", "severities": []any{"critical", "medium"},
			"all_programs": false, "program_ids": []any{}, "environment_ids": []any{hexID(coverageEnvStaging), hexID(coverageEnvQA)},
		}},
		{http.MethodPost, reportScopesPath, map[string]any{
			"name": "Triage", "step": "triage",
			"all_programs": false, "program_ids": []any{}, "environment_ids": []any{hexID(coverageEnvQA)},
		}},
		{http.MethodPatch, scope, map[string]any{"add_environment_ids": []any{hexID(coverageEnvQA)}}},
		{http.MethodPatch, scope, map[string]any{"remove_environment_ids": []any{hexID(coverageEnvStaging)}}},
		{http.MethodPatch, triaged, map[string]any{"add_environment_ids": []any{hexID(coverageEnvQA)}}},
		{http.MethodPatch, triaged, map[string]any{"remove_environment_ids": []any{hexID(coverageEnvStaging)}}},
		{http.MethodPatch, scope, map[string]any{"severities": nil}},
		{http.MethodDelete, scope, nil},
	}
	if !reflect.DeepEqual(writes, want) {
		t.Errorf("writes = %v\nwant %v", writes, want)
	}
}

func TestCheckMembers(t *testing.T) {
	for _, c := range []struct {
		product, environment string
		repos                []string
		ok                   bool
	}{
		{"sca", "", []string{"org/api"}, true},
		{"", "", []string{"org/api"}, true},
		{"", "", nil, false},
		{"sca", "staging", []string{"org/api"}, false},
		{reportsProduct, "staging", nil, true},
		{reportsProduct, "staging", []string{"org/api"}, false},
	} {
		cmd := *coverageAddCmd
		cmd.ResetFlags()
		cmd.Flags().StringSlice("environment", nil, "")
		if c.environment != "" {
			_ = cmd.Flags().Set("environment", c.environment)
		}
		if err := checkMembers(&cmd, c.product, c.repos); (err == nil) != c.ok {
			t.Errorf("%+v: err = %v", c, err)
		}
	}
}
