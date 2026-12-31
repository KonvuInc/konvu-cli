package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	clierrors "github.com/KonvuInc/konvu-cli/pkg/errors"
	"github.com/KonvuInc/konvu-cli/pkg/output"
	"github.com/KonvuInc/konvu-cli/skills"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var rootCmd = &cobra.Command{
	Use:   "konvu",
	Short: "Konvu CLI - Security vulnerability management",
	Long:  "Konvu CLI for security vulnerability management from your terminal.",
}

// RootCmd returns the root cobra command, allowing external modules
// (e.g. konvu-admin-cli) to import and extend the command tree.
func RootCmd() *cobra.Command {
	return rootCmd
}

func Execute() {
	// Handle --help-all before cobra parses (prefix matching would treat it as
	// --help). Done here, not in init(), so every command's init() has already
	// registered it on the root — otherwise commands whose files sort after
	// root.go (inventory, submit, vuln, version, skills) are silently
	// omitted from the reference.
	for _, arg := range os.Args[1:] {
		if arg == "--help-all" {
			printHelpAll()
			os.Exit(0)
		}
	}

	rootCmd.SilenceErrors = true
	if err := rootCmd.Execute(); err != nil {
		os.Exit(writeExecutionError(os.Stderr, err))
	}
}

func writeExecutionError(writer io.Writer, err error) int {
	message := "Error: " + err.Error() + "\n"
	exitCode := clierrors.ExitGeneralError
	var cliErr *clierrors.CLIError
	if errors.As(err, &cliErr) {
		if cliErr.Suggestion != "" {
			message += "  " + cliErr.Suggestion + "\n"
		}
		if cliErr.ExitCode > 0 {
			exitCode = cliErr.ExitCode
		}
	}
	if output.WriteString(writer, message) != nil {
		return clierrors.ExitGeneralError
	}
	return exitCode
}

// printCmdHelp recursively prints usage for a command and its subcommands.
func printCmdHelp(cmd *cobra.Command, prefix string) {
	if cmd.Hidden {
		return
	}

	if cmd.Runnable() {
		fmt.Printf("  %s%s\n", prefix, cmd.Use)
		cmd.Flags().VisitAll(func(f *pflag.Flag) {
			if f.Hidden {
				return
			}
			short := ""
			if f.Shorthand != "" {
				short = fmt.Sprintf("-%s, ", f.Shorthand)
			}
			def := ""
			if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "[]" {
				def = fmt.Sprintf(" [default: %s]", f.DefValue)
			}
			fmt.Printf("    %s--%s    %s%s\n", short, f.Name, f.Usage, def)
		})
		fmt.Println()
	}

	for _, sub := range cmd.Commands() {
		printCmdHelp(sub, prefix+cmd.Name()+" ")
	}
}

const helpAllFooter = `EXAMPLES
  konvu finding list --since 7d --assessment exploitable
  konvu finding list --severity critical --sort first_seen_at -o json
  konvu finding list --assessment exploitable --group-by repository
  konvu finding list --assessment not-assessed --count
  konvu finding list --source snyk
  konvu finding get abc-123 --include evidence --include logs
  konvu finding rate abc-123 agree --comment "Confirmed exploitable"
  konvu finding submit --repo github:org/repo --file snyk-findings.json
  konvu finding counts --group-by severity
  konvu finding questions
  konvu finding answer <question-id> --text "No: internal only (deploy/ingress.yaml, line 12)" --dry-run
  konvu vuln CVE-2024-1234 --include technical
  konvu metrics --since 90d --include trends --compare previous_period
  konvu dismiss --assessment false-positive --repo org/repo --dry-run
  konvu remediate list --kind sca
  konvu remediate list -q | xargs -n1 konvu remediate brief
  konvu remediate abc-123 --wait --timeout 15m
  konvu remediate status abc-123
  konvu inventory
  konvu inventory list -o json
  konvu inventory map .
  konvu inventory map history
  konvu inventory map show <run-id> -o json
  konvu inventory map diff <base-run> <head-run>
  konvu inventory show github:org/repo -o json
  konvu inventory -q | xargs -n1 konvu inventory show
  konvu principles list
  konvu principles list --status proposed -o json
  konvu principles guide
  konvu principles get <id> -o json
  konvu principles push --file principles.json --dry-run
  konvu principles accept <id> --dry-run
  konvu principles decline <id>

OUTPUT FORMATS
  Most commands support: -o json (structured), -o table (human), -o csv (finding list only)
  Finding and Inventory lists open a browser on interactive terminals unless an output option is set.
  Piped list output defaults to json; use -o table for a non-interactive human-readable table.
  Use -q/--quiet on finding lists for IDs and Inventory lists for repository selectors.

EXIT CODES
  0  Success
  1  General error
  2  Invalid arguments
  3  Not found
  4  Authentication failed`

func printHelpAll() {
	fmt.Println("konvu — Security vulnerability management")
	fmt.Println()
	for _, cmd := range rootCmd.Commands() {
		if cmd.Hidden {
			continue
		}
		fmt.Println(strings.ToUpper(cmd.Name()))
		printCmdHelp(cmd, "konvu ")
	}
	fmt.Println(helpAllFooter)
}

var helpAllCmd = &cobra.Command{
	Use:    "help-all",
	Short:  "Print full CLI reference",
	Hidden: true,
	Run: func(cmd *cobra.Command, args []string) {
		printHelpAll()
	},
}

func init() {
	rootCmd.PersistentPreRun = func(cmd *cobra.Command, args []string) {
		// Skip warning for skills commands (they handle their own logic)
		if cmd.Parent() != nil && cmd.Parent().Name() == "skills" {
			return
		}
		// Skip for help/version/completion commands
		if cmd.Name() == "help-all" || cmd.Name() == "help" || cmd.Name() == "version" {
			return
		}

		if skills.NeedsUpdate() && skills.InstalledHash() != "" {
			fmt.Fprintln(os.Stderr, "Skills update available — run 'konvu skills install' to update.")
		}
	}

	rootCmd.AddCommand(helpAllCmd)
}
