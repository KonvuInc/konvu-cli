package skills

import (
	"crypto/sha256"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

//go:embed konvu-shared recipe-weekly-triage konvu-onboarding konvu-principles konvu-upload-principles konvu-decide-suggestions konvu-audit-principles konvu-review-pr-checks konvu-clear konvu-catalog konvu-security-book konvu-answer-questions
var embedded embed.FS

// SkillDir pairs an embed directory name with its install directory name, and carries what the
// login offer says about it.
type SkillDir struct {
	EmbedName   string
	InstallName string
	// Support marks reference material a user never invokes, so the offer does not name it.
	// Everything else must carry a Pitch: a skill installed without being mentioned is one the
	// user was asked to accept sight unseen.
	Support bool
	// Pitch is the offer's lines for this skill, printed as given.
	Pitch []string
}

// skillDirs lists the skills to embed and their install names.
var skillDirs = []SkillDir{
	{EmbedName: "konvu-shared", InstallName: "konvu-shared", Support: true},
	{
		EmbedName:   "recipe-weekly-triage",
		InstallName: "konvu-recipe-weekly-triage",
		Pitch: []string{
			"  Weekly Triage — guided review of your security findings with inline",
			"  rating, bulk dismiss, and ticket creation. Run it in Claude Code",
			"  with: /konvu-recipe-weekly-triage",
		},
	},
	{
		EmbedName:   "konvu-onboarding",
		InstallName: "konvu-onboarding",
		Pitch: []string{
			"  Konvu onboarding — write your first principle with your agent and see",
			"  how Konvu enforces it. Run it in Claude Code with: /konvu-onboarding",
		},
	},
	{
		EmbedName:   "konvu-principles",
		InstallName: "konvu-principles",
		Pitch: []string{
			"  Principles — pick a repo and a theme, draft the principle that matters most,",
			"  shape it together. Run it with: /konvu-principles",
		},
	},
	{
		EmbedName:   "konvu-upload-principles",
		InstallName: "konvu-upload-principles",
		Pitch: []string{
			"  Save principles you wrote to Konvu. Run it with: /konvu-upload-principles",
		},
	},
	{
		EmbedName:   "konvu-decide-suggestions",
		InstallName: "konvu-decide-suggestions",
		Pitch: []string{
			"  Decide on the principles Konvu suggested: checked against your code,",
			"  then accepted or declined as you pick. Run it with: /konvu-decide-suggestions",
		},
	},
	{
		EmbedName:   "konvu-audit-principles",
		InstallName: "konvu-audit-principles",
		Pitch: []string{
			"  Audit how your code enforces your active principles, and where it",
			"  doesn't (read-only). Run it with: /konvu-audit-principles",
		},
	},
	{
		EmbedName:   "konvu-review-pr-checks",
		InstallName: "konvu-review-pr-checks",
		Pitch: []string{
			"  Review what Konvu's PR check found on your pull requests, or on one PR",
			"  (read-only). Run it with: /konvu-review-pr-checks",
		},
	},
	{
		EmbedName:   "konvu-clear",
		InstallName: "konvu-clear",
		Pitch: []string{
			"  Make a PR Konvu Clear: fix what Konvu found that is real, dismiss what",
			"  is not, and re-check. Run it with: /konvu-clear <pr-url>",
		},
	},
	{
		EmbedName:   "konvu-catalog",
		InstallName: "konvu-catalog",
		Pitch: []string{
			"  Explore and fix your products, apps and components in Konvu, with a dry",
			"  run before any change. Run it with: /konvu-catalog",
		},
	},
	{
		EmbedName:   "konvu-security-book",
		InstallName: "konvu-security-book",
		Pitch: []string{
			"  Read your Security Book, and change the data behind it (company facts,",
			"  threat model, threat profiles) with a dry run first. Run it with: /konvu-security-book",
		},
	},
	{
		EmbedName:   "konvu-answer-questions",
		InstallName: "konvu-answer-questions",
		Pitch: []string{
			"  Answer the questions Konvu waits on: your agent looks in your code, sends only",
			"  what it can prove and asks you the rest. Run it with: /konvu-answer-questions",
		},
	},
}

var retiredSkillDirs = []string{
	"konvu-invariants",
	"konvu-upload-invariants",
	"konvu-audit-rules",
}

// SkillDirs returns the list of skill directories that are embedded.
func SkillDirs() []SkillDir {
	return skillDirs
}

var (
	embeddedHashOnce sync.Once
	embeddedHash     string
)

// ComputeEmbeddedHash returns a deterministic SHA-256 hex digest of all
// embedded skill files. Files are sorted by path to ensure determinism.
// The result is cached after the first call.
func ComputeEmbeddedHash() string {
	embeddedHashOnce.Do(func() {
		h := sha256.New()

		var paths []string
		fs.WalkDir(embedded, ".", func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			paths = append(paths, path)
			return nil
		})

		sort.Strings(paths)

		for _, p := range paths {
			data, err := embedded.ReadFile(p)
			if err != nil {
				continue
			}
			fmt.Fprintf(h, "%s\n%d\n", p, len(data))
			h.Write(data)
		}

		embeddedHash = fmt.Sprintf("%x", h.Sum(nil))
	})
	return embeddedHash
}

// installDirs returns the target directories for skill installation.
// Claude Code reads from ~/.claude/skills/ (primary).
// ~/.agents/skills/ is the cross-agent convention (Cursor, OpenCode, etc.).
func installDirs() ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("cannot determine home directory: %w", err)
	}
	return []string{
		filepath.Join(home, ".claude", "skills"),
		filepath.Join(home, ".agents", "skills"),
	}, nil
}

// InstallDir returns the primary skills directory (~/.claude/skills).
func InstallDir() (string, error) {
	dirs, err := installDirs()
	if err != nil {
		return "", err
	}
	return dirs[0], nil
}

const versionFileName = ".konvu-skills-version"

// InstalledHash reads the installed version hash from the primary directory,
// or returns "" if not found.
func InstalledHash() string {
	dir, err := InstallDir()
	if err != nil {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(dir, versionFileName))
	if err != nil {
		return ""
	}
	return string(data)
}

// NeedsUpdate returns true when the embedded skills differ from what is installed.
func NeedsUpdate() bool {
	return InstalledHash() != ComputeEmbeddedHash()
}

// Install extracts embedded skills to both ~/.claude/skills/ and ~/.agents/skills/.
// If force is false and the installed hash matches, it returns 0 files.
// Returns the number of skill directories written (per target).
func Install(force bool) (int, error) {
	if !force && !NeedsUpdate() {
		return 0, nil
	}

	dirs, err := installDirs()
	if err != nil {
		return 0, err
	}

	hash := ComputeEmbeddedHash()
	count := 0

	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return count, fmt.Errorf("cannot create %s: %w", dir, err)
		}
		for _, name := range retiredSkillDirs {
			if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
				return count, fmt.Errorf("removing old %s: %w", name, err)
			}
		}

		for _, sd := range skillDirs {
			destDir := filepath.Join(dir, sd.InstallName)

			// Remove old version if present.
			if err := os.RemoveAll(destDir); err != nil {
				return count, fmt.Errorf("removing old %s: %w", sd.InstallName, err)
			}

			err := fs.WalkDir(embedded, sd.EmbedName, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}

				rel, err := filepath.Rel(sd.EmbedName, path)
				if err != nil {
					return fmt.Errorf("computing relative path for %s: %w", path, err)
				}
				dest := filepath.Join(destDir, rel)

				if d.IsDir() {
					return os.MkdirAll(dest, 0o755)
				}

				data, err := embedded.ReadFile(path)
				if err != nil {
					return err
				}

				return os.WriteFile(dest, data, 0o644)
			})
			if err != nil {
				return count, fmt.Errorf("extracting %s to %s: %w", sd.EmbedName, dir, err)
			}
		}

		// Write version file per target directory.
		versionPath := filepath.Join(dir, versionFileName)
		if err := os.WriteFile(versionPath, []byte(hash), 0o644); err != nil {
			return count, fmt.Errorf("writing version file in %s: %w", dir, err)
		}

		count += len(skillDirs)
	}

	return count, nil
}
