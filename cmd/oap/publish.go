package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/scm"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type publishOptions struct {
	runID          string
	repo           string
	remote         string
	branch         string
	baseBranch     string
	title          string
	body           string
	draft          bool
	publisherName  string
	publisherCmd   []string
	githubAPI      string
	githubRepo     string
	githubTokenEnv string
	verifyCmd      string
	mode           string
	assignee       string
	channel        string
	gateKind       string
	gateReason     string
	recordsDir     string
	auditLogPath   string
	stateDir       string
}

func newPublishCmd(rootOpts *rootOptions) *cobra.Command {
	var opts publishOptions
	cmd := &cobra.Command{
		Use:   "publish",
		Short: "Verify diff scope/checks and publish branch + Draft PR using host-only credentials",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPublishCmd(cmd, rootOpts, opts)
		},
	}

	cmd.Flags().StringVar(&opts.runID, "run", "", "run ID whose verified diff should be published")
	_ = cmd.MarkFlagRequired("run")
	cmd.Flags().StringVar(&opts.repo, "repo", "", "repository path or slug (defaults to recorded run repo)")
	cmd.Flags().StringVar(&opts.remote, "remote", "", "target git remote URL or local bare path")
	cmd.Flags().StringVar(&opts.branch, "branch", "", "head branch name (defaults to oap/<run-id>)")
	cmd.Flags().StringVar(&opts.baseBranch, "base", "", "base branch name (defaults to remote HEAD)")
	cmd.Flags().StringVar(&opts.title, "title", "", "pull request title")
	cmd.Flags().StringVar(&opts.body, "body", "", "pull request body")
	cmd.Flags().BoolVar(&opts.draft, "draft", true, "open pull request as draft")
	cmd.Flags().StringVar(&opts.publisherName, "publisher", "git-local", "SCM publisher backend (git-local|github|command)")
	cmd.Flags().StringArrayVar(&opts.publisherCmd, "publisher-cmd", nil, "plugin command argv when --publisher=command")
	cmd.Flags().StringVar(&opts.githubAPI, "github-api", "", "GitHub or GHES API base URL")
	cmd.Flags().StringVar(&opts.githubRepo, "github-repo", "", "GitHub owner/repo slug")
	cmd.Flags().StringVar(&opts.githubTokenEnv, "github-token-env", "GITHUB_TOKEN", "host env var name holding GitHub token")
	cmd.Flags().StringVar(&opts.verifyCmd, "verify", "", "override repo verification command executed without SCM credentials")
	cmd.Flags().StringVar(&opts.mode, "mode", "", "override governance mode (craft|chore)")
	cmd.Flags().StringVar(&opts.assignee, "assignee", "", "human assignee used for PacingBudget checks")
	cmd.Flags().StringVar(&opts.channel, "channel", "", "notification/publish channel name for rate pacing")
	cmd.Flags().StringVar(&opts.gateKind, "gate-kind", "", "require approved gate of kind (taste|accountability|meat_proxy)")
	cmd.Flags().StringVar(&opts.gateReason, "gate-reason", "", "reason when queuing a pending approval gate")
	cmd.Flags().StringVar(&opts.recordsDir, "records-dir", "", "optional directory for git-local PR records")
	cmd.Flags().StringVar(&opts.auditLogPath, "audit-log", "", "optional append-only JSONL audit log path")
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")

	return cmd
}

func runPublishCmd(cmd *cobra.Command, rootOpts *rootOptions, opts publishOptions) error {
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(opts.stateDir, backstop)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	var auditLog *security.AuditLog
	if strings.TrimSpace(opts.auditLogPath) != "" {
		auditLog, err = security.OpenAuditLog(opts.auditLogPath, backstop)
		if err != nil {
			return err
		}
	}

	var repoCfg domain.RepoConfig
	cfgLoaded := false
	if candidate := strings.TrimSpace(opts.repo); candidate != "" {
		if info, serr := os.Stat(candidate); serr == nil && info.IsDir() {
			repoCfg, _, err = sandbox.LoadRepoConfig(candidate, backstop)
			if err != nil {
				return err
			}
			cfgLoaded = true
		}
	}
	if !cfgLoaded {
		if storedRun, found, rerr := st.GetRun(cmd.Context(), strings.TrimSpace(opts.runID)); rerr != nil {
			return rerr
		} else if found {
			if candidate := strings.TrimSpace(storedRun.Repo); candidate != "" {
				if info, serr := os.Stat(candidate); serr == nil && info.IsDir() {
					repoCfg, _, err = sandbox.LoadRepoConfig(candidate, backstop)
					if err != nil {
						return err
					}
				}
			}
		}
	}

	pub, targetRepo, err := buildPublisher(opts, backstop)
	if err != nil {
		return err
	}

	pipe := &scm.PublishPipeline{
		Store:     st,
		Publisher: pub,
		Backstop:  backstop,
		AuditLog:  auditLog,
		Now:       func() time.Time { return time.Now().UTC() },
	}
	res, err := pipe.Execute(cmd.Context(), scm.PublishRequest{
		RunID:         strings.TrimSpace(opts.runID),
		Repo:          targetRepo,
		Remote:        strings.TrimSpace(opts.remote),
		Branch:        strings.TrimSpace(opts.branch),
		BaseBranch:    strings.TrimSpace(opts.baseBranch),
		Title:         opts.title,
		Body:          opts.body,
		Draft:         opts.draft,
		Mode:          domain.RunMode(strings.TrimSpace(opts.mode)),
		RepoConfig:    repoCfg,
		VerifyCommand: strings.TrimSpace(opts.verifyCmd),
		Assignee:      strings.TrimSpace(opts.assignee),
		Channel:       strings.TrimSpace(opts.channel),
		GateKind:      domain.GateKind(strings.TrimSpace(opts.gateKind)),
		GateReason:    opts.gateReason,
	})
	if err != nil {
		return err
	}
	if rootOpts.jsonOutput {
		return writeJSON(cmd.OutOrStdout(), res)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap publish %s: publisher=%s branch=%s pr=%s draft=%v verified=%v\n",
		res.RunID, res.Publisher, res.Branch, res.PR.URL, res.PR.Draft, res.Verified)
	return nil
}

func buildPublisher(opts publishOptions, backstop *security.SecretBackstop) (scm.Publisher, string, error) {
	switch strings.ToLower(strings.TrimSpace(opts.publisherName)) {
	case "", "git-local":
		return &scm.GitLocalPublisher{
			RecordsDir: strings.TrimSpace(opts.recordsDir),
			Backstop:   backstop,
		}, strings.TrimSpace(opts.repo), nil
	case "github":
		tokEnv := strings.TrimSpace(opts.githubTokenEnv)
		if tokEnv == "" {
			tokEnv = "GITHUB_TOKEN" //nolint:gosec // env var name holding host credential, never a secret literal (2026-12-11)
		}
		apiURL := strings.TrimSpace(opts.githubAPI)
		if apiURL == "" {
			apiURL = strings.TrimSpace(os.Getenv("GITHUB_API_URL"))
		}
		targetRepo := strings.TrimSpace(opts.githubRepo)
		if targetRepo == "" {
			targetRepo = strings.TrimSpace(opts.repo)
		}
		return &scm.GitHubPublisher{
			APIBaseURL:  apiURL,
			Token:       strings.TrimSpace(os.Getenv(tokEnv)),
			DefaultRepo: targetRepo,
			Backstop:    backstop,
		}, targetRepo, nil
	case "command":
		if len(opts.publisherCmd) == 0 {
			return nil, "", security.InvalidInputError("--publisher=command requires --publisher-cmd")
		}
		return &scm.CommandPublisher{
			Command:  append([]string(nil), opts.publisherCmd...),
			Backstop: backstop,
		}, strings.TrimSpace(opts.repo), nil
	default:
		return nil, "", security.InvalidInputError("unsupported --publisher backend")
	}
}
