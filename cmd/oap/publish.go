package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/auth"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/scm"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type publishOptions struct {
	runID                      string
	publicationID              string
	explicitPublicationID      bool
	resumeVerifyCommands       []string
	repo                       string
	remote                     string
	branch                     string
	baseBranch                 string
	title                      string
	body                       string
	draft                      bool
	publisherName              string
	publisherCmd               []string
	githubAPI                  string
	githubRepo                 string
	githubTokenEnv             string
	githubAppID                int64
	githubAppInstallID         int64
	githubAppKeyFile           string
	githubAppKeyEnv            string
	githubOAuthClientID        string
	githubOAuthClientSecretEnv string
	githubOAuthRefreshFile     string
	githubOAuthTokenEnv        string
	githubOAuthBaseURL         string
	verifyCmd                  string
	verifyRunner               string
	verifyRunnerCmd            []string
	mode                       string
	assignee                   string
	channel                    string
	gateKind                   string
	gateReason                 string
	recordsDir                 string
	auditLogPath               string
	stateDir                   string
	serverURL                  string
	tokenEnv                   string
	resourceCeilings           resourceCeilingFlags
}

func bindPublishFlags(cmd *cobra.Command, opts *publishOptions, requireRun bool) {
	cmd.Flags().StringVar(&opts.runID, "run", "", "run ID whose verified diff should be published")
	if requireRun {
		_ = cmd.MarkFlagRequired("run")
	}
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
	cmd.Flags().Int64Var(&opts.githubAppID, "github-app-id", 0, "optional GitHub App ID for installation token minting")
	cmd.Flags().Int64Var(&opts.githubAppInstallID, "github-app-installation-id", 0, "GitHub App installation ID")
	cmd.Flags().StringVar(&opts.githubAppKeyFile, "github-app-key-file", "", "path to GitHub App RSA private key PEM file")
	cmd.Flags().StringVar(&opts.githubAppKeyEnv, "github-app-key-env", "", "host env var holding GitHub App RSA private key PEM")
	cmd.Flags().StringVar(&opts.githubOAuthClientID, "github-oauth-client-id", "", "optional delegated GitHub OAuth / App client ID for user-to-server refresh")
	cmd.Flags().StringVar(&opts.githubOAuthClientSecretEnv, "github-oauth-client-secret-env", "", "host env var holding GitHub OAuth client secret")
	cmd.Flags().StringVar(&opts.githubOAuthRefreshFile, "github-oauth-refresh-token-file", "", "owner-only (0600) host file holding single-use GitHub OAuth refresh token (atomically updated on rotation)")
	cmd.Flags().StringVar(&opts.githubOAuthTokenEnv, "github-oauth-token-env", "", "optional host env var holding initial delegated user-to-server token")
	cmd.Flags().StringVar(&opts.githubOAuthBaseURL, "github-oauth-base-url", "", "GitHub OAuth base URL (defaults to https://github.com)")
	cmd.Flags().StringVar(&opts.verifyCmd, "verify", "", "additional repo verification command executed without SCM credentials (additive on base-branch .oap.yaml)")
	cmd.Flags().StringVar(&opts.verifyRunner, "verify-runner", "auto", "sandbox runner for publish verify (auto|docker|direct|command; docker mandatory for chore)")
	cmd.Flags().StringArrayVar(&opts.verifyRunnerCmd, "verify-runner-cmd", nil, "plugin command argv when --verify-runner=command")
	cmd.Flags().StringVar(&opts.mode, "mode", "", "assert governance mode matches persisted run mode (craft|chore)")
	cmd.Flags().StringVar(&opts.assignee, "assignee", "", "human assignee used for PacingBudget checks")
	cmd.Flags().StringVar(&opts.channel, "channel", "", "notification/publish channel name for rate pacing")
	cmd.Flags().StringVar(&opts.gateKind, "gate-kind", "", "require approved gate of kind (taste|accountability|meat_proxy)")
	cmd.Flags().StringVar(&opts.gateReason, "gate-reason", "", "reason when queuing a pending approval gate")
	cmd.Flags().StringVar(&opts.recordsDir, "records-dir", "", "optional directory for git-local PR records")
	cmd.Flags().StringVar(&opts.auditLogPath, "audit-log", "", "optional append-only JSONL audit log path")
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	cmd.Flags().StringVar(&opts.serverURL, "server", "", "optional remote oap server URL to pull run/diff/gates and sync publication receipts for host-side credentialed publish")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token when --server is set")
	bindResourceCeilingFlags(cmd, &opts.resourceCeilings)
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
	bindPublishFlags(cmd, &opts, true)
	cmd.AddCommand(newPublishStatusCmd(rootOpts))
	cmd.AddCommand(newPublishResumeCmd(rootOpts))
	cmd.AddCommand(newPublishCommentCmd(rootOpts))
	return cmd
}

func newPublishStatusCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		runID     string
		stateDir  string
		serverURL string
		tokenEnv  string
	)
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Inspect durable publication lifecycle state and receipts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			trimmedRun := strings.TrimSpace(runID)
			var pubs []domain.Publication
			if strings.TrimSpace(serverURL) != "" {
				if trimmedRun != "" {
					if _, err := domain.NewRunID(trimmedRun); err != nil {
						return security.InvalidInputError("invalid run id filter")
					}
				}
				tok, err := readOptionalEnvToken(tokenEnv)
				if err != nil {
					return err
				}
				pubs, err = listAllPublicationsPaged(8, func(limit int, hasCursor bool, beforeNs int64, beforeID string) ([]domain.Publication, error) {
					q := url.Values{}
					q.Set("limit", strconv.Itoa(limit))
					if trimmedRun != "" {
						q.Set("run_id", trimmedRun)
					}
					if hasCursor {
						q.Set("before_created_at_ns", strconv.FormatInt(beforeNs, 10))
						q.Set("before_id", beforeID)
					}
					var page []domain.Publication
					ferr := doControlRequest(cmd.Context(), serverURL, tok, http.MethodGet, "/api/v1/publications?"+q.Encode(), nil, &page)
					return page, ferr
				})
				if err != nil {
					return err
				}
			} else {
				backstop := security.NewSecretBackstop()
				st, err := store.OpenSQLite(stateDir, backstop)
				if err != nil {
					return err
				}
				defer func() { _ = st.Close() }()

				pubs, err = listAllPublicationsPaged(100, func(limit int, hasCursor bool, beforeNs int64, beforeID string) ([]domain.Publication, error) {
					return st.ListPublicationsPage(cmd.Context(), trimmedRun, limit, hasCursor, beforeNs, beforeID)
				})
				if err != nil {
					return err
				}
			}
			if pubs == nil {
				pubs = []domain.Publication{}
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), pubs)
			}
			if len(pubs) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "no publications recorded")
				return nil
			}
			for _, pub := range pubs {
				origin := ""
				if pub.OriginPublicationID != "" && pub.OriginPublicationID != pub.ID {
					origin = "\torigin=" + sanitizeStatusField(pub.OriginPublicationID)
				}
				pr := pub.PRURL
				if pr == "" {
					pr = pub.PRID
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\trun=%s\tstate=%s\tbranch=%s\tcommit=%s\tpr=%s\terr=%s%s\n",
					sanitizeStatusField(pub.ID),
					sanitizeStatusField(pub.RunID),
					sanitizeStatusField(string(pub.State)),
					sanitizeStatusField(pub.HeadBranch),
					sanitizeStatusField(pub.CommitSHA),
					sanitizeStatusField(pr),
					sanitizeStatusField(pub.LastError),
					origin)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&runID, "run", "", "optional run ID filter")
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	cmd.Flags().StringVar(&serverURL, "server", "", "optional remote oap server URL")
	cmd.Flags().StringVar(&tokenEnv, "token-env", "", "optional host env var holding control API bearer token")
	return cmd
}

func listAllPublicationsPaged(
	initialLimit int,
	fetch func(limit int, hasCursor bool, beforeNs int64, beforeID string) ([]domain.Publication, error),
) ([]domain.Publication, error) {
	// Cap total receipts (not request count) so remote 8-row pages and local 100-row
	// pages share the same upper bound and exact multiples like 80,000 complete cleanly.
	const maxPubStatusReceipts = 1_000_000
	pageLimit := initialLimit
	seen := make(map[string]struct{})
	var (
		pubs      []domain.Publication
		hasCursor bool
		beforeNs  int64
		beforeID  string
	)
	for {
		page, err := fetch(pageLimit, hasCursor, beforeNs, beforeID)
		if err != nil {
			// Go's JSON encoder HTML-escapes &, <, and > up to 6x; halve page size and retry
			// the same cursor so valid large receipts still fit under maxControlResponseBytes.
			if errors.Is(err, errControlResponseTooLarge) && pageLimit > 1 {
				pageLimit /= 2
				continue
			}
			return nil, err
		}
		if len(page) > pageLimit {
			return nil, security.UpstreamFailedError("control server does not support publication pagination")
		}
		added := 0
		for _, item := range page {
			if _, dup := seen[item.ID]; dup {
				continue
			}
			seen[item.ID] = struct{}{}
			if len(pubs) >= maxPubStatusReceipts {
				return nil, security.UpstreamFailedError("publication status pagination limit exceeded")
			}
			pubs = append(pubs, item)
			added++
		}
		if hasCursor && len(page) > 0 && added == 0 {
			return nil, security.UpstreamFailedError("control server repeated publication page during pagination")
		}
		if len(page) < pageLimit {
			slices.SortFunc(pubs, func(a, b domain.Publication) int {
				if c := b.UpdatedAt.Compare(a.UpdatedAt); c != 0 {
					return c
				}
				return cmp.Compare(b.ID, a.ID)
			})
			return pubs, nil
		}
		last := page[len(page)-1]
		if last.ID == "" || last.CreatedAt.IsZero() {
			slices.SortFunc(pubs, func(a, b domain.Publication) int {
				if c := b.UpdatedAt.Compare(a.UpdatedAt); c != 0 {
					return c
				}
				return cmp.Compare(b.ID, a.ID)
			})
			return pubs, nil
		}
		hasCursor = true
		beforeNs = last.CreatedAt.UTC().UnixNano()
		beforeID = last.ID
	}
}

func sanitizeStatusField(s string) string {
	for _, r := range s {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return strconv.Quote(s)
		}
	}
	return s
}

func newPublishResumeCmd(rootOpts *rootOptions) *cobra.Command {
	var opts publishOptions
	cmd := &cobra.Command{
		Use:   "resume",
		Short: "Reconcile and resume an interrupted publication from durable state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			backstop := security.NewSecretBackstop()
			st, err := store.OpenSQLite(opts.stateDir, backstop)
			if err != nil {
				return err
			}
			var target domain.Publication
			pubID := strings.TrimSpace(opts.publicationID)
			runID := strings.TrimSpace(opts.runID)
			if pubID != "" {
				foundPub, ok, gerr := st.GetPublicationByID(cmd.Context(), pubID)
				_ = st.Close()
				if gerr != nil {
					return gerr
				}
				if !ok {
					return security.InvalidInputError("publication not found to resume")
				}
				if runID != "" && foundPub.RunID != runID {
					return security.InvalidInputError("publication run_id does not match --run")
				}
				target = foundPub
			} else {
				if runID == "" {
					_ = st.Close()
					return security.InvalidInputError("publish resume requires --run or --publication")
				}
				pubs, listErr := st.ListPublications(cmd.Context(), runID)
				_ = st.Close()
				if listErr != nil {
					return listErr
				}
				if len(pubs) == 0 {
					return security.InvalidInputError("no publication found to resume for run")
				}
				target = selectPublicationToResume(pubs)
			}

			opts.runID = target.RunID
			opts.publicationID = target.ID
			opts.explicitPublicationID = pubID != ""
			if target.OriginPublicationID != "" {
				if !cmd.Flags().Changed("repo") || strings.TrimSpace(opts.repo) == "" {
					return security.InvalidInputError("resuming an imported publication receipt requires explicit non-empty --repo")
				}
				if !cmd.Flags().Changed("remote") || strings.TrimSpace(opts.remote) == "" {
					return security.InvalidInputError("resuming an imported publication receipt requires explicit non-empty --remote")
				}
				if !cmd.Flags().Changed("base") || strings.TrimSpace(opts.baseBranch) == "" {
					return security.InvalidInputError("resuming an imported publication receipt requires explicit non-empty --base")
				}
				if !cmd.Flags().Changed("branch") || strings.TrimSpace(opts.branch) == "" {
					return security.InvalidInputError("resuming an imported publication receipt requires explicit non-empty --branch")
				}
				if target.Publisher == "github" {
					if !cmd.Flags().Changed("github-repo") || strings.TrimSpace(opts.githubRepo) == "" {
						return security.InvalidInputError("resuming an imported github publication receipt requires explicit non-empty --github-repo")
					}
					if target.APIBaseURL != "" && (!cmd.Flags().Changed("github-api") || strings.TrimSpace(opts.githubAPI) == "") {
						return security.InvalidInputError("resuming an imported github publication receipt requires explicit non-empty --github-api")
					}
				}
			} else {
				if !cmd.Flags().Changed("repo") && target.Repo != "" {
					opts.repo = target.Repo
				}
				if !cmd.Flags().Changed("remote") && target.Remote != "" {
					opts.remote = target.Remote
				}
				if !cmd.Flags().Changed("base") && target.BaseBranch != "" {
					opts.baseBranch = target.BaseBranch
				}
				if !cmd.Flags().Changed("branch") && target.HeadBranch != "" {
					opts.branch = target.HeadBranch
				}
				if !cmd.Flags().Changed("github-api") && target.APIBaseURL != "" {
					opts.githubAPI = target.APIBaseURL
				}
				if !cmd.Flags().Changed("github-repo") && target.Publisher == "github" && target.Repo != "" {
					opts.githubRepo = target.Repo
				}
				if !cmd.Flags().Changed("records-dir") && target.RecordsDir != "" {
					opts.recordsDir = target.RecordsDir
				}
				if !cmd.Flags().Changed("verify-runner") && target.VerifyRunner != "" {
					opts.verifyRunner = target.VerifyRunner
				}
				if !cmd.Flags().Changed("verify") && len(target.VerifyCommands) > 0 {
					opts.resumeVerifyCommands = append([]string(nil), target.VerifyCommands...)
				}
				if !cmd.Flags().Changed("channel") && target.Channel != "" {
					opts.channel = target.Channel
				}
				if !cmd.Flags().Changed("title") && target.Title != "" {
					opts.title = target.Title
				}
				if !cmd.Flags().Changed("body") && target.Body != "" {
					opts.body = target.Body
				}
				if !cmd.Flags().Changed("draft") {
					opts.draft = target.Draft
				}
				if !cmd.Flags().Changed("publisher") && target.Publisher != "" {
					opts.publisherName = target.Publisher
				}
				if !cmd.Flags().Changed("gate-kind") && target.GateKind != "" {
					opts.gateKind = string(target.GateKind)
				}
			}
			return runPublishCmd(cmd, rootOpts, opts)
		},
	}
	bindPublishFlags(cmd, &opts, false)
	cmd.Flags().StringVar(&opts.publicationID, "publication", "", "specific durable publication ID to reconcile and resume")
	return cmd
}

func selectPublicationToResume(pubs []domain.Publication) domain.Publication {
	// Prefer the newest non-terminal in-flight publication; fall back to newest recorded receipt.
	for _, pub := range pubs {
		if pub.State == domain.PublicationStatePushPending ||
			pub.State == domain.PublicationStatePushed ||
			pub.State == domain.PublicationStatePRPending ||
			pub.State == domain.PublicationStateReconciliationRequired {
			return pub
		}
	}
	for _, pub := range pubs {
		if pub.State != domain.PublicationStatePublished {
			return pub
		}
	}
	return pubs[0]
}

func runPublishCmd(cmd *cobra.Command, rootOpts *rootOptions, opts publishOptions) error {
	backstop := security.NewSecretBackstop()
	st, err := store.OpenSQLite(opts.stateDir, backstop)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	// Host-pull remote publish: fetch run/diff/gates from remote oap server (receipts sync back after execute).
	// into host SQLite while keeping all SCM push credentials strictly on the host.
	// If resuming a validated, already-published local receipt, skip remote diff sync so
	// idempotent receipt retrieval still succeeds after server-side retention pruning.
	// If resuming an interrupted local publication (--publication), allow a verified local
	// diff matching localPub.PatchSHA256 when the remote server has already pruned its diff.
	skipRemoteSync := false
	expectedLocalPatchSHA := ""
	if pubID := strings.TrimSpace(opts.publicationID); pubID != "" {
		if localPub, found, perr := st.GetPublicationByID(cmd.Context(), pubID); perr == nil &&
			found &&
			localPub.RunID == strings.TrimSpace(opts.runID) {
			if localPub.State == domain.PublicationStatePublished {
				if _, runFound, rerr := st.GetRun(cmd.Context(), localPub.RunID); rerr == nil && runFound {
					skipRemoteSync = true
				}
			} else if opts.explicitPublicationID {
				expectedLocalPatchSHA = strings.TrimSpace(localPub.PatchSHA256)
			}
		}
	}
	var serverToken string
	hasRemoteServer := strings.TrimSpace(opts.serverURL) != ""
	if hasRemoteServer {
		var terr error
		serverToken, terr = readOptionalEnvToken(opts.tokenEnv)
		if terr != nil {
			return terr
		}
		if !skipRemoteSync {
			if serr := syncRemoteRunForHostPublish(cmd.Context(), st, opts.serverURL, serverToken, strings.TrimSpace(opts.runID), expectedLocalPatchSHA); serr != nil {
				return serr
			}
		}
	}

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

	hostCeilings, err := resolveResourceCeilings(cmd, opts.resourceCeilings)
	if err != nil {
		return err
	}

	pub, targetRepo, err := buildPublisher(cmd, opts, backstop)
	if err != nil {
		return err
	}

	trimmedRunID := strings.TrimSpace(opts.runID)

	pipe := &scm.PublishPipeline{
		Store:     st,
		Publisher: pub,
		Backstop:  backstop,
		AuditLog:  auditLog,
		Now:       func() time.Time { return time.Now().UTC() },
	}
	res, err := pipe.Execute(cmd.Context(), scm.PublishRequest{
		RunID:               trimmedRunID,
		ResumePublicationID: strings.TrimSpace(opts.publicationID),
		Repo:                targetRepo,
		Remote:              strings.TrimSpace(opts.remote),
		Branch:              strings.TrimSpace(opts.branch),
		BaseBranch:          strings.TrimSpace(opts.baseBranch),
		Title:               opts.title,
		Body:                opts.body,
		Draft:               opts.draft,
		Mode:                domain.RunMode(strings.TrimSpace(opts.mode)),
		RepoConfig:          repoCfg,
		VerifyCommand:       strings.TrimSpace(opts.verifyCmd),
		VerifyCommands:      append([]string(nil), opts.resumeVerifyCommands...),
		VerifyRunner:        strings.TrimSpace(opts.verifyRunner),
		VerifyRunnerCmd:     append([]string(nil), opts.verifyRunnerCmd...),
		ResourceCeilings:    hostCeilings,
		Assignee:            strings.TrimSpace(opts.assignee),
		Channel:             strings.TrimSpace(opts.channel),
		GateKind:            domain.GateKind(strings.TrimSpace(opts.gateKind)),
		GateReason:          opts.gateReason,
	})
	if hasRemoteServer && !res.ImportedReceipt {
		syncPublicationReceiptsToServer(cmd, st, opts.serverURL, serverToken, res.PublicationID)
	}
	if err != nil {
		if errors.Is(err, security.ErrGateBlocked) && res.BlockedGateID != "" {
			approveHint := fmt.Sprintf("oap gate approve --state-dir %s %s --by REVIEWER", shellSingleQuote(opts.stateDir), res.BlockedGateID)
			if rootOpts.jsonOutput {
				_ = writeJSON(cmd.OutOrStdout(), map[string]any{
					"error":           err.Error(),
					"run_id":          res.RunID,
					"blocked_gate_id": res.BlockedGateID,
					"intent_digest":   res.IntentDigest,
					"state_dir":       opts.stateDir,
					"remote_server":   strings.TrimSpace(opts.serverURL) != "",
					"approve_command": approveHint,
				})
				return exitError{code: 1, err: err}
			}
			if strings.TrimSpace(opts.serverURL) != "" {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "pending gate %s queued in host state-dir %s (remote --server does not sync gates); approve with: %s\n",
					res.BlockedGateID, shellSingleQuote(opts.stateDir), approveHint)
			} else {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "pending gate %s queued; approve with: %s\n",
					res.BlockedGateID, approveHint)
			}
		}
		return err
	}
	if rootOpts.jsonOutput {
		return writeJSON(cmd.OutOrStdout(), res)
	}
	pr := res.PR.URL
	if pr == "" {
		pr = res.PR.ID
	}
	if res.ImportedReceipt {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap publish %s: publisher=%s branch=%s pr=%s draft=%v verified=%v imported_receipt=true\n",
			res.RunID, res.Publisher, res.Branch, pr, res.PR.Draft, res.Verified)
		return nil
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap publish %s: publisher=%s branch=%s pr=%s draft=%v verified=%v\n",
		res.RunID, res.Publisher, res.Branch, pr, res.PR.Draft, res.Verified)
	return nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sanitizeRemoteForReceipt(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.User == nil {
		return trimmed
	}
	u.User = nil
	return u.String()
}

func syncPublicationReceiptsToServer(
	cmd *cobra.Command,
	st store.Store,
	serverURL, token, resultPubID string,
) {
	pubID := strings.TrimSpace(resultPubID)
	if pubID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pub, found, err := st.GetPublicationByID(ctx, pubID)
	if err != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: failed to load local publication receipt %s for control server sync: %s\n", pubID, err.Error())
		return
	}
	if !found || pub.OriginPublicationID != "" {
		return
	}
	receipt := pub
	receipt.ReservationID = ""
	receipt.RecordsDir = ""
	receipt.OriginPublicationID = ""
	receipt.Remote = sanitizeRemoteForReceipt(receipt.Remote)
	if err := receipt.Validate(); err != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: refused to sync invalid publication receipt %s to control server\n", receipt.ID)
		return
	}
	if err := receipt.ValidateReceiptTargets(); err != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: refused to sync unsafe publication receipt %s to control server: target or URL failed validation\n", receipt.ID)
		return
	}
	if err := doControlRequest(ctx, serverURL, token, http.MethodPost, "/api/v1/publications", receipt, nil); err != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: failed to sync publication receipt %s to control server: %s\n", receipt.ID, err.Error())
	}
}

func syncRemoteRunForHostPublish(ctx context.Context, st store.Store, serverURL, token, runID, expectedLocalPatchSHA string) error {
	if _, err := domain.NewRunID(runID); err != nil {
		return security.InvalidInputError("invalid run id for remote publish")
	}
	runPath := "/api/v1/runs/" + url.PathEscape(runID)

	var remoteRun domain.Run
	if err := doControlRequest(ctx, serverURL, token, http.MethodGet, runPath, nil, &remoteRun); err != nil {
		return err
	}
	if remoteRun.ID != runID {
		return security.InvalidInputError("remote run id mismatch")
	}
	if remoteRun.Status != domain.RunStatusSucceeded {
		return security.GateBlockedError("only succeeded runs may be published")
	}

	statusCode, patch, err := doControlRawRequest(ctx, serverURL, token, http.MethodGet, runPath+"/diff")
	if err != nil {
		return err
	}
	useVerifiedLocalDiff := false
	if statusCode != http.StatusOK || len(patch) == 0 {
		if statusCode == http.StatusNotFound && expectedLocalPatchSHA != "" {
			existingDiff, hasLocalDiff, derr := st.GetDiff(ctx, runID)
			if derr != nil {
				return derr
			}
			if hasLocalDiff && len(bytes.TrimSpace(existingDiff)) > 0 {
				sum := sha256.Sum256(existingDiff)
				if hex.EncodeToString(sum[:]) == expectedLocalPatchSHA {
					patch = existingDiff
					useVerifiedLocalDiff = true
				}
			}
		}
		if !useVerifiedLocalDiff {
			return security.InvalidInputError("remote run has no verified diff to publish")
		}
	}

	var remoteGates []domain.Gate
	if err := doControlRequest(ctx, serverURL, token, http.MethodGet,
		"/api/v1/gates?run_id="+url.QueryEscape(runID), nil, &remoteGates); err != nil {
		return err
	}

	localRun, found, err := st.GetRun(ctx, runID)
	if err != nil {
		return err
	}
	if !found {
		if err := st.CreateRun(ctx, remoteRun); err != nil {
			return err
		}
	} else {
		if localRun.Mode != remoteRun.Mode {
			return security.GateBlockedError("local run mode conflicts with remote server run mode")
		}
		if !localRun.Status.IsTerminal() && remoteRun.Status != localRun.Status {
			if err := st.UpdateRun(ctx, remoteRun); err != nil {
				return err
			}
		}
	}
	if !useVerifiedLocalDiff {
		if found {
			existingDiff, hasLocalDiff, derr := st.GetDiff(ctx, runID)
			if derr != nil {
				return derr
			}
			if hasLocalDiff && len(existingDiff) > 0 && !bytes.Equal(existingDiff, patch) {
				return security.GateBlockedError("local run diff conflicts with remote server run diff")
			}
		}
		if err := st.SaveDiff(ctx, runID, patch); err != nil {
			return err
		}
	}
	for _, g := range remoteGates {
		if g.RunID != runID {
			continue
		}
		localGate, gFound, gErr := st.GetGate(ctx, g.ID)
		if gErr != nil {
			return gErr
		}
		if !gFound {
			if err := st.CreateGate(ctx, g); err != nil {
				return err
			}
			continue
		}
		if localGate.Decision == domain.GateDecisionPending && g.Decision.IsTerminal() {
			if _, err := st.ResolveGate(ctx, g.ID, g.Decision, g.ResolvedBy, g.ResolutionNote, g.ResolvedAt); err != nil {
				return err
			}
		}
	}
	return nil
}

func buildPublisher(cmd *cobra.Command, opts publishOptions, backstop *security.SecretBackstop) (scm.Publisher, string, error) {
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
		pub := &scm.GitHubPublisher{
			APIBaseURL:  apiURL,
			DefaultRepo: targetRepo,
			Backstop:    backstop,
		}
		explicitTokenEnv := cmd != nil && cmd.Flags().Changed("github-token-env")
		tokProvider, perr := buildGitHubTokenProvider(opts, apiURL, explicitTokenEnv)
		if perr != nil {
			return nil, "", perr
		}
		if tokProvider != nil {
			pub.TokenProvider = tokProvider
		} else {
			pub.Token = strings.TrimSpace(os.Getenv(tokEnv))
		}
		return pub, targetRepo, nil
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

func buildGitHubTokenProvider(opts publishOptions, apiURL string, explicitTokenEnv bool) (func(context.Context) (string, error), error) {
	appID := opts.githubAppID
	installID := opts.githubAppInstallID
	keyPath := strings.TrimSpace(opts.githubAppKeyFile)
	keyEnv := strings.TrimSpace(opts.githubAppKeyEnv)
	oauthClientID := strings.TrimSpace(opts.githubOAuthClientID)
	refreshFile := strings.TrimSpace(opts.githubOAuthRefreshFile)

	hasExplicitApp := appID > 0 || installID > 0 || keyPath != "" || keyEnv != ""
	hasExplicitOAuth := oauthClientID != "" ||
		refreshFile != "" ||
		strings.TrimSpace(opts.githubOAuthTokenEnv) != ""
	if explicitTokenEnv && (hasExplicitApp || hasExplicitOAuth) {
		return nil, security.InvalidInputError("cannot combine --github-token-env with --github-app-* or --github-oauth-* token sources")
	}
	if explicitTokenEnv {
		// Explicit --github-token-env must never be silently overridden by ambient App/OAuth env vars.
		return nil, nil
	}
	if hasExplicitApp && hasExplicitOAuth {
		return nil, security.InvalidInputError("cannot combine --github-app-* and --github-oauth-* token sources")
	}

	// Only consult ambient OAP_GITHUB_APP_* environment defaults when explicit OAuth flags
	// are absent, and only consult OAP_GITHUB_APP_KEY_FILE when neither --github-app-key-file
	// nor --github-app-key-env was supplied on the command line.
	if !hasExplicitOAuth {
		if appID == 0 {
			if raw := strings.TrimSpace(os.Getenv("OAP_GITHUB_APP_ID")); raw != "" {
				parsed, err := strconv.ParseInt(raw, 10, 64)
				if err != nil {
					return nil, security.InvalidInputError("invalid OAP_GITHUB_APP_ID")
				}
				appID = parsed
			}
		}
		if installID == 0 {
			if raw := strings.TrimSpace(os.Getenv("OAP_GITHUB_APP_INSTALLATION_ID")); raw != "" {
				parsed, err := strconv.ParseInt(raw, 10, 64)
				if err != nil {
					return nil, security.InvalidInputError("invalid OAP_GITHUB_APP_INSTALLATION_ID")
				}
				installID = parsed
			}
		}
		if keyPath == "" && keyEnv == "" {
			keyPath = strings.TrimSpace(os.Getenv("OAP_GITHUB_APP_KEY_FILE"))
		}
	}
	if !hasExplicitApp && oauthClientID == "" {
		oauthClientID = strings.TrimSpace(os.Getenv("OAP_GITHUB_OAUTH_CLIENT_ID"))
	}

	hasApp := appID > 0 || installID > 0 || keyPath != "" || keyEnv != ""
	hasOAuth := oauthClientID != "" || refreshFile != "" || strings.TrimSpace(opts.githubOAuthTokenEnv) != ""
	if hasApp && hasOAuth {
		return nil, security.InvalidInputError("cannot combine --github-app-* and --github-oauth-* token sources")
	}

	if hasApp {
		var pemBytes []byte
		if keyPath != "" {
			absKey, err := filepath.Abs(keyPath)
			if err != nil {
				return nil, security.InvalidInputError("cannot resolve github app private key path")
			}
			if err := security.VerifyPathWithinRoot(filepath.Dir(absKey), filepath.Base(absKey)); err != nil {
				return nil, err
			}
			raw, err := os.ReadFile(absKey) //nolint:gosec // symlink-verified host GitHub App PEM key file (2026-12-15)
			if err != nil {
				return nil, security.InvalidInputError("cannot read github app private key file")
			}
			pemBytes = raw
		} else if keyEnv := strings.TrimSpace(opts.githubAppKeyEnv); keyEnv != "" {
			pemBytes = []byte(os.Getenv(keyEnv))
		}
		prov, err := auth.NewGitHubAppTokenProvider(auth.GitHubAppConfig{
			AppID:          appID,
			InstallationID: installID,
			PrivateKeyPEM:  pemBytes,
			APIBaseURL:     apiURL,
		})
		if err != nil {
			return nil, err
		}
		return prov.Token, nil
	}

	if hasOAuth {
		secret, err := readOptionalEnvToken(opts.githubOAuthClientSecretEnv)
		if err != nil {
			return nil, err
		}
		var (
			refreshTok string
			onRefresh  func(string, string, time.Time) error
		)
		if refreshFile != "" {
			absRefresh, rerr := filepath.Abs(refreshFile)
			if rerr != nil {
				return nil, security.InvalidInputError("cannot resolve github oauth refresh token file path")
			}
			refreshTok, rerr = readOwnerOnlyTokenFile(absRefresh)
			if rerr != nil {
				return nil, rerr
			}
			onRefresh = func(_, rotatedRefresh string, _ time.Time) error {
				return writeOwnerOnlyTokenFileAtomic(absRefresh, rotatedRefresh)
			}
		}
		initTok, err := readOptionalEnvToken(opts.githubOAuthTokenEnv)
		if err != nil {
			return nil, err
		}
		baseURL := strings.TrimSpace(opts.githubOAuthBaseURL)
		if baseURL == "" {
			baseURL = strings.TrimSpace(os.Getenv("GITHUB_OAUTH_BASE_URL"))
		}
		prov, err := auth.NewGitHubUserTokenProvider(auth.GitHubUserTokenConfig{
			ClientID:       oauthClientID,
			ClientSecret:   secret,
			InitialToken:   initTok,
			RefreshToken:   refreshTok,
			OAuthBaseURL:   baseURL,
			OnTokenRefresh: onRefresh,
		})
		if err != nil {
			return nil, err
		}
		return prov.Token, nil
	}
	return nil, nil
}

func readOwnerOnlyTokenFile(absPath string) (string, error) {
	if err := security.VerifyPathWithinRoot(filepath.Dir(absPath), filepath.Base(absPath)); err != nil {
		return "", err
	}
	info, err := os.Lstat(absPath)
	if err != nil {
		return "", security.InvalidInputError("cannot inspect github oauth refresh token file")
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return "", security.InvalidInputError("github oauth refresh token file must be regular and owner-only (0600)")
	}
	raw, err := os.ReadFile(absPath) //nolint:gosec // symlink- and permission-verified host refresh token file (2026-12-15)
	if err != nil {
		return "", security.InvalidInputError("cannot read github oauth refresh token file")
	}
	tok := strings.TrimRight(string(raw), "\r\n")
	if strings.ContainsAny(tok, "\r\n\x00") {
		return "", security.InvalidInputError("github oauth refresh token file contains control characters")
	}
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return "", security.InvalidInputError("github oauth refresh token file is empty")
	}
	return tok, nil
}

func writeOwnerOnlyTokenFileAtomic(absPath, token string) error {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\x00") {
		return security.InvalidInputError("refusing to persist malformed github oauth refresh token")
	}
	dir := filepath.Dir(absPath)
	if err := security.VerifyPathWithinRoot(dir, filepath.Base(absPath)); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".oap-rft-*")
	if err != nil {
		return security.InvalidInputError("cannot persist rotated github oauth refresh token")
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return security.InvalidInputError("cannot set permissions on rotated github oauth refresh token file")
	}
	if _, err := tmp.WriteString(trimmed + "\n"); err != nil {
		_ = tmp.Close()
		return security.InvalidInputError("cannot write rotated github oauth refresh token file")
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return security.InvalidInputError("cannot sync rotated github oauth refresh token file")
	}
	if err := tmp.Close(); err != nil {
		return security.InvalidInputError("cannot close rotated github oauth refresh token file")
	}
	if err := os.Rename(tmpName, absPath); err != nil {
		return security.InvalidInputError("cannot commit rotated github oauth refresh token file")
	}
	cleanupTmp = false
	dirHandle, err := os.Open(dir) //nolint:gosec // symlink-verified parent directory opened read-only for rename durability sync (2026-12-15)
	if err != nil {
		return security.InvalidInputError("cannot open directory to sync rotated github oauth refresh token file")
	}
	syncErr := dirHandle.Sync()
	closeErr := dirHandle.Close()
	if syncErr != nil || closeErr != nil {
		return security.InvalidInputError("cannot sync rotated github oauth refresh token directory")
	}
	return nil
}
