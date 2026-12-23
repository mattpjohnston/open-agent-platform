package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/scm"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

const maxCommentBodyFileBytes = 64 << 10

type publishCommentOptions struct {
	publishOptions
	ghBin             string
	githubHost        string
	prNumber          int
	issueNumber       int
	prID              string
	bodyFile          string
	statusState       string
	commitSHA         string
	statusContext     string
	statusDescription string
	statusTargetURL   string
	redactSecrets     bool
	dryRun            bool
}

func newPublishCommentCmd(rootOpts *rootOptions) *cobra.Command {
	var opts publishCommentOptions
	cmd := &cobra.Command{
		Use:   "comment",
		Short: "Post host-side PR/issue comments and optional commit status feedback with secret redaction",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runPublishCommentCmd(cmd, rootOpts, opts)
		},
	}

	cmd.Flags().StringVar(&opts.publisherName, "publisher", "gh", "host-side comment backend (gh|github|git-local|command)")
	cmd.Flags().StringVar(&opts.ghBin, "gh-bin", "gh", "gh CLI binary path when --publisher=gh")
	cmd.Flags().StringVar(&opts.githubHost, "github-host", "", "optional GitHub or GHES hostname for --publisher=gh (derived from --github-api or trusted local receipt when omitted)")
	cmd.Flags().StringArrayVar(&opts.publisherCmd, "publisher-cmd", nil, "plugin command argv when --publisher=command")
	cmd.Flags().StringVar(&opts.repo, "repo", "", "repository owner/repo slug or path")
	cmd.Flags().StringVar(&opts.remote, "remote", "", "optional remote target for git-local or command publisher")
	cmd.Flags().StringVar(&opts.githubAPI, "github-api", "", "GitHub or GHES API base URL when --publisher=github")
	cmd.Flags().StringVar(&opts.githubRepo, "github-repo", "", "GitHub owner/repo slug")
	cmd.Flags().StringVar(&opts.githubTokenEnv, "github-token-env", "GITHUB_TOKEN", "host env var name holding GitHub token")
	cmd.Flags().Int64Var(&opts.githubAppID, "github-app-id", 0, "optional GitHub App ID for installation token minting")
	cmd.Flags().Int64Var(&opts.githubAppInstallID, "github-app-installation-id", 0, "GitHub App installation ID")
	cmd.Flags().StringVar(&opts.githubAppKeyFile, "github-app-key-file", "", "path to GitHub App RSA private key PEM file")
	cmd.Flags().StringVar(&opts.githubAppKeyEnv, "github-app-key-env", "", "host env var holding GitHub App RSA private key PEM")
	cmd.Flags().StringVar(&opts.githubOAuthClientID, "github-oauth-client-id", "", "optional delegated GitHub OAuth / App client ID")
	cmd.Flags().StringVar(&opts.githubOAuthClientSecretEnv, "github-oauth-client-secret-env", "", "host env var holding GitHub OAuth client secret")
	cmd.Flags().StringVar(&opts.githubOAuthRefreshFile, "github-oauth-refresh-token-file", "", "owner-only (0600) host file holding single-use GitHub OAuth refresh token")
	cmd.Flags().StringVar(&opts.githubOAuthTokenEnv, "github-oauth-token-env", "", "optional host env var holding initial delegated user-to-server token")
	cmd.Flags().StringVar(&opts.githubOAuthBaseURL, "github-oauth-base-url", "", "GitHub OAuth base URL (defaults to https://github.com)")
	cmd.Flags().StringVar(&opts.recordsDir, "records-dir", "", "optional directory for git-local comment/status records")
	cmd.Flags().StringVar(&opts.runID, "run", "", "optional run ID to load summary/receipt context from local state-dir or remote --server")
	cmd.Flags().StringVar(&opts.publicationID, "publication", "", "optional publication ID to resolve PR target and commit SHA")
	cmd.Flags().IntVar(&opts.prNumber, "pr", 0, "target pull request number")
	cmd.Flags().IntVar(&opts.issueNumber, "issue", 0, "target issue number")
	cmd.Flags().StringVar(&opts.prID, "pr-id", "", "optional PR identifier for git-local/command publishers")
	cmd.Flags().StringVar(&opts.body, "body", "", "comment body text")
	cmd.Flags().StringVar(&opts.bodyFile, "body-file", "", "path to file containing comment body text")
	cmd.Flags().StringVar(&opts.statusState, "status-state", "", "optional commit status state (pending|success|failure|error)")
	cmd.Flags().StringVar(&opts.commitSHA, "commit-sha", "", "target commit SHA for --status-state (defaults to publication commit_sha when --run/--publication is set)")
	cmd.Flags().StringVar(&opts.statusContext, "status-context", "oap/verify", "commit status context label")
	cmd.Flags().StringVar(&opts.statusDescription, "status-description", "", "commit status description (max 140 chars)")
	cmd.Flags().StringVar(&opts.statusTargetURL, "status-target-url", "", "optional http(s) URL linked from commit status")
	cmd.Flags().BoolVar(&opts.redactSecrets, "redact-secrets", true, "redact detected secret patterns before posting (set false to fail closed on any secret)")
	cmd.Flags().BoolVar(&opts.dryRun, "dry-run", false, "validate and redact comment/status without invoking external forge or writing records")
	cmd.Flags().StringVar(&opts.auditLogPath, "audit-log", "", "optional append-only JSONL audit log path")
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	cmd.Flags().StringVar(&opts.serverURL, "server", "", "optional remote oap server URL to inspect run/publication metadata")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token when --server is set")
	return cmd
}

func flagChanged(cmd *cobra.Command, name string) bool {
	return cmd != nil && cmd.Flags().Changed(name)
}

func sameTargetRepo(a, b string) bool {
	ta := strings.TrimSpace(a)
	tb := strings.TrimSpace(b)
	if ta == "" || tb == "" {
		return ta == tb
	}
	if _, _, errA := domain.ParseGitHubRepoSlug(ta); errA == nil {
		if _, _, errB := domain.ParseGitHubRepoSlug(tb); errB == nil {
			return strings.EqualFold(ta, tb)
		}
	}
	if scm.IsRemoteURLOrSCP(ta) || scm.IsRemoteURLOrSCP(tb) {
		return strings.TrimRight(ta, "/") == strings.TrimRight(tb, "/")
	}
	return sameLocalDir(ta, tb)
}

func sameLocalDir(a, b string) bool {
	ta := strings.TrimSpace(a)
	tb := strings.TrimSpace(b)
	if ta == "" || tb == "" {
		return ta == tb
	}
	absA, errA := filepath.Abs(ta)
	if errA != nil {
		absA = filepath.Clean(ta)
	}
	absB, errB := filepath.Abs(tb)
	if errB != nil {
		absB = filepath.Clean(tb)
	}
	return filepath.Clean(absA) == filepath.Clean(absB)
}

func isExplicitRelativePath(raw string) bool {
	t := strings.TrimSpace(raw)
	return t == "." || t == ".." || strings.HasPrefix(t, "./") || strings.HasPrefix(t, "../")
}

func isUnresolvedLocalPath(raw string) bool {
	t := strings.TrimSpace(raw)
	if t == "" {
		return false
	}
	if scm.IsRemoteURLOrSCP(t) {
		return false
	}
	return !filepath.IsAbs(t)
}

func parseCanonicalTargetCoords(canonicalTarget string) (repo, remote string) {
	for _, part := range strings.Split(strings.TrimSpace(canonicalTarget), "|") {
		if v, ok := strings.CutPrefix(part, "repo="); ok {
			repo = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(part, "remote="); ok {
			remote = strings.TrimSpace(v)
		}
	}
	return repo, remote
}

func resolveReceiptTargetCoords(pub *domain.Publication) (repo, remote string, ambiguous bool) {
	if pub == nil {
		return "", "", false
	}
	canonRepo, canonRemote := parseCanonicalTargetCoords(pub.CanonicalTarget)
	repo = strings.TrimSpace(pub.Repo)
	remote = strings.TrimSpace(pub.Remote)
	isGitLocal := strings.EqualFold(strings.TrimSpace(pub.Publisher), "git-local")

	switch {
	case isExplicitRelativePath(repo) || (isGitLocal && isUnresolvedLocalPath(repo)):
		if canonRepo != "" && !isUnresolvedLocalPath(canonRepo) {
			if filepath.IsAbs(canonRepo) {
				repo = filepath.Clean(canonRepo)
			} else {
				repo = canonRepo
			}
		} else {
			return "", "", true
		}
	case repo == "" && canonRepo != "":
		if isExplicitRelativePath(canonRepo) || (isGitLocal && isUnresolvedLocalPath(canonRepo)) {
			return "", "", true
		}
		repo = canonRepo
	}

	switch {
	case isExplicitRelativePath(remote) || (isGitLocal && isUnresolvedLocalPath(remote)):
		if canonRemote != "" && !isUnresolvedLocalPath(canonRemote) {
			if filepath.IsAbs(canonRemote) {
				remote = filepath.Clean(canonRemote)
			} else {
				remote = canonRemote
			}
		} else {
			return "", "", true
		}
	case remote == "" && canonRemote != "":
		if isExplicitRelativePath(canonRemote) || (isGitLocal && isUnresolvedLocalPath(canonRemote)) {
			return "", "", true
		}
		remote = canonRemote
	}
	return repo, remote, false
}

func isCompatibleReceiptPublisher(targetBackend, receiptPublisher string) bool {
	pub := strings.ToLower(strings.TrimSpace(receiptPublisher))
	switch targetBackend {
	case "gh", "github":
		return pub == "github"
	case "git-local":
		return pub == "git-local"
	case "command":
		return pub != "" && pub != "github" && pub != "git-local"
	default:
		return false
	}
}

func runPublishCommentCmd(cmd *cobra.Command, rootOpts *rootOptions, opts publishCommentOptions) error {
	publisherChanged := flagChanged(cmd, "publisher")
	ghBinChanged := flagChanged(cmd, "gh-bin")
	publisherCmdChanged := flagChanged(cmd, "publisher-cmd")
	prChanged := flagChanged(cmd, "pr")
	issueChanged := flagChanged(cmd, "issue")
	prIDChanged := flagChanged(cmd, "pr-id")
	repoChanged := flagChanged(cmd, "repo")
	ghRepoChanged := flagChanged(cmd, "github-repo")
	commitSHAChanged := flagChanged(cmd, "commit-sha")
	ghAPIChanged := flagChanged(cmd, "github-api")
	ghHostChanged := flagChanged(cmd, "github-host")
	ghTokenEnvChanged := flagChanged(cmd, "github-token-env")
	recordsDirChanged := flagChanged(cmd, "records-dir")
	remoteChanged := flagChanged(cmd, "remote")
	runChanged := flagChanged(cmd, "run")
	pubChanged := flagChanged(cmd, "publication")
	bodyChanged := flagChanged(cmd, "body")
	bodyFileChanged := flagChanged(cmd, "body-file")
	statusStateChanged := flagChanged(cmd, "status-state")
	statusContextChanged := flagChanged(cmd, "status-context")
	statusDescriptionChanged := flagChanged(cmd, "status-description")
	statusTargetURLChanged := flagChanged(cmd, "status-target-url")

	if publisherChanged && strings.TrimSpace(opts.publisherName) == "" {
		return security.InvalidInputError("--publisher must not be empty")
	}
	backend := strings.ToLower(strings.TrimSpace(opts.publisherName))
	if backend == "" {
		backend = "gh"
	}
	switch backend {
	case "gh", "github", "git-local", "command":
	default:
		return security.InvalidInputError("unsupported --publisher for publish comment")
	}

	if ghBinChanged {
		if strings.TrimSpace(opts.ghBin) == "" {
			return security.InvalidInputError("--gh-bin must not be empty")
		}
		if backend != "gh" {
			return security.InvalidInputError("--gh-bin is only supported when --publisher=gh")
		}
	}
	if ghHostChanged {
		if strings.TrimSpace(opts.githubHost) == "" {
			return security.InvalidInputError("--github-host must not be empty")
		}
		if backend != "gh" {
			return security.InvalidInputError("--github-host is only supported when --publisher=gh")
		}
	}
	if recordsDirChanged {
		if strings.TrimSpace(opts.recordsDir) == "" {
			return security.InvalidInputError("--records-dir must not be empty")
		}
		if backend != "git-local" {
			return security.InvalidInputError("--records-dir is only supported when --publisher=git-local")
		}
	}
	if publisherCmdChanged {
		if len(opts.publisherCmd) == 0 || strings.TrimSpace(opts.publisherCmd[0]) == "" {
			return security.InvalidInputError("--publisher-cmd must not be empty")
		}
		if backend != "command" {
			return security.InvalidInputError("--publisher-cmd is only supported when --publisher=command")
		}
	}
	if remoteChanged {
		if strings.TrimSpace(opts.remote) == "" {
			return security.InvalidInputError("--remote must not be empty")
		}
		if backend != "git-local" && backend != "command" {
			return security.InvalidInputError("--remote is only supported when --publisher=git-local or --publisher=command")
		}
	}
	if ghAPIChanged {
		if strings.TrimSpace(opts.githubAPI) == "" {
			return security.InvalidInputError("--github-api must not be empty")
		}
		if backend != "github" && backend != "gh" {
			return security.InvalidInputError("--github-api is only supported when --publisher=github or --publisher=gh")
		}
	}
	if ghRepoChanged {
		if strings.TrimSpace(opts.githubRepo) == "" {
			return security.InvalidInputError("--github-repo must not be empty")
		}
		if backend != "github" && backend != "gh" {
			return security.InvalidInputError("--github-repo is only supported when --publisher=github or --publisher=gh")
		}
	}
	if ghTokenEnvChanged {
		if strings.TrimSpace(opts.githubTokenEnv) == "" {
			return security.InvalidInputError("--github-token-env must not be empty")
		}
		if backend != "github" && backend != "gh" {
			return security.InvalidInputError("--github-token-env is only supported when --publisher=github or --publisher=gh")
		}
	}
	if backend != "github" && hasExplicitGitHubProviderFlags(cmd, opts) {
		return security.InvalidInputError("--github-app-* and --github-oauth-* flags require --publisher=github")
	}

	if (prChanged || opts.prNumber > 0) && (issueChanged || opts.issueNumber > 0) {
		return security.InvalidInputError("cannot combine --pr and --issue")
	}
	if (prChanged && opts.prNumber <= 0) || opts.prNumber < 0 {
		return security.InvalidInputError("--pr must be a positive number")
	}
	if (issueChanged && opts.issueNumber <= 0) || opts.issueNumber < 0 {
		return security.InvalidInputError("--issue must be a positive number")
	}
	if (issueChanged || opts.issueNumber > 0) && (prIDChanged || strings.TrimSpace(opts.prID) != "") {
		return security.InvalidInputError("cannot combine --issue and --pr-id")
	}
	if (prChanged || opts.prNumber > 0) && (prIDChanged || strings.TrimSpace(opts.prID) != "") {
		return security.InvalidInputError("cannot combine --pr and --pr-id")
	}
	if prIDChanged {
		if strings.TrimSpace(opts.prID) == "" {
			return security.InvalidInputError("--pr-id must not be empty")
		}
		if backend != "git-local" && backend != "command" {
			return security.InvalidInputError("--pr-id is only supported when --publisher=git-local or --publisher=command")
		}
	}
	if repoChanged && strings.TrimSpace(opts.repo) == "" {
		return security.InvalidInputError("--repo must not be empty")
	}
	if repoChanged && ghRepoChanged && !sameTargetRepo(opts.repo, opts.githubRepo) {
		return security.InvalidInputError("--repo and --github-repo must match when both are specified")
	}
	if commitSHAChanged && strings.TrimSpace(opts.commitSHA) == "" {
		return security.InvalidInputError("--commit-sha must not be empty")
	}
	if runChanged && strings.TrimSpace(opts.runID) == "" {
		return security.InvalidInputError("--run must not be empty")
	}
	if pubChanged && strings.TrimSpace(opts.publicationID) == "" {
		return security.InvalidInputError("--publication must not be empty")
	}
	if (bodyChanged || strings.TrimSpace(opts.body) != "") && (bodyFileChanged || strings.TrimSpace(opts.bodyFile) != "") {
		return security.InvalidInputError("cannot combine --body and --body-file")
	}
	if bodyChanged && strings.TrimSpace(opts.body) == "" {
		return security.InvalidInputError("--body must not be empty")
	}
	if bodyFileChanged && strings.TrimSpace(opts.bodyFile) == "" {
		return security.InvalidInputError("--body-file must not be empty")
	}
	if statusStateChanged && strings.TrimSpace(opts.statusState) == "" {
		return security.InvalidInputError("--status-state must not be empty")
	}
	if statusContextChanged && strings.TrimSpace(opts.statusContext) == "" {
		return security.InvalidInputError("--status-context must not be empty")
	}
	if statusDescriptionChanged && strings.TrimSpace(opts.statusDescription) == "" {
		return security.InvalidInputError("--status-description must not be empty")
	}
	if statusTargetURLChanged && strings.TrimSpace(opts.statusTargetURL) == "" {
		return security.InvalidInputError("--status-target-url must not be empty")
	}
	hasStatusDetailFlag := commitSHAChanged || statusContextChanged || statusDescriptionChanged || statusTargetURLChanged ||
		strings.TrimSpace(opts.commitSHA) != "" ||
		strings.TrimSpace(opts.statusDescription) != "" ||
		strings.TrimSpace(opts.statusTargetURL) != ""
	if hasStatusDetailFlag && strings.TrimSpace(opts.statusState) == "" {
		return security.InvalidInputError("--commit-sha and --status-* flags require --status-state")
	}

	if ghAPIChanged && backend == "github" {
		if _, err := scm.ValidateGitHubAPIBaseURL(opts.githubAPI); err != nil {
			return err
		}
	}

	backstop := security.NewSecretBackstop()
	var auditLog *security.AuditLog
	if !opts.dryRun && strings.TrimSpace(opts.auditLogPath) != "" {
		var err error
		auditLog, err = security.OpenAuditLog(opts.auditLogPath, backstop)
		if err != nil {
			return err
		}
	}

	bodyText := opts.body
	if strings.TrimSpace(opts.bodyFile) != "" {
		loaded, err := readCommentBodyFile(opts.bodyFile)
		if err != nil {
			return err
		}
		if strings.TrimSpace(loaded) == "" {
			return security.InvalidInputError("comment body file must not be empty")
		}
		bodyText = loaded
	}

	runRec, pubRec, err := loadOptionalRunAndPublication(cmd.Context(), opts, backstop)
	if err != nil {
		return err
	}

	explicitRepo := strings.TrimSpace(opts.githubRepo)
	if explicitRepo == "" {
		explicitRepo = strings.TrimSpace(opts.repo)
	}
	resolvedGHHost := strings.TrimSpace(opts.githubHost)
	explicitForgeHost := ""
	switch {
	case ghHostChanged && ghAPIChanged:
		h1, err1 := scm.NormalizeGitHubHost(opts.githubHost)
		h2, err2 := scm.NormalizeGitHubHost(opts.githubAPI)
		if err1 != nil || err2 != nil || !strings.EqualFold(h1, h2) {
			return security.InvalidInputError("--github-host and --github-api refer to different hosts")
		}
		explicitForgeHost = h1
	case ghHostChanged:
		h, herr := scm.NormalizeGitHubHost(opts.githubHost)
		if herr != nil {
			return herr
		}
		explicitForgeHost = h
	case ghAPIChanged:
		h, herr := scm.NormalizeGitHubHost(opts.githubAPI)
		if herr != nil {
			return herr
		}
		explicitForgeHost = h
	}

	// Only inherit PR/commit/endpoint coordinates from pubRec when it is a finalized Published
	// receipt from a compatible publisher backend for the same repository and forge host.
	applicablePub := pubRec
	var receiptRepo, receiptRemote string
	if applicablePub != nil {
		isImportedOrRemote := applicablePub.OriginPublicationID != "" || strings.TrimSpace(opts.serverURL) != ""
		var receiptAmbiguous bool
		receiptRepo, receiptRemote, receiptAmbiguous = resolveReceiptTargetCoords(applicablePub)
		switch {
		case applicablePub.State != domain.PublicationStatePublished:
			if strings.TrimSpace(opts.publicationID) != "" {
				return security.InvalidInputError("publication is not in published state; pass explicit target flags instead")
			}
			applicablePub = nil
		case !isCompatibleReceiptPublisher(backend, applicablePub.Publisher):
			if strings.TrimSpace(opts.publicationID) != "" {
				return security.InvalidInputError("publication publisher does not match --publisher")
			}
			applicablePub = nil
		case receiptAmbiguous:
			if strings.TrimSpace(opts.publicationID) != "" {
				return security.InvalidInputError("publication has relative target without canonical absolute coordinates; pass explicit target flags")
			}
			applicablePub = nil
		case explicitRepo != "" && receiptRepo != "" && !sameTargetRepo(explicitRepo, receiptRepo):
			applicablePub = nil
		case recordsDirChanged && backend == "git-local" && (strings.TrimSpace(applicablePub.RecordsDir) == "" || !sameLocalDir(opts.recordsDir, applicablePub.RecordsDir)):
			if strings.TrimSpace(opts.publicationID) != "" {
				return security.InvalidInputError("explicit --records-dir does not match recorded publication records_dir")
			}
			applicablePub = nil
		case remoteChanged && (backend == "git-local" || backend == "command") && receiptRemote != "" && !sameTargetRepo(opts.remote, receiptRemote):
			if strings.TrimSpace(opts.publicationID) != "" {
				return security.InvalidInputError("explicit --remote does not match recorded publication remote")
			}
			applicablePub = nil
		case explicitForgeHost != "" && (backend == "gh" || backend == "github"):
			receiptHost := ""
			switch {
			case strings.TrimSpace(applicablePub.APIBaseURL) != "":
				rh, rerr := scm.NormalizeGitHubHost(applicablePub.APIBaseURL)
				if rerr != nil {
					return rerr
				}
				receiptHost = rh
			case strings.TrimSpace(applicablePub.PRURL) != "":
				rh, rerr := scm.NormalizeGitHubHost(applicablePub.PRURL)
				if rerr != nil {
					return rerr
				}
				receiptHost = rh
			case !isImportedOrRemote:
				receiptHost = "github.com"
			}
			if receiptHost != "" && !strings.EqualFold(explicitForgeHost, receiptHost) {
				if strings.TrimSpace(opts.publicationID) != "" {
					return security.InvalidInputError("explicit github host or api does not match recorded publication host")
				}
				applicablePub = nil
			}
		}
	}

	targetRepo := explicitRepo
	if targetRepo == "" && applicablePub != nil && receiptRepo != "" {
		targetRepo = receiptRepo
	}
	if targetRepo == "" && runRec != nil {
		if backend == "gh" || backend == "github" {
			if whRepo := strings.TrimSpace(runRec.Labels["webhook_repo"]); whRepo != "" {
				if !sameTargetRepo(whRepo, runRec.Repo) {
					return security.InvalidInputError("run repo differs from webhook_repo without a publication receipt; pass explicit --repo or --github-repo")
				}
				targetRepo = whRepo
			} else if strings.TrimSpace(runRec.Repo) != "" {
				targetRepo = strings.TrimSpace(runRec.Repo)
			}
		} else if strings.TrimSpace(runRec.Repo) != "" {
			targetRepo = strings.TrimSpace(runRec.Repo)
		}
	}

	if applicablePub != nil {
		isImportedOrRemote := applicablePub.OriginPublicationID != "" || strings.TrimSpace(opts.serverURL) != ""
		if isImportedOrRemote {
			if backend == "github" && !ghAPIChanged {
				return security.InvalidInputError("imported or remote github publication receipt requires explicit non-empty --github-api")
			}
			if backend == "gh" && !ghHostChanged && !ghAPIChanged {
				return security.InvalidInputError("imported or remote github publication receipt requires explicit --github-host or --github-api")
			}
		} else {
			if !ghAPIChanged && strings.TrimSpace(opts.githubAPI) == "" {
				if applicablePub.APIBaseURL != "" {
					opts.githubAPI = applicablePub.APIBaseURL
				} else if backend == "github" || (backend == "gh" && !ghHostChanged) {
					// Pin trusted local GitHub receipts without an explicit APIBaseURL to github.com
					// so ambient GH_HOST or GITHUB_API_URL cannot redirect feedback to another forge.
					opts.githubAPI = "https://api.github.com"
				}
			}
			if !recordsDirChanged && strings.TrimSpace(opts.recordsDir) == "" && applicablePub.RecordsDir != "" {
				opts.recordsDir = applicablePub.RecordsDir
			}
			if !remoteChanged && strings.TrimSpace(opts.remote) == "" && receiptRemote != "" {
				opts.remote = receiptRemote
			}
		}
	}
	if backend == "gh" && resolvedGHHost == "" && strings.TrimSpace(opts.githubAPI) != "" {
		h, herr := scm.NormalizeGitHubHost(opts.githubAPI)
		if herr != nil {
			return herr
		}
		resolvedGHHost = h
	}
	opts.githubHost = resolvedGHHost

	targetKind := "pr"
	targetNum := opts.prNumber
	targetPRID := strings.TrimSpace(opts.prID)
	hasExplicitTarget := prChanged || issueChanged || prIDChanged || opts.prNumber > 0 || opts.issueNumber > 0 || targetPRID != ""
	receiptMatchesTarget := applicablePub != nil
	switch {
	case opts.issueNumber > 0:
		targetKind = "issue"
		targetNum = opts.issueNumber
		targetPRID = ""
		receiptMatchesTarget = false
	case hasExplicitTarget:
		if applicablePub != nil {
			prMatches := (opts.prNumber == 0 || (applicablePub.PRNumber > 0 && opts.prNumber == applicablePub.PRNumber)) &&
				(targetPRID == "" || (applicablePub.PRID != "" && targetPRID == applicablePub.PRID))
			receiptMatchesTarget = prMatches
		}
	case applicablePub != nil:
		if applicablePub.PRNumber > 0 {
			targetNum = applicablePub.PRNumber
		}
		if applicablePub.PRID != "" {
			targetPRID = applicablePub.PRID
		}
	}

	if !bodyChanged && !bodyFileChanged && !statusStateChanged && strings.TrimSpace(bodyText) == "" && strings.TrimSpace(opts.statusState) == "" && runRec != nil {
		summaryRun := *runRec
		if owner, name, serr := domain.ParseGitHubRepoSlug(targetRepo); serr == nil {
			summaryRun.Repo = owner + "/" + name
		} else {
			summaryRun.Repo = ""
		}
		var summaryPub *domain.Publication
		if receiptMatchesTarget {
			summaryPub = applicablePub
		}
		bodyText = scm.FormatRunFeedbackBody(summaryRun, summaryPub)
	}

	var statusReq *scm.CommitStatusRequest
	if stState := strings.TrimSpace(opts.statusState); stState != "" {
		sha := strings.TrimSpace(opts.commitSHA)
		if sha == "" && receiptMatchesTarget && applicablePub != nil {
			sha = strings.TrimSpace(applicablePub.CommitSHA)
		}
		desc := strings.TrimSpace(opts.statusDescription)
		if desc == "" && runRec != nil {
			desc = fmt.Sprintf("oap run %s: %s", runRec.ID, runRec.Status)
		}
		statusReq = &scm.CommitStatusRequest{
			Repo:        targetRepo,
			Remote:      strings.TrimSpace(opts.remote),
			CommitSHA:   sha,
			State:       domain.CommitStatusState(strings.ToLower(stState)),
			Context:     strings.TrimSpace(opts.statusContext),
			Description: desc,
			TargetURL:   strings.TrimSpace(opts.statusTargetURL),
		}
	}

	poster, err := buildCommentPoster(cmd, opts, targetRepo, backstop)
	if err != nil {
		return err
	}

	auditRunID := strings.TrimSpace(opts.runID)
	if auditRunID == "" && runRec != nil {
		auditRunID = strings.TrimSpace(runRec.ID)
	}
	if auditRunID == "" && applicablePub != nil {
		auditRunID = strings.TrimSpace(applicablePub.RunID)
	}

	res, err := scm.ExecuteFeedback(cmd.Context(), scm.FeedbackRequest{
		Poster:        poster,
		RunID:         auditRunID,
		Repo:          targetRepo,
		Remote:        strings.TrimSpace(opts.remote),
		TargetKind:    targetKind,
		PRNumber:      targetNum,
		PRID:          targetPRID,
		Body:          bodyText,
		Status:        statusReq,
		RedactSecrets: opts.redactSecrets,
		DryRun:        opts.dryRun,
		Backstop:      backstop,
		AuditLog:      auditLog,
		Now:           func() time.Time { return time.Now().UTC() },
	})
	if err != nil {
		if res.CommentPosted || res.StatusPosted {
			res.Error = err.Error()
			if rootOpts.jsonOutput {
				_ = writeJSON(cmd.OutOrStdout(), res)
				return exitError{code: 1, err: err}
			}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "oap publish comment partial failure (comment_posted=%t status_posted=%t): %s\n",
				res.CommentPosted, res.StatusPosted, err.Error())
			return exitError{code: 1}
		}
		return err
	}

	if rootOpts.jsonOutput {
		return writeJSON(cmd.OutOrStdout(), res)
	}
	targetLabel := fmt.Sprintf("%s#%d", res.TargetKind, res.PRNumber)
	if res.PRNumber == 0 && res.PRID != "" {
		targetLabel = res.PRID
	} else if res.PRNumber == 0 && res.Status != nil && len(res.Status.CommitSHA) >= 12 {
		targetLabel = "commit:" + res.Status.CommitSHA[:12]
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap publish comment: publisher=%s repo=%s target=%s dry_run=%t redacted=%t comment_posted=%t status_posted=%t\n",
		res.Publisher, res.Repo, targetLabel, res.DryRun, res.Redacted, res.CommentPosted, res.StatusPosted)
	return nil
}

func hasExplicitGitHubProviderFlags(cmd *cobra.Command, opts publishCommentOptions) bool {
	return opts.githubAppID != 0 ||
		opts.githubAppInstallID != 0 ||
		strings.TrimSpace(opts.githubAppKeyFile) != "" ||
		strings.TrimSpace(opts.githubAppKeyEnv) != "" ||
		strings.TrimSpace(opts.githubOAuthClientID) != "" ||
		strings.TrimSpace(opts.githubOAuthClientSecretEnv) != "" ||
		strings.TrimSpace(opts.githubOAuthRefreshFile) != "" ||
		strings.TrimSpace(opts.githubOAuthTokenEnv) != "" ||
		strings.TrimSpace(opts.githubOAuthBaseURL) != "" ||
		flagChanged(cmd, "github-app-id") ||
		flagChanged(cmd, "github-app-installation-id") ||
		flagChanged(cmd, "github-app-key-file") ||
		flagChanged(cmd, "github-app-key-env") ||
		flagChanged(cmd, "github-oauth-client-id") ||
		flagChanged(cmd, "github-oauth-client-secret-env") ||
		flagChanged(cmd, "github-oauth-refresh-token-file") ||
		flagChanged(cmd, "github-oauth-token-env") ||
		flagChanged(cmd, "github-oauth-base-url")
}

func buildCommentPoster(cmd *cobra.Command, opts publishCommentOptions, targetRepo string, backstop *security.SecretBackstop) (scm.CommentPoster, error) {
	backend := strings.ToLower(strings.TrimSpace(opts.publisherName))
	if backend == "" {
		backend = "gh"
	}
	if backend == "gh" {
		tok := ""
		if flagChanged(cmd, "github-token-env") {
			var err error
			tok, err = readOptionalEnvToken(opts.githubTokenEnv)
			if err != nil {
				return nil, err
			}
			if strings.TrimSpace(tok) == "" {
				return nil, security.AuthDeniedError("github token env var is unset or empty")
			}
		}
		return &scm.GHCLICommenter{
			GHBin:       strings.TrimSpace(opts.ghBin),
			Host:        strings.TrimSpace(opts.githubHost),
			DefaultRepo: targetRepo,
			Token:       tok,
			Backstop:    backstop,
		}, nil
	}
	if backend == "github" && flagChanged(cmd, "github-token-env") {
		tok, err := readOptionalEnvToken(opts.githubTokenEnv)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(tok) == "" {
			return nil, security.AuthDeniedError("github token env var is unset or empty")
		}
	}
	pubOpts := opts.publishOptions
	pubOpts.publisherName = backend
	if pubOpts.githubRepo == "" && backend == "github" {
		pubOpts.githubRepo = targetRepo
	}
	if pubOpts.repo == "" {
		pubOpts.repo = targetRepo
	}
	pub, _, err := buildPublisher(cmd, pubOpts, backstop)
	if err != nil {
		return nil, err
	}
	return pub, nil
}

func readCommentBodyFile(path string) (string, error) {
	absPath, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil {
		return "", security.InvalidInputError("cannot resolve comment body file path")
	}
	if err := security.VerifyPathWithinRoot(filepath.Dir(absPath), filepath.Base(absPath)); err != nil {
		return "", err
	}
	info, err := os.Lstat(absPath)
	if err != nil || !info.Mode().IsRegular() {
		return "", security.InvalidInputError("comment body file must be a regular file")
	}
	f, err := os.Open(absPath) //nolint:gosec // symlink-verified regular host comment body file (2026-12-23)
	if err != nil {
		return "", security.InvalidInputError("cannot open comment body file")
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxCommentBodyFileBytes+1))
	if err != nil {
		return "", security.InvalidInputError("cannot read comment body file")
	}
	if len(raw) > maxCommentBodyFileBytes {
		return "", security.InvalidInputError("comment body file exceeds size limit")
	}
	return string(raw), nil
}

func loadOptionalRunAndPublication(
	ctx context.Context,
	opts publishCommentOptions,
	backstop *security.SecretBackstop,
) (*domain.Run, *domain.Publication, error) {
	runID := strings.TrimSpace(opts.runID)
	pubID := strings.TrimSpace(opts.publicationID)
	if runID == "" && pubID == "" {
		return nil, nil, nil
	}
	if runID != "" {
		if _, err := domain.NewRunID(runID); err != nil {
			return nil, nil, security.InvalidInputError("invalid run id for publish comment")
		}
	}

	if strings.TrimSpace(opts.serverURL) != "" {
		tok, err := readOptionalEnvToken(opts.tokenEnv)
		if err != nil {
			return nil, nil, err
		}
		var runRec *domain.Run
		if runID != "" {
			var r domain.Run
			if err := doControlRequest(ctx, opts.serverURL, tok, http.MethodGet, "/api/v1/runs/"+url.PathEscape(runID), nil, &r); err != nil {
				return nil, nil, err
			}
			runRec = &r
		}
		pubRec, err := findRemoteCommentPublication(ctx, opts.serverURL, tok, pubID, runID)
		if err != nil {
			return nil, nil, err
		}
		if runRec == nil && pubRec != nil {
			var r domain.Run
			if err := doControlRequest(ctx, opts.serverURL, tok, http.MethodGet, "/api/v1/runs/"+url.PathEscape(pubRec.RunID), nil, &r); err == nil {
				runRec = &r
			}
		}
		return runRec, pubRec, nil
	}

	st, err := store.OpenSQLiteReadOnly(opts.stateDir, backstop)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = st.Close() }()

	var pubRec *domain.Publication
	if pubID != "" {
		p, found, gerr := st.GetPublicationByID(ctx, pubID)
		if gerr != nil {
			return nil, nil, gerr
		}
		if !found {
			return nil, nil, security.InvalidInputError("publication not found")
		}
		if runID != "" && p.RunID != runID {
			return nil, nil, security.InvalidInputError("publication run_id does not match --run")
		}
		pubRec = &p
		if runID == "" {
			runID = p.RunID
		}
	}

	var runRec *domain.Run
	if runID != "" {
		r, found, gerr := st.GetRun(ctx, runID)
		if gerr != nil {
			return nil, nil, gerr
		}
		if !found {
			return nil, nil, security.InvalidInputError("run not found")
		}
		runRec = &r
		if pubRec == nil {
			pubs, lerr := st.ListPublications(ctx, runID)
			if lerr != nil {
				return nil, nil, lerr
			}
			pubRec = pickLatestPublished(pubs)
		}
	}
	return runRec, pubRec, nil
}

func findRemoteCommentPublication(ctx context.Context, serverURL, tok, pubID, runID string) (*domain.Publication, error) {
	const maxRemoteScanReceipts = 1_000_000
	pageLimit := 8
	seen := make(map[string]struct{})
	var (
		hasCursor bool
		beforeNs  int64
		beforeID  string
		bestPub   *domain.Publication
	)
	for {
		q := url.Values{}
		q.Set("limit", strconv.Itoa(pageLimit))
		if runID != "" {
			q.Set("run_id", runID)
		}
		if hasCursor {
			q.Set("before_created_at_ns", strconv.FormatInt(beforeNs, 10))
			q.Set("before_id", beforeID)
		}
		var page []domain.Publication
		if err := doControlRequest(ctx, serverURL, tok, http.MethodGet, "/api/v1/publications?"+q.Encode(), nil, &page); err != nil {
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
		for i := range page {
			item := page[i]
			if _, dup := seen[item.ID]; dup {
				continue
			}
			seen[item.ID] = struct{}{}
			if len(seen) > maxRemoteScanReceipts {
				return nil, security.UpstreamFailedError("publication status pagination limit exceeded")
			}
			added++
			if pubID != "" {
				if item.ID == pubID {
					if runID != "" && item.RunID != runID {
						return nil, security.InvalidInputError("publication run_id does not match --run")
					}
					cp := item
					return &cp, nil
				}
				continue
			}
			if item.State == domain.PublicationStatePublished {
				if bestPub == nil ||
					item.UpdatedAt.After(bestPub.UpdatedAt) ||
					(item.UpdatedAt.Equal(bestPub.UpdatedAt) && item.ID > bestPub.ID) {
					cp := item
					bestPub = &cp
				}
			}
		}
		if hasCursor && len(page) > 0 && added == 0 {
			return nil, security.UpstreamFailedError("control server repeated publication page during pagination")
		}
		if len(page) < pageLimit {
			break
		}
		last := page[len(page)-1]
		if last.ID == "" || last.CreatedAt.IsZero() {
			break
		}
		hasCursor = true
		beforeNs = last.CreatedAt.UTC().UnixNano()
		beforeID = last.ID
	}
	if pubID != "" {
		return nil, security.InvalidInputError("publication not found")
	}
	return bestPub, nil
}

func pickLatestPublished(pubs []domain.Publication) *domain.Publication {
	for i := range pubs {
		if pubs[i].State == domain.PublicationStatePublished {
			cp := pubs[i]
			return &cp
		}
	}
	return nil
}
