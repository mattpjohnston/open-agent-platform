package domain

import (
	"errors"
	"net/url"
	"strings"
	"time"
)

// PublicationState represents a durable step in the crash-recoverable publish lifecycle.
type PublicationState string

const (
	PublicationStatePrepared               PublicationState = "prepared"
	PublicationStateReserved               PublicationState = "reserved"
	PublicationStatePushPending            PublicationState = "push_pending"
	PublicationStatePushed                 PublicationState = "pushed"
	PublicationStatePRPending              PublicationState = "pr_pending"
	PublicationStatePublished              PublicationState = "published"
	PublicationStateReconciliationRequired PublicationState = "reconciliation_required"
	PublicationStateFailed                 PublicationState = "failed"
)

// Valid reports whether s is a known PublicationState.
func (s PublicationState) Valid() bool {
	switch s {
	case PublicationStatePrepared,
		PublicationStateReserved,
		PublicationStatePushPending,
		PublicationStatePushed,
		PublicationStatePRPending,
		PublicationStatePublished,
		PublicationStateReconciliationRequired,
		PublicationStateFailed:
		return true
	default:
		return false
	}
}

// IsTerminal reports whether s is the final immutable published state.
func (s PublicationState) IsTerminal() bool {
	return s == PublicationStatePublished
}

// CanTransitionTo enforces legal monotonic publication lifecycle transitions.
func (s PublicationState) CanTransitionTo(next PublicationState) bool {
	if !s.Valid() || !next.Valid() {
		return false
	}
	if s == next && s != PublicationStatePublished {
		return true
	}
	switch s {
	case PublicationStatePrepared:
		return next == PublicationStateReserved || next == PublicationStateFailed
	case PublicationStateReserved:
		return next == PublicationStatePushPending || next == PublicationStateFailed
	case PublicationStatePushPending:
		return next == PublicationStatePushed || next == PublicationStateReconciliationRequired || next == PublicationStateFailed
	case PublicationStatePushed:
		return next == PublicationStatePRPending || next == PublicationStatePublished || next == PublicationStateReconciliationRequired || next == PublicationStateFailed
	case PublicationStatePRPending:
		return next == PublicationStatePublished || next == PublicationStateReconciliationRequired || next == PublicationStateFailed
	case PublicationStateReconciliationRequired:
		return next == PublicationStatePushPending || next == PublicationStatePushed || next == PublicationStatePRPending || next == PublicationStatePublished || next == PublicationStateFailed
	case PublicationStateFailed:
		return next == PublicationStatePrepared || next == PublicationStateReserved
	case PublicationStatePublished:
		return false
	default:
		return false
	}
}

// Publication persists durable publish progress, deterministic commit metadata,
// and external SCM receipts keyed by PublishIntent digest.
type Publication struct {
	ID                  string           `json:"id"`
	OriginPublicationID string           `json:"origin_publication_id,omitempty"`
	RunID               string           `json:"run_id"`
	IntentDigest        string           `json:"intent_digest"`
	State               PublicationState `json:"state"`
	Mode                RunMode          `json:"mode"`
	GateKind            GateKind         `json:"gate_kind,omitempty"`
	PolicyDigest        string           `json:"policy_digest,omitempty"`
	CanonicalTarget     string           `json:"canonical_target,omitempty"`
	Publisher           string           `json:"publisher"`
	APIBaseURL          string           `json:"api_base_url,omitempty"`
	RecordsDir          string           `json:"records_dir,omitempty"`
	Channel             string           `json:"channel,omitempty"`
	Repo                string           `json:"repo,omitempty"`
	Remote              string           `json:"remote,omitempty"`
	HeadBranch          string           `json:"head_branch"`
	BaseBranch          string           `json:"base_branch"`
	BaseCommit          string           `json:"base_commit"`
	PatchSHA256         string           `json:"patch_sha256"`
	ExpectedCommitSHA   string           `json:"expected_commit_sha,omitempty"`
	CommitSHA           string           `json:"commit_sha,omitempty"`
	CommitTimestamp     string           `json:"commit_timestamp,omitempty"`
	Title               string           `json:"title,omitempty"`
	Body                string           `json:"body,omitempty"`
	Draft               bool             `json:"draft"`
	ReservationID       string           `json:"reservation_id,omitempty"`
	PRID                string           `json:"pr_id,omitempty"`
	PRNumber            int              `json:"pr_number,omitempty"`
	PRURL               string           `json:"pr_url,omitempty"`
	PRDraft             bool             `json:"pr_draft"`
	Verified            bool             `json:"verified"`
	VerifyCommands      []string         `json:"verify_commands,omitempty"`
	VerifyRunner        string           `json:"verify_runner,omitempty"`
	VerifyEvidence      VerifyEvidence   `json:"verify_evidence,omitempty"`
	LastError           string           `json:"last_error,omitempty"`
	CreatedAt           time.Time        `json:"created_at"`
	UpdatedAt           time.Time        `json:"updated_at"`
}

// Validate checks structural invariants for a Publication value.
func (p Publication) Validate() error {
	if _, err := NewRunID(p.ID); err != nil {
		return errors.New("invalid publication id")
	}
	if p.OriginPublicationID != "" {
		if _, err := NewRunID(p.OriginPublicationID); err != nil {
			return errors.New("invalid publication origin_publication_id")
		}
	}
	if _, err := NewRunID(p.RunID); err != nil {
		return errors.New("invalid publication run_id")
	}
	if !IsHexSHA256(p.IntentDigest) {
		return errors.New("invalid publication intent_digest")
	}
	if !p.State.Valid() {
		return errors.New("invalid publication state")
	}
	if !p.Mode.Valid() {
		return errors.New("invalid publication mode")
	}
	if p.GateKind != "" && !p.GateKind.Valid() {
		return errors.New("invalid publication gate_kind")
	}
	if p.PolicyDigest != "" && !IsHexSHA256(p.PolicyDigest) {
		return errors.New("invalid publication policy_digest")
	}
	if strings.TrimSpace(p.Publisher) == "" || hasASCIIControlChars(p.Publisher) {
		return errors.New("invalid publication publisher")
	}
	if strings.TrimSpace(p.HeadBranch) == "" || hasASCIIControlChars(p.HeadBranch) {
		return errors.New("invalid publication head_branch")
	}
	if strings.TrimSpace(p.BaseBranch) == "" || hasASCIIControlChars(p.BaseBranch) {
		return errors.New("invalid publication base_branch")
	}
	if strings.TrimSpace(p.BaseCommit) == "" || hasASCIIControlChars(p.BaseCommit) {
		return errors.New("invalid publication base_commit")
	}
	if !IsHexSHA256(p.PatchSHA256) {
		return errors.New("invalid publication patch_sha256")
	}
	if hasASCIIControlChars(p.Channel) || hasASCIIControlChars(p.Repo) || hasASCIIControlChars(p.Remote) ||
		hasASCIIControlChars(p.APIBaseURL) || hasASCIIControlChars(p.RecordsDir) ||
		hasASCIIControlChars(p.CanonicalTarget) || hasASCIIControlChars(p.VerifyRunner) ||
		hasASCIIControlChars(p.ExpectedCommitSHA) || hasASCIIControlChars(p.CommitSHA) ||
		hasASCIIControlChars(p.CommitTimestamp) || hasASCIIControlChars(p.ReservationID) ||
		hasASCIIControlChars(p.PRID) || hasASCIIControlChars(p.PRURL) {
		return errors.New("publication field contains control characters")
	}
	for _, cmd := range p.VerifyCommands {
		if strings.ContainsRune(cmd, '\x00') {
			return errors.New("publication verify command contains NUL byte")
		}
	}
	if strings.ContainsRune(p.Title, '\x00') || strings.ContainsRune(p.Body, '\x00') || strings.ContainsRune(p.LastError, '\x00') {
		return errors.New("publication text contains NUL byte")
	}
	if p.ExpectedCommitSHA != "" && !isHexCommitSHA(p.ExpectedCommitSHA) {
		return errors.New("publication expected_commit_sha must be hex")
	}
	if p.CommitSHA != "" && !isHexCommitSHA(p.CommitSHA) {
		return errors.New("publication commit_sha must be hex")
	}
	if p.CommitTimestamp != "" {
		if _, err := time.Parse(time.RFC3339, p.CommitTimestamp); err != nil {
			return errors.New("publication commit_timestamp must be RFC3339")
		}
	}
	if err := p.VerifyEvidence.Validate(); err != nil {
		return err
	}
	if p.VerifyEvidence.PatchSHA256 != "" && p.VerifyEvidence.PatchSHA256 != p.PatchSHA256 {
		return errors.New("verify evidence patch_sha256 does not match publication patch_sha256")
	}
	if p.VerifyEvidence.BaseCommit != "" && p.VerifyEvidence.BaseCommit != p.BaseCommit {
		return errors.New("verify evidence base_commit does not match publication base_commit")
	}
	if p.PRNumber < 0 {
		return errors.New("publication pr_number must not be negative")
	}
	if p.CreatedAt.IsZero() || p.UpdatedAt.IsZero() {
		return errors.New("publication timestamps must not be zero")
	}
	if p.State == PublicationStatePublished {
		if strings.TrimSpace(p.CommitSHA) == "" || (strings.TrimSpace(p.PRURL) == "" && strings.TrimSpace(p.PRID) == "") {
			return errors.New("published publication must record commit_sha and pr receipt")
		}
	}
	return nil
}

func isHexCommitSHA(s string) bool {
	if len(s) < 7 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

// ValidateReceiptTargets ensures URL- and remote-bearing receipt fields are
// credential-free, have valid schemes/hostnames, and cannot invoke git remote helpers.
func (p Publication) ValidateReceiptTargets() error {
	if err := validateReceiptPRURL(p.PRURL); err != nil {
		return err
	}
	if err := validateReceiptAPIBaseURL(p.APIBaseURL); err != nil {
		return err
	}
	if err := validateReceiptRemote(p.Remote); err != nil {
		return err
	}
	if err := validateReceiptRemote(p.Repo); err != nil {
		return err
	}
	return validateReceiptCanonicalTarget(p.CanonicalTarget)
}

// RedactUnsafeReceiptTargets clears any URL- or remote-bearing field that fails
// receipt target validation so read APIs never expose host credentials.
func (p *Publication) RedactUnsafeReceiptTargets() {
	if validateReceiptPRURL(p.PRURL) != nil {
		p.PRURL = ""
	}
	if validateReceiptAPIBaseURL(p.APIBaseURL) != nil {
		p.APIBaseURL = ""
	}
	if validateReceiptRemote(p.Remote) != nil {
		p.Remote = ""
	}
	if validateReceiptRemote(p.Repo) != nil {
		p.Repo = ""
	}
	if validateReceiptCanonicalTarget(p.CanonicalTarget) != nil {
		p.CanonicalTarget = ""
	}
}

func validateReceiptPRURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if strings.ContainsAny(trimmed, "?#") {
		return errors.New("publication pr_url must not contain query parameters or fragments")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.User != nil {
		return errors.New("publication pr_url must be credential-free http, https, or local URL")
	}
	if (u.Scheme == "http" || u.Scheme == "https" || u.Scheme == "local") && u.Hostname() != "" {
		return nil
	}
	return errors.New("publication pr_url scheme or host is invalid")
}

func validateReceiptAPIBaseURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if strings.ContainsAny(trimmed, "?#") {
		return errors.New("publication api_base_url must not contain query parameters or fragments")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return errors.New("publication api_base_url must be credential-free http or https URL")
	}
	return nil
}

func validateReceiptRemote(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	isLocalPath := !strings.Contains(trimmed, "://") &&
		(strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "./") || strings.HasPrefix(trimmed, "../"))
	if !isLocalPath && strings.ContainsAny(trimmed, "?#") {
		return errors.New("publication remote must not contain query parameters or fragments")
	}
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return errors.New("publication remote URL is invalid")
		}
		if u.User != nil {
			return errors.New("publication remote must not contain embedded credentials")
		}
		switch u.Scheme {
		case "https", "http", "ssh":
			if u.Hostname() == "" {
				return errors.New("publication remote URL is invalid")
			}
		case "file":
			if u.Path == "" || (u.Host != "" && u.Hostname() == "") {
				return errors.New("publication remote URL is invalid")
			}
		default:
			return errors.New("unsupported publication remote scheme")
		}
		return nil
	}
	if atIdx := strings.IndexByte(trimmed, '@'); atIdx >= 0 {
		colonIdx := strings.IndexByte(trimmed, ':')
		slashIdx := strings.IndexByte(trimmed, '/')
		if colonIdx >= 0 && colonIdx < atIdx && (slashIdx < 0 || atIdx < slashIdx) {
			return errors.New("publication remote must not contain embedded credentials")
		}
	}
	if !strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "./") && !strings.HasPrefix(trimmed, "../") {
		if helperIdx := strings.Index(trimmed, "::"); helperIdx >= 0 {
			slashIdx := strings.IndexByte(trimmed, '/')
			if slashIdx < 0 || helperIdx < slashIdx {
				return errors.New("publication remote must not invoke external remote helper")
			}
		}
	}
	return nil
}

func validateReceiptCanonicalTarget(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	for _, seg := range strings.Split(trimmed, "|") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		switch {
		case strings.HasPrefix(seg, "api="):
			if err := validateReceiptAPIBaseURL(strings.TrimPrefix(seg, "api=")); err != nil {
				return err
			}
		case strings.HasPrefix(seg, "remote="):
			if err := validateReceiptRemote(strings.TrimPrefix(seg, "remote=")); err != nil {
				return err
			}
		case strings.HasPrefix(seg, "repo="):
			if err := validateReceiptRemote(strings.TrimPrefix(seg, "repo=")); err != nil {
				return err
			}
		default:
			if err := validateReceiptRemote(seg); err != nil {
				return err
			}
		}
	}
	return nil
}
