package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const maxWebhookConfigBytes = 256 << 10

// LoadGitHubWebhookPolicy reads, symlink-checks, secret-scans, and strictly parses
// a declarative GitHub/Forge YAML webhook routing policy from path.
func LoadGitHubWebhookPolicy(path string, backstop *security.SecretBackstop) (*domain.WebhookRoutingPolicy, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, security.InvalidInputError("webhook config path must not be empty")
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, security.InvalidInputError("cannot resolve webhook config path")
	}
	if err := security.VerifyPathWithinRoot(filepath.Dir(absPath), filepath.Base(absPath)); err != nil {
		return nil, err
	}
	info, err := os.Lstat(absPath)
	if err != nil || !info.Mode().IsRegular() {
		return nil, security.InvalidInputError("webhook config must be a regular file")
	}
	f, err := os.Open(absPath) //nolint:gosec // symlink-verified regular host webhook routing YAML file (2026-12-23)
	if err != nil {
		return nil, security.InvalidInputError("cannot open webhook config file")
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, maxWebhookConfigBytes+1))
	if err != nil {
		return nil, security.InvalidInputError("cannot read webhook config file")
	}
	return ParseGitHubWebhookPolicy(raw, backstop)
}

// ParseGitHubWebhookPolicy strictly validates YAML bytes into a fail-closed WebhookRoutingPolicy,
// rejecting secrets, multi-document YAML, merge keys, aliases, null fields, unknown fields, and invalid rules.
func ParseGitHubWebhookPolicy(raw []byte, backstop *security.SecretBackstop) (*domain.WebhookRoutingPolicy, error) {
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	if len(raw) > maxWebhookConfigBytes {
		return nil, security.InvalidInputError("webhook config exceeds size limit")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, security.InvalidInputError("webhook config must not be empty")
	}
	if err := backstop.Check(raw); err != nil {
		return nil, err
	}
	if err := validateWebhookYAMLStructure(raw); err != nil {
		return nil, err
	}

	var pol domain.WebhookRoutingPolicy
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&pol); err != nil {
		return nil, security.InvalidInputError("invalid webhook routing yaml syntax or unknown field")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, security.InvalidInputError("invalid webhook routing yaml: multi-document yaml is not supported")
	}
	if err := validateWebhookPolicySecrets(&pol, backstop); err != nil {
		return nil, err
	}
	if err := pol.Validate(); err != nil {
		return nil, security.InvalidInputError("invalid webhook routing policy")
	}
	return cloneWebhookPolicy(&pol), nil
}

func validateWebhookYAMLStructure(raw []byte) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return security.InvalidInputError("invalid webhook routing yaml syntax or unknown field")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return security.InvalidInputError("invalid webhook routing yaml: multi-document yaml is not supported")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return security.InvalidInputError("webhook routing yaml root must be a mapping")
	}
	return walkWebhookYAMLNode(doc.Content[0], 0)
}

func walkWebhookYAMLNode(node *yaml.Node, depth int) error {
	if node == nil {
		return nil
	}
	if depth > 32 {
		return security.InvalidInputError("webhook routing yaml nesting exceeds maximum depth")
	}
	if node.Kind == yaml.AliasNode {
		return security.InvalidInputError("webhook routing yaml aliases are not supported")
	}
	if node.Kind == yaml.ScalarNode && node.Tag == "!!null" {
		return security.InvalidInputError("webhook routing yaml null values are not supported")
	}
	if node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := node.Content[i]
			v := node.Content[i+1]
			if k.Kind != yaml.ScalarNode {
				return security.InvalidInputError("webhook routing yaml mapping keys must be scalar")
			}
			if k.Tag == "!!merge" || k.Value == "<<" {
				return security.InvalidInputError("webhook routing yaml merge keys are not supported")
			}
			if v.Kind == yaml.SequenceNode && len(v.Content) == 0 {
				switch k.Value {
				case "allowed_senders", "allowed_author_associations", "labels", "allowed_commands":
					return security.InvalidInputError("webhook routing yaml explicit empty allowlist is not supported")
				}
			}
			if err := walkWebhookYAMLNode(k, depth+1); err != nil {
				return err
			}
			if err := walkWebhookYAMLNode(v, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	for _, child := range node.Content {
		if err := walkWebhookYAMLNode(child, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func validateWebhookPolicySecrets(pol *domain.WebhookRoutingPolicy, backstop *security.SecretBackstop) error {
	if pol == nil {
		return security.InvalidInputError("webhook routing policy must not be nil")
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	for _, r := range pol.Rules {
		fields := make([]string, 0, 8+len(r.Actions)+len(r.Repos)+len(r.AllowedSenders)+len(r.Labels)+len(r.AllowedCommands)+len(r.Command))
		fields = append(fields, r.ID, string(r.Event), r.CommandPrefix, string(r.Mode), r.Profile, r.Harness, r.RepoTemplate, r.PromptTemplate)
		fields = append(fields, r.Actions...)
		fields = append(fields, r.Repos...)
		fields = append(fields, r.AllowedSenders...)
		fields = append(fields, r.Labels...)
		fields = append(fields, r.AllowedCommands...)
		fields = append(fields, r.Command...)
		for _, f := range fields {
			if err := backstop.Check([]byte(f)); err != nil {
				return err
			}
		}
		if err := checkMapSecrets(backstop, r.WorkerLabels); err != nil {
			return err
		}
	}
	return nil
}

func cloneWebhookPolicy(pol *domain.WebhookRoutingPolicy) *domain.WebhookRoutingPolicy {
	if pol == nil {
		return nil
	}
	out := &domain.WebhookRoutingPolicy{
		Rules: make([]domain.WebhookRule, len(pol.Rules)),
	}
	for i, r := range pol.Rules {
		cp := r
		cp.Actions = append([]string(nil), r.Actions...)
		cp.Repos = append([]string(nil), r.Repos...)
		cp.AllowedSenders = append([]string(nil), r.AllowedSenders...)
		cp.AllowedAuthorAssociations = append([]domain.AuthorAssociation(nil), r.AllowedAuthorAssociations...)
		cp.Labels = append([]string(nil), r.Labels...)
		cp.AllowedCommands = append([]string(nil), r.AllowedCommands...)
		cp.Command = append([]string(nil), r.Command...)
		cp.WorkerLabels = maps.Clone(r.WorkerLabels)
		out.Rules[i] = cp
	}
	return out
}

type githubWebhookEnvelope struct {
	Action     string `json:"action"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
	Sender struct {
		Login string `json:"login"`
	} `json:"sender"`
	Label *struct {
		Name string `json:"name"`
	} `json:"label"`
	Issue *struct {
		Number            int    `json:"number"`
		Title             string `json:"title"`
		Body              string `json:"body"`
		AuthorAssociation string `json:"author_association"`
		User              struct {
			Login string `json:"login"`
		} `json:"user"`
		Labels []struct {
			Name string `json:"name"`
		} `json:"labels"`
	} `json:"issue"`
	PullRequest *struct {
		Number int    `json:"number"`
		Title  string `json:"title"`
	} `json:"pull_request"`
	Comment *struct {
		Body              string `json:"body"`
		AuthorAssociation string `json:"author_association"`
		Path              string `json:"path"`
		CommitID          string `json:"commit_id"`
		User              struct {
			Login string `json:"login"`
		} `json:"user"`
	} `json:"comment"`
}

func parseGitHubEventPayload(eventHeader, deliveryID string, rawBody []byte) (domain.WebhookEvent, string, error) {
	evType := domain.WebhookEventType(strings.TrimSpace(eventHeader))
	if !evType.Valid() {
		return domain.WebhookEvent{}, "event_not_allowed", security.WebhookDeniedError("unsupported github webhook event")
	}

	var env githubWebhookEnvelope
	if err := json.Unmarshal(bytes.TrimSpace(rawBody), &env); err != nil {
		return domain.WebhookEvent{}, "invalid_json", security.InvalidInputError("invalid webhook JSON payload")
	}

	ev := domain.WebhookEvent{
		DeliveryID: strings.TrimSpace(deliveryID),
		Event:      evType,
		Action:     strings.TrimSpace(env.Action),
		Repo:       strings.TrimSpace(env.Repository.FullName),
		Sender:     strings.TrimSpace(env.Sender.Login),
	}

	switch evType {
	case domain.WebhookEventIssues:
		if env.Issue == nil || env.Comment != nil || env.PullRequest != nil {
			return domain.WebhookEvent{}, "invalid_event_payload", security.WebhookDeniedError("issues webhook payload has missing or incompatible event objects")
		}
		issueUser := strings.TrimSpace(env.Issue.User.Login)
		if ev.Action == "opened" && issueUser != "" && !strings.EqualFold(issueUser, ev.Sender) {
			return domain.WebhookEvent{}, "sender_mismatch", security.WebhookDeniedError("issues opened sender does not match issue author")
		}
		ev.Number = env.Issue.Number
		ev.Title = env.Issue.Title
		ev.Body = env.Issue.Body
		ev.AuthorLogin = issueUser
		ev.AuthorAssociation = domain.AuthorAssociation(strings.TrimSpace(env.Issue.AuthorAssociation))
		if env.Label != nil {
			ev.AddedLabel = strings.TrimSpace(env.Label.Name)
		}
		if len(env.Issue.Labels) > 0 {
			ev.IssueLabels = make([]string, 0, len(env.Issue.Labels))
			for _, l := range env.Issue.Labels {
				if name := strings.TrimSpace(l.Name); name != "" {
					ev.IssueLabels = append(ev.IssueLabels, name)
				}
			}
		}

	case domain.WebhookEventIssueComment:
		if env.Issue == nil || env.Comment == nil || env.PullRequest != nil {
			return domain.WebhookEvent{}, "invalid_event_payload", security.WebhookDeniedError("issue_comment webhook payload has missing or incompatible event objects")
		}
		commentUser := strings.TrimSpace(env.Comment.User.Login)
		if ev.Action == "created" && commentUser != "" && !strings.EqualFold(commentUser, ev.Sender) {
			return domain.WebhookEvent{}, "sender_mismatch", security.WebhookDeniedError("issue_comment sender does not match comment author")
		}
		ev.Number = env.Issue.Number
		ev.Title = env.Issue.Title
		ev.Body = env.Comment.Body
		ev.AuthorLogin = commentUser
		ev.AuthorAssociation = domain.AuthorAssociation(strings.TrimSpace(env.Comment.AuthorAssociation))
		if len(env.Issue.Labels) > 0 {
			ev.IssueLabels = make([]string, 0, len(env.Issue.Labels))
			for _, l := range env.Issue.Labels {
				if name := strings.TrimSpace(l.Name); name != "" {
					ev.IssueLabels = append(ev.IssueLabels, name)
				}
			}
		}

	case domain.WebhookEventPullRequestReviewComment:
		if env.PullRequest == nil || env.Comment == nil || env.Issue != nil {
			return domain.WebhookEvent{}, "invalid_event_payload", security.WebhookDeniedError("pull_request_review_comment webhook payload has missing or incompatible event objects")
		}
		commentUser := strings.TrimSpace(env.Comment.User.Login)
		if ev.Action == "created" && commentUser != "" && !strings.EqualFold(commentUser, ev.Sender) {
			return domain.WebhookEvent{}, "sender_mismatch", security.WebhookDeniedError("pull_request_review_comment sender does not match comment author")
		}
		ev.Number = env.PullRequest.Number
		ev.Title = env.PullRequest.Title
		ev.Body = env.Comment.Body
		ev.AuthorLogin = commentUser
		ev.AuthorAssociation = domain.AuthorAssociation(strings.TrimSpace(env.Comment.AuthorAssociation))
		ev.FilePath = strings.TrimSpace(env.Comment.Path)
		ev.CommitID = strings.TrimSpace(env.Comment.CommitID)
	}

	return ev, "", nil
}
