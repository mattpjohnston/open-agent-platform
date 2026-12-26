package domain

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// HumanPromptKind classifies typed interactive human-in-the-loop prompt dialogs.
type HumanPromptKind string

const (
	HumanPromptKindChoice         HumanPromptKind = "ask_user_choice"
	HumanPromptKindForm           HumanPromptKind = "confirm_form"
	HumanPromptKindMCPElicitation HumanPromptKind = "mcp_elicitation"
)

// Valid reports whether k is a recognized HumanPromptKind.
func (k HumanPromptKind) Valid() bool {
	switch k {
	case HumanPromptKindChoice, HumanPromptKindForm, HumanPromptKindMCPElicitation:
		return true
	default:
		return false
	}
}

// HumanPromptStatus tracks lifecycle state for a HumanPromptRequest.
type HumanPromptStatus string

const (
	HumanPromptStatusPending   HumanPromptStatus = "pending"
	HumanPromptStatusResolved  HumanPromptStatus = "resolved"
	HumanPromptStatusCancelled HumanPromptStatus = "cancelled"
)

// Valid reports whether s is a recognized HumanPromptStatus.
func (s HumanPromptStatus) Valid() bool {
	switch s {
	case HumanPromptStatusPending, HumanPromptStatusResolved, HumanPromptStatusCancelled:
		return true
	default:
		return false
	}
}

// HumanPromptFieldType defines supported form field input types for structured dialogs.
type HumanPromptFieldType string

const (
	HumanPromptFieldText    HumanPromptFieldType = "text"
	HumanPromptFieldSelect  HumanPromptFieldType = "select"
	HumanPromptFieldBoolean HumanPromptFieldType = "boolean"
	HumanPromptFieldNumber  HumanPromptFieldType = "number"
)

// Valid reports whether t is a recognized HumanPromptFieldType.
func (t HumanPromptFieldType) Valid() bool {
	switch t {
	case HumanPromptFieldText, HumanPromptFieldSelect, HumanPromptFieldBoolean, HumanPromptFieldNumber:
		return true
	default:
		return false
	}
}

// HumanPromptOption describes one selectable choice inside an ask_user_choice dialog.
type HumanPromptOption struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
}

// HumanPromptField describes one typed field inside a confirm_form or mcp_elicitation dialog.
type HumanPromptField struct {
	ID           string               `json:"id"`
	Label        string               `json:"label"`
	Type         HumanPromptFieldType `json:"type"`
	Required     bool                 `json:"required,omitempty"`
	Description  string               `json:"description,omitempty"`
	Options      []string             `json:"options,omitempty"`
	DefaultValue string               `json:"default_value,omitempty"`
}

// HumanPromptRequest models a typed interactive prompt (ask_user_choice, multi-field
// confirmation dialog, or translated MCP elicitation) scoped to a session.
type HumanPromptRequest struct {
	ID           string              `json:"id"`
	SessionID    string              `json:"session_id"`
	Kind         HumanPromptKind     `json:"kind"`
	Title        string              `json:"title"`
	Description  string              `json:"description,omitempty"`
	Source       string              `json:"source,omitempty"`
	MultiSelect  bool                `json:"multi_select,omitempty"`
	AllowOther   bool                `json:"allow_other,omitempty"`
	Options      []HumanPromptOption `json:"options,omitempty"`
	Fields       []HumanPromptField  `json:"fields,omitempty"`
	Status       HumanPromptStatus   `json:"status"`
	ResponseJSON string              `json:"response_json,omitempty"`
	RespondedBy  string              `json:"responded_by,omitempty"`
	RespondedAt  *time.Time          `json:"responded_at,omitempty"`
	CreatedAt    time.Time           `json:"created_at"`
}

// HumanPromptAnswer holds structured operator input when resolving a HumanPromptRequest.
type HumanPromptAnswer struct {
	Selected  []string          `json:"selected,omitempty"`
	OtherText string            `json:"other_text,omitempty"`
	Values    map[string]string `json:"values,omitempty"`
}

// Validate checks structural invariants for a HumanPromptRequest.
func (p HumanPromptRequest) Validate() error {
	if !isValidEntityID(p.ID) {
		return errors.New("invalid human prompt id")
	}
	if !isValidEntityID(p.SessionID) {
		return errors.New("invalid human prompt session_id")
	}
	if !p.Kind.Valid() {
		return errors.New("invalid human prompt kind")
	}
	if !p.Status.Valid() {
		return errors.New("invalid human prompt status")
	}
	title := strings.TrimSpace(p.Title)
	if title == "" || len(title) > 256 || hasASCIIControlChars(title) {
		return errors.New("human prompt title must be non-empty, <=256 bytes, and contain no control characters")
	}
	if len(p.Description) > 4096 {
		return errors.New("human prompt description exceeds 4096 bytes")
	}
	if len(p.Source) > 128 || hasASCIIControlChars(p.Source) {
		return errors.New("human prompt source is invalid")
	}
	if p.CreatedAt.IsZero() {
		return errors.New("human prompt created_at must not be zero")
	}

	switch p.Kind {
	case HumanPromptKindChoice:
		if len(p.Options) == 0 || len(p.Options) > 32 {
			return errors.New("ask_user_choice requires 1..32 options")
		}
		seenOpt := make(map[string]bool, len(p.Options))
		for _, opt := range p.Options {
			if !isValidEntityID(opt.ID) || seenOpt[opt.ID] {
				return errors.New("invalid or duplicate choice option id")
			}
			seenOpt[opt.ID] = true
			lbl := strings.TrimSpace(opt.Label)
			if lbl == "" || len(lbl) > 256 || hasASCIIControlChars(lbl) {
				return errors.New("choice option label must be non-empty and printable")
			}
			if len(opt.Description) > 1024 {
				return errors.New("choice option description exceeds 1024 bytes")
			}
		}
	case HumanPromptKindForm, HumanPromptKindMCPElicitation:
		if len(p.Fields) == 0 || len(p.Fields) > 32 {
			return errors.New("structured prompt requires 1..32 fields")
		}
		seenField := make(map[string]bool, len(p.Fields))
		for _, f := range p.Fields {
			if !isValidEntityID(f.ID) || seenField[f.ID] {
				return errors.New("invalid or duplicate prompt field id")
			}
			seenField[f.ID] = true
			lbl := strings.TrimSpace(f.Label)
			if lbl == "" || len(lbl) > 256 || hasASCIIControlChars(lbl) {
				return errors.New("prompt field label must be non-empty and printable")
			}
			if !f.Type.Valid() {
				return errors.New("invalid prompt field type")
			}
			if f.Type == HumanPromptFieldSelect {
				if len(f.Options) == 0 || len(f.Options) > 64 {
					return errors.New("select field requires 1..64 options")
				}
				for _, ov := range f.Options {
					if strings.TrimSpace(ov) == "" || len(ov) > 256 || hasASCIIControlChars(ov) {
						return errors.New("select field option must be non-empty and printable")
					}
				}
			}
		}
	}
	return nil
}

// ValidateAnswer checks an operator response against the prompt's typed schema.
func (p HumanPromptRequest) ValidateAnswer(ans HumanPromptAnswer) error {
	switch p.Kind {
	case HumanPromptKindChoice:
		validOpts := make(map[string]bool, len(p.Options))
		for _, opt := range p.Options {
			validOpts[opt.ID] = true
		}
		other := strings.TrimSpace(ans.OtherText)
		if other != "" && !p.AllowOther {
			return errors.New("free-text other response is not allowed for this prompt")
		}
		if len(other) > 2048 {
			return errors.New("other response exceeds 2048 bytes")
		}
		seen := make(map[string]bool, len(ans.Selected))
		for _, id := range ans.Selected {
			if !validOpts[id] {
				return errors.New("selected option is not recognized")
			}
			if seen[id] {
				return errors.New("duplicate selected option")
			}
			seen[id] = true
		}
		total := len(ans.Selected)
		if other != "" {
			total++
		}
		if total == 0 {
			return errors.New("at least one choice or other response is required")
		}
		if !p.MultiSelect && len(ans.Selected) > 1 {
			return errors.New("single-select prompt accepts at most one option")
		}
		if !p.MultiSelect && len(ans.Selected) == 1 && other != "" {
			return errors.New("single-select prompt cannot combine an option with other text")
		}
		return nil

	case HumanPromptKindForm, HumanPromptKindMCPElicitation:
		allowed := make(map[string]HumanPromptField, len(p.Fields))
		for _, f := range p.Fields {
			allowed[f.ID] = f
		}
		for k := range ans.Values {
			if _, ok := allowed[k]; !ok {
				return errors.New("unknown form field in response")
			}
		}
		for _, f := range p.Fields {
			val := strings.TrimSpace(ans.Values[f.ID])
			if val == "" {
				if f.Required {
					return errors.New("required prompt field is missing")
				}
				continue
			}
			if len(val) > 4096 {
				return errors.New("prompt field value exceeds 4096 bytes")
			}
			switch f.Type {
			case HumanPromptFieldText:
				// Any bounded string value is valid.
			case HumanPromptFieldSelect:
				matched := false
				for _, opt := range f.Options {
					if opt == val {
						matched = true
						break
					}
				}
				if !matched {
					return errors.New("select field value is not in allowed options")
				}
			case HumanPromptFieldBoolean:
				low := strings.ToLower(val)
				if low != "true" && low != "false" {
					return errors.New("boolean field must be true or false")
				}
			case HumanPromptFieldNumber:
				if _, err := strconv.ParseFloat(val, 64); err != nil {
					return errors.New("number field must be a valid decimal number")
				}
			}
		}
		return nil
	default:
		return errors.New("invalid human prompt kind")
	}
}
