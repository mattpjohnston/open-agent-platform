package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/routing"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

type syncDriftItem struct {
	Kind    string `json:"kind"`
	Path    string `json:"path,omitempty"`
	Status  string `json:"status"` // ok | missing | drift | invalid | applied | unavailable
	Action  string `json:"action,omitempty"`
	Detail  string `json:"detail"`
	Applied bool   `json:"applied,omitempty"`
}

type syncReport struct {
	RepoDir    string                       `json:"repo_dir"`
	StateDir   string                       `json:"state_dir"`
	ToolboxDir string                       `json:"toolbox_dir"`
	ApplyMode  bool                         `json:"apply_mode"`
	DriftCount int                          `json:"drift_count"`
	Items      []syncDriftItem              `json:"items"`
	Companions domain.SystemCompanionStatus `json:"companions"`
}

const defaultStarterOAPYAML = `# Safe default Open Agent Platform workspace configuration (no secrets).
verify: ""
`

func newSyncCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		repoDir    string
		stateDir   string
		toolboxDir string
		apply      bool
		paceBin    string
		baroBin    string
		pairBin    string
	)
	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Inspect local workspace .oap.yaml, .oap/services.yaml, toolbox hashes, and companions (deterministic drift plan)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(repoDir) == "" {
				wd, err := os.Getwd()
				if err != nil {
					return security.InvalidInputError("cannot determine working directory")
				}
				repoDir = wd
			}
			absRepo, err := filepath.Abs(repoDir)
			if err != nil {
				return security.InvalidInputError("cannot resolve --repo directory")
			}
			tbDir := strings.TrimSpace(toolboxDir)
			if tbDir == "" {
				tbDir = defaultToolboxDir(stateDir)
			}

			backstop := security.NewSecretBackstop()
			report := syncReport{
				RepoDir:    absRepo,
				StateDir:   stateDir,
				ToolboxDir: tbDir,
				ApplyMode:  apply,
				Items:      make([]syncDriftItem, 0),
			}

			// 1. Check .oap.yaml workspace config.
			oapYAMLPath := filepath.Join(absRepo, ".oap.yaml")
			if _, statErr := os.Lstat(oapYAMLPath); os.IsNotExist(statErr) {
				item := syncDriftItem{
					Kind:   "workspace_config",
					Path:   oapYAMLPath,
					Status: "missing",
					Action: "create_default_.oap.yaml",
					Detail: ".oap.yaml not present in workspace",
				}
				if apply {
					if werr := os.WriteFile(oapYAMLPath, []byte(defaultStarterOAPYAML), 0o600); werr != nil {
						return security.PathDeniedError("cannot write default .oap.yaml")
					}
					item.Status = "applied"
					item.Applied = true
					item.Detail = "created safe non-secret default .oap.yaml"
				} else {
					report.DriftCount++
				}
				report.Items = append(report.Items, item)
			} else if _, _, lerr := sandbox.LoadRepoConfig(absRepo, backstop); lerr != nil {
				report.DriftCount++
				report.Items = append(report.Items, syncDriftItem{
					Kind:   "workspace_config",
					Path:   oapYAMLPath,
					Status: "invalid",
					Action: "fix_.oap.yaml",
					Detail: lerr.Error(),
				})
			} else {
				report.Items = append(report.Items, syncDriftItem{
					Kind:   "workspace_config",
					Path:   oapYAMLPath,
					Status: "ok",
					Detail: ".oap.yaml validated",
				})
			}

			// 2. Check .oap/services.yaml Preview Portals config (loopback-only invariant).
			servicesPath := filepath.Join(absRepo, ".oap", "services.yaml")
			services, hasServices, svcErr := control.LoadPortalServicesConfig(absRepo)
			switch {
			case svcErr != nil:
				report.DriftCount++
				report.Items = append(report.Items, syncDriftItem{
					Kind:   "portal_services",
					Path:   servicesPath,
					Status: "invalid",
					Action: "fix_loopback_services",
					Detail: svcErr.Error(),
				})
			case !hasServices:
				report.Items = append(report.Items, syncDriftItem{
					Kind:   "portal_services",
					Path:   servicesPath,
					Status: "missing",
					Detail: "optional .oap/services.yaml not configured",
				})
			default:
				report.Items = append(report.Items, syncDriftItem{
					Kind:   "portal_services",
					Path:   servicesPath,
					Status: "ok",
					Detail: fmt.Sprintf("%d loopback preview service(s) validated", len(services)),
				})
			}

			// 3. Check host toolbox directory & SHA-256 hash-pinned approvals.
			if _, serr := os.Lstat(tbDir); os.IsNotExist(serr) {
				item := syncDriftItem{
					Kind:   "toolbox_dir",
					Path:   tbDir,
					Status: "missing",
					Action: "create_toolbox_dir",
					Detail: "host toolbox directory does not exist yet",
				}
				if apply {
					if merr := os.MkdirAll(tbDir, 0o700); merr != nil {
						return security.PathDeniedError("cannot create host toolbox directory")
					}
					item.Status = "applied"
					item.Applied = true
					item.Detail = "created owner-only host toolbox directory"
				} else {
					report.DriftCount++
				}
				report.Items = append(report.Items, item)
			} else {
				var approvalStore proxy.ToolboxApprovalStore
				if ro, roErr := openOptionalReadOnlyStore(stateDir); roErr == nil && ro != nil {
					defer func() { _ = ro.Close() }()
					approvalStore = ro
				}
				mgr := &proxy.ToolboxManager{Dir: tbDir, Store: approvalStore}
				toolsList, lerr := mgr.List(cmd.Context())
				switch {
				case lerr != nil:
					report.DriftCount++
					report.Items = append(report.Items, syncDriftItem{
						Kind:   "toolbox_dir",
						Path:   tbDir,
						Status: "invalid",
						Detail: lerr.Error(),
					})
				case len(toolsList) == 0:
					report.Items = append(report.Items, syncDriftItem{
						Kind:   "toolbox_dir",
						Path:   tbDir,
						Status: "ok",
						Detail: "0 host toolbox scripts installed",
					})
				default:
					for _, tool := range toolsList {
						switch {
						case tool.Approved && tool.HashMatches:
							report.Items = append(report.Items, syncDriftItem{
								Kind:   "toolbox_approval",
								Path:   tool.Path,
								Status: "ok",
								Detail: fmt.Sprintf("%s sha256=%s approved", tool.Name, tool.SHA256[:12]),
							})
						case tool.Approved && !tool.HashMatches:
							report.DriftCount++
							report.Items = append(report.Items, syncDriftItem{
								Kind:   "toolbox_approval",
								Path:   tool.Path,
								Status: "drift",
								Action: "oap tools approve " + tool.Name,
								Detail: fmt.Sprintf("%s sha256 changed since approval (manual re-approval required)", tool.Name),
							})
						default:
							report.DriftCount++
							report.Items = append(report.Items, syncDriftItem{
								Kind:   "toolbox_approval",
								Path:   tool.Path,
								Status: "drift",
								Action: "oap tools approve " + tool.Name,
								Detail: fmt.Sprintf("%s is unapproved (manual operator approval required)", tool.Name),
							})
						}
					}
				}
			}

			// 4. Inspect companion binaries (pace, baro, oap-net-pair) strictly read-only.
			paceReader := routing.NewPaceReader(time.Duration(domain.DefaultPaceMaxAgeSec)*time.Second, backstop)
			if strings.TrimSpace(paceBin) != "" {
				paceReader.Binary = strings.TrimSpace(paceBin)
			}
			inspector := routing.NewCompanionInspector(paceReader, backstop)
			if strings.TrimSpace(baroBin) != "" {
				inspector.BaroBinary = strings.TrimSpace(baroBin)
			}
			companions := inspector.Inspect(cmd.Context())
			report.Companions = companions
			for _, comp := range []struct {
				name string
				st   domain.CompanionToolStatus
			}{
				{"pace", companions.Pace},
				{"baro", companions.Baro},
			} {
				status := "ok"
				detail := strings.TrimSpace(comp.st.Version)
				if detail == "" {
					detail = comp.st.Detail
				}
				if comp.st.Status != "available" && comp.st.Status != "ok" {
					status = "unavailable"
					if detail == "" {
						detail = comp.st.Status
					}
				}
				report.Items = append(report.Items, syncDriftItem{
					Kind:   "companion:" + comp.name,
					Status: status,
					Detail: detail,
				})
			}

			pairTarget := strings.TrimSpace(pairBin)
			if pairTarget == "" {
				pairTarget = "oap-net-pair"
			}
			if foundPath, lerr := exec.LookPath(pairTarget); lerr == nil {
				report.Items = append(report.Items, syncDriftItem{
					Kind:   "companion:oap-net-pair",
					Status: "ok",
					Detail: foundPath,
				})
			} else {
				report.Items = append(report.Items, syncDriftItem{
					Kind:   "companion:oap-net-pair",
					Status: "unavailable",
					Detail: "oap-net-pair not found on PATH",
				})
			}

			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), report)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap sync (%s) — drift=%d apply=%v\n", absRepo, report.DriftCount, apply)
			for _, it := range report.Items {
				action := ""
				if it.Action != "" {
					action = " -> " + it.Action
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  [%-11s] %-22s %s%s\n", it.Status, it.Kind, it.Detail, action)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&repoDir, "repo", "", "workspace repository directory (defaults to current working directory)")
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host SQLite state directory")
	cmd.Flags().StringVar(&toolboxDir, "toolbox-dir", "", "host toolbox directory (defaults to <state-dir>/toolboxes)")
	cmd.Flags().BoolVar(&apply, "apply", false, "apply safe non-secret workspace defaults (never touches credentials or auto-approves toolboxes)")
	cmd.Flags().StringVar(&paceBin, "pace-bin", "pace", "optional pace binary path")
	cmd.Flags().StringVar(&baroBin, "baro-bin", "baro", "optional baro binary path")
	cmd.Flags().StringVar(&pairBin, "pair-bin", "oap-net-pair", "optional oap-net-pair binary path")
	return cmd
}
