; Formal SMT-LIB2 proofs for OAP v2 Secret Backstop, Canary Abort, Host Diff Isolation,
; and Sandboxed HTML Prototype invariants:
;   1. Honey-token canary hit ALWAYS aborts fail-closed across every TrustMode (regardless
;      of override flags) and emits zero canary/secret bytes.
;   2. SecretBackstop containment guarantees emitted outputs never contain any HostSecret
;      or CanaryToken across all modes.
;   3. Host-extracted diff NEVER executes untrusted WorkDir/.git, repo-local hooks/config,
;      or WorkDir/.git symlinks.
;   4. Extracted diff POSIX file mode bitvector check admits strictly regular files
;      ((m & ~0o777) == 0o100000), rejecting symlinks, gitlinks, dirs, devices, and suid/sgid/sticky.
;   5. Sandboxed HTML prototype enforces `connect-src 'none'`, zero `allow-same-origin`,
;      zero top-navigation, `form-action 'none'`, and zero external network egress.
;   6. Interactive HTML prototype (`allow_scripts = true`) can NEVER combine `allow-scripts`
;      with `allow-same-origin`.
;
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

(declare-sort HostSecret 0)
(declare-sort CanaryToken 0)
(declare-sort Payload 0)

(declare-datatypes ((TrustMode 0) (StreamOutcome 0) (CspConnectSrc 0)) (
  ((ModeNativeLocal) (ModeVaultSandbox))
  ((StreamDeliver) (StreamRedact) (StreamAbortRun))
  ((ConnectNone) (ConnectSelf) (ConnectWildcard) (ConnectOriginList))
))

(declare-const REDACTED_OUT Payload)
(declare-const ABORTED_OUT Payload)

; ============================================================================
; Model 1: SecretBackstop + Honey-Token Canary Fail-Closed Abort
; ============================================================================

(declare-fun has_secret (HostSecret Payload) Bool)
(declare-fun has_canary (CanaryToken Payload) Bool)
(declare-fun backstop_matches (HostSecret Payload) Bool)
(declare-fun canary_matches (CanaryToken Payload) Bool)

; Scoped soundness axioms:
;   1. Fixed constant sentinel outputs contain zero secrets and zero canaries.
;   2. Linear-time RE2 SecretBackstop detects any payload containing HostSecret k.
;   3. Exact honey-token canary scanner detects any payload containing CanaryToken c.
(assert (forall ((k HostSecret) (c CanaryToken))
  (and (not (has_secret k REDACTED_OUT))
       (not (has_secret k ABORTED_OUT))
       (not (has_canary c REDACTED_OUT))
       (not (has_canary c ABORTED_OUT)))))

(assert (forall ((k HostSecret) (p Payload))
  (= (backstop_matches k p) (has_secret k p))))

(assert (forall ((c CanaryToken) (p Payload))
  (= (canary_matches c p) (has_canary c p))))

; Output filter transition: canary ALWAYS dominates into StreamAbortRun regardless of mode
; or override flags; backstop redacts secrets into REDACTED_OUT.
(define-fun filter_outcome
  ((m TrustMode) (k HostSecret) (c CanaryToken) (p Payload) (override_req Bool)) StreamOutcome
  (ite (canary_matches c p)
       StreamAbortRun
       (ite (backstop_matches k p)
            StreamRedact
            StreamDeliver)))

(define-fun filter_emitted_payload
  ((m TrustMode) (k HostSecret) (c CanaryToken) (p Payload) (override_req Bool)) Payload
  (let ((out (filter_outcome m k c p override_req)))
    (ite (= out StreamAbortRun)
         ABORTED_OUT
         (ite (= out StreamRedact)
              REDACTED_OUT
              p))))

(define-fun run_aborted_after
  ((m TrustMode) (k HostSecret) (c CanaryToken) (p Payload) (override_req Bool)) Bool
  (= (filter_outcome m k c p override_req) StreamAbortRun))

; Obligation 1 (Canary Hit Unconditional Fail-Closed Abort Across All Modes):
; Whenever a payload contains honey-token canary c, the pipeline MUST return StreamAbortRun,
; abort the run, and emit ABORTED_OUT — regardless of TrustMode (NativeLocal or VaultSandbox),
; override flags, or whether a HostSecret is also present.
(push)
(declare-const m TrustMode)
(declare-const k HostSecret)
(declare-const c CanaryToken)
(declare-const p Payload)
(declare-const override_req Bool)
(assert (has_canary c p))
(assert (or (not (= (filter_outcome m k c p override_req) StreamAbortRun))
            (not (run_aborted_after m k c p override_req))
            (not (= (filter_emitted_payload m k c p override_req) ABORTED_OUT))))
(check-sat)
(pop)

; Obligation 2 (SecretBackstop & Canary Containment):
; Across all modes, override flags, and raw payloads, the emitted output NEVER contains
; any HostSecret k or CanaryToken c.
(push)
(declare-const m TrustMode)
(declare-const k HostSecret)
(declare-const c CanaryToken)
(declare-const p Payload)
(declare-const override_req Bool)
(assert (let ((emitted (filter_emitted_payload m k c p override_req)))
          (or (has_secret k emitted)
              (has_canary c emitted))))
(check-sat)
(pop)

; ============================================================================
; Model 2: Host-Extracted Diff Isolation & POSIX Mode Bitvector Check
; ============================================================================

; Host diff extraction guard: strictly uses a host-owned external/detached git directory,
; disables repo-local hooks/config, and NEVER invokes git against WorkDir/.git.
(define-fun host_diff_extract_admitted
  ((host_owned_git_dir Bool)
   (uses_workdir_git_dir Bool)
   (allows_workdir_git_config_or_hooks Bool)
   (follows_workdir_git_symlink Bool)) Bool
  (and host_owned_git_dir
       (not uses_workdir_git_dir)
       (not allows_workdir_git_config_or_hooks)
       (not follows_workdir_git_symlink)))

; Regular-file POSIX mode predicate: (m & ~0o777) == 0o100000 (0x8000).
(define-fun is_allowed_regular_mode ((m (_ BitVec 32))) Bool
  (= (bvand m (bvnot #x000001ff)) #x00008000))

; Obligation 3 (Host-Extracted Diff Never Runs Untrusted WorkDir/.git):
; Any diff extraction configuration that runs against WorkDir/.git, lacks a host-owned git
; directory, permits repo-local hooks/config (e.g., core.fsmonitor / diff.external), or
; follows a WorkDir/.git symlink MUST be rejected fail-closed.
(push)
(declare-const host_git Bool)
(declare-const uses_wd_git Bool)
(declare-const allows_hooks Bool)
(declare-const follows_sym Bool)
(assert (or (not host_git) uses_wd_git allows_hooks follows_sym))
(assert (host_diff_extract_admitted host_git uses_wd_git allows_hooks follows_sym))
(check-sat)
(pop)

; Obligation 4 (Diff Regular File Mode Bitvector Safety):
; Across all 32-bit modes m, is_allowed_regular_mode NEVER admits symlinks (0120xxx),
; gitlinks (0160xxx), directories (0040xxx), sockets/FIFOs/devices, upper non-zero bits,
; or setuid/setgid/sticky bits (0007000 / 0x0e00).
(push)
(declare-const m (_ BitVec 32))
(declare-const s_ifmt (_ BitVec 32))
(assert (= s_ifmt (bvand m #x0000f000)))
(assert (is_allowed_regular_mode m))
(assert (or (not (= s_ifmt #x00008000))
            (not (= (bvand m #xffff0000) #x00000000))
            (not (= (bvand m #x00000e00) #x00000000))))
(check-sat)
(pop)

; ============================================================================
; Model 3: Sandboxed HTML Prototype CSP & Iframe Sandbox Isolation
; ============================================================================

; Admission policy for rendering untrusted HTML prototype artifacts in the cockpit iframe:
;   - CSP strictly sets `connect-src 'none'` and `form-action 'none'`
;   - Zero external resource loads (no external scripts, stylesheets, images, fonts, or media)
;   - Iframe sandbox strictly forbids `allow-same-origin`, `allow-top-navigation`, `allow-popups`
;   - `allow_scripts` may be true for interactive prototypes because the origin remains opaque.
(define-fun admit_html_prototype
  ((connect_src CspConnectSrc)
   (form_action_none Bool)
   (external_resource_egress_allowed Bool)
   (allow_scripts Bool)
   (allow_same_origin Bool)
   (allow_top_navigation Bool)
   (allow_popups Bool)) Bool
  (and (= connect_src ConnectNone)
       form_action_none
       (not external_resource_egress_allowed)
       (not allow_same_origin)
       (not allow_top_navigation)
       (not allow_popups)))

; Derived network egress capability: any non-none connect-src, external form POST, or external
; resource fetch enables network exfiltration.
(define-fun prototype_can_egress_network
  ((connect_src CspConnectSrc)
   (form_action_none Bool)
   (external_resource_egress_allowed Bool)) Bool
  (or (not (= connect_src ConnectNone))
      (not form_action_none)
      external_resource_egress_allowed))

; Derived parent-origin escape capability: `allow-same-origin` or `allow-top-navigation`.
(define-fun prototype_can_reach_parent_origin
  ((allow_same_origin Bool) (allow_top_navigation Bool)) Bool
  (or allow_same_origin allow_top_navigation))

; Obligation 5 (Sandboxed HTML Prototype Zero Network Egress & Zero Same-Origin):
; Every admitted HTML prototype guarantees `connect-src 'none'`, zero `allow-same-origin`,
; zero parent-origin access, and zero network egress.
(push)
(declare-const csrc CspConnectSrc)
(declare-const form_none Bool)
(declare-const ext_res Bool)
(declare-const scripts Bool)
(declare-const same_orig Bool)
(declare-const top_nav Bool)
(declare-const popups Bool)
(assert (admit_html_prototype csrc form_none ext_res scripts same_orig top_nav popups))
(assert (or (not (= csrc ConnectNone))
            same_orig
            (prototype_can_egress_network csrc form_none ext_res)
            (prototype_can_reach_parent_origin same_orig top_nav)))
(check-sat)
(pop)

; Obligation 6 (No `allow-scripts` + `allow-same-origin` Sandbox Escape):
; Even when interactive scripting (`allow_scripts = true`) is enabled for an HTML prototype,
; `allow-same-origin` MUST NEVER be simultaneously enabled.
(push)
(declare-const csrc CspConnectSrc)
(declare-const form_none Bool)
(declare-const ext_res Bool)
(declare-const same_orig Bool)
(declare-const top_nav Bool)
(declare-const popups Bool)
(assert (admit_html_prototype csrc form_none ext_res true same_orig top_nav popups))
(assert same_orig)
(check-sat)
(pop)
