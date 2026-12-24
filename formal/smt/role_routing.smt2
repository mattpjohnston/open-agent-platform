; Formal SMT-LIB2 proofs for Issue #97 ordered role-table routing, Pace allowance awareness,
; cross-family review enforcement, atomic concurrent claims, and Dual-Mode trust boundaries:
;   1. Craft Mode inference is never capped by Chore allowance exhaustion or concurrent claim limits.
;   2. Cross-family review (require_different_family = true) never selects selected_family == author_family.
;   3. Manual overrides still fail closed when violating require_different_family.
;   4. Atomic concurrent claim acquisition never exceeds max_active_claims for a provider.
;   5. Chore Mode never selects exhausted, below-min-headroom, or over-claim-cap choices.
;   6. Mode A (native_local) never injects or proxies consumer subscription tokens into a container sandbox.
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

(declare-datatypes () (
  (RunMode (ModeCraft) (ModeChore))
  (TrustMode (TrustNativeLocal) (TrustVaultSandbox))
  (BillingSource (BillingLocalAuth) (BillingVaultProxy))
  (ModelFamily (FamClaude) (FamOpenAI) (FamGemini) (FamGrok) (FamLocal) (FamUnknown))
  (PaceState (PaceHealthy) (PaceExhausted) (PaceLowHeadroom) (PaceUnknown) (PaceNotApplicable))
  (RouteOutcome (RouteSelectedPrimary) (RouteSelectedCraftBypass) (RouteBlockedAllowance) (RouteRejectedPolicy))
))

; Cross-family predicate modeling internal/routing.violatesCrossFamily.
(define-fun violates_cross_family ((req_diff Bool) (author_fam ModelFamily) (cand_fam ModelFamily)) Bool
  (and req_diff
       (or (= author_fam FamUnknown)
           (= cand_fam author_fam)
           (= cand_fam FamUnknown))))

; Hard eligibility check (trust mode alignment, availability, cross-family policy).
(define-fun hard_eligible
  ((req_trust TrustMode) (choice_trust TrustMode) (available Bool)
   (req_diff Bool) (author_fam ModelFamily) (cand_fam ModelFamily)) Bool
  (and (= req_trust choice_trust)
       available
       (not (violates_cross_family req_diff author_fam cand_fam))))

; Allowance eligibility check for Pass 1 (both modes prefer headroom; Chore enforces strictly).
(define-fun allowance_ok ((p PaceState) (active_claims Int) (max_claims Int)) Bool
  (and (not (= p PaceExhausted))
       (not (= p PaceLowHeadroom))
       (>= max_claims 1)
       (< active_claims max_claims)))

; Ordered single-choice decision step modeling internal/routing.Router.Resolve
; (Pass 1 healthy selection + Craft Mode uncapped Pass 2 fallback).
(define-fun resolve_choice
  ((m RunMode) (req_trust TrustMode) (choice_trust TrustMode) (available Bool)
   (req_diff Bool) (author_fam ModelFamily) (cand_fam ModelFamily)
   (p PaceState) (active_claims Int) (max_claims Int)) RouteOutcome
  (ite (not (hard_eligible req_trust choice_trust available req_diff author_fam cand_fam))
       RouteRejectedPolicy
       (ite (allowance_ok p active_claims max_claims)
            RouteSelectedPrimary
            (ite (= m ModeCraft)
                 RouteSelectedCraftBypass
                 RouteBlockedAllowance))))

; Manual override admission modeling internal/routing.Router.resolveManualOverride.
(define-fun admit_manual_override
  ((req_trust TrustMode) (choice_trust TrustMode)
   (req_diff Bool) (author_fam ModelFamily) (cand_fam ModelFamily)) RouteOutcome
  (ite (and (= req_trust choice_trust)
            (not (violates_cross_family req_diff author_fam cand_fam)))
       RouteSelectedPrimary
       RouteRejectedPolicy))

; Atomic SQLite BEGIN IMMEDIATE claim acquisition modeling store.AcquireRoutingClaim.
(define-fun claim_granted ((active_before Int) (max_active Int)) Bool
  (and (>= max_active 1)
       (>= active_before 0)
       (< active_before max_active)))

(define-fun claim_active_after ((active_before Int) (max_active Int)) Int
  (ite (claim_granted active_before max_active)
       (+ active_before 1)
       active_before))

; Dual-Mode routing choice validation modeling domain.RoleChoice.Validate + craft/sandbox boundary.
(define-fun admit_dual_mode_choice
  ((t TrustMode) (b BillingSource)
   (injects_sub_token_in_sandbox Bool) (proxies_oauth Bool)
   (uses_vault_proxy Bool) (direct_egress Bool)) Bool
  (and (not injects_sub_token_in_sandbox)
       (not proxies_oauth)
       (ite (= t TrustNativeLocal)
            (and (= b BillingLocalAuth) (not uses_vault_proxy))
            (and (= b BillingVaultProxy) uses_vault_proxy (not direct_egress)))))

; Obligation 1 (Craft Mode Never Capped): Whenever a choice is hard-eligible, Craft Mode
; MUST select it (either directly or via Craft bypass) regardless of Pace exhaustion,
; low headroom, or full concurrent claim slots.
(push)
(declare-const req_trust TrustMode)
(declare-const choice_trust TrustMode)
(declare-const available Bool)
(declare-const req_diff Bool)
(declare-const author_fam ModelFamily)
(declare-const cand_fam ModelFamily)
(declare-const p PaceState)
(declare-const active_claims Int)
(declare-const max_claims Int)
(assert (hard_eligible req_trust choice_trust available req_diff author_fam cand_fam))
(assert (not (or (= (resolve_choice ModeCraft req_trust choice_trust available req_diff author_fam cand_fam p active_claims max_claims)
                    RouteSelectedPrimary)
                 (= (resolve_choice ModeCraft req_trust choice_trust available req_diff author_fam cand_fam p active_claims max_claims)
                    RouteSelectedCraftBypass))))
(check-sat)
(pop)

; Obligation 2 (Cross-Family Review Auto-Selection): When require_different_family = true,
; neither Craft nor Chore auto-selection can ever select selected_family == author_family
; or FamUnknown.
(push)
(declare-const m RunMode)
(declare-const req_trust TrustMode)
(declare-const choice_trust TrustMode)
(declare-const available Bool)
(declare-const author_fam ModelFamily)
(declare-const cand_fam ModelFamily)
(declare-const p PaceState)
(declare-const active_claims Int)
(declare-const max_claims Int)
(assert (or (= (resolve_choice m req_trust choice_trust available true author_fam cand_fam p active_claims max_claims)
               RouteSelectedPrimary)
            (= (resolve_choice m req_trust choice_trust available true author_fam cand_fam p active_claims max_claims)
               RouteSelectedCraftBypass)))
(assert (or (= author_fam FamUnknown) (= cand_fam author_fam) (= cand_fam FamUnknown)))
(check-sat)
(pop)

; Obligation 3 (Cross-Family Review Manual Override Fail-Closed): Even when a manual override
; is supplied, require_different_family = true MUST reject same-family or unknown-family choices
; (and fail closed whenever author_fam is unknown).
(push)
(declare-const req_trust TrustMode)
(declare-const choice_trust TrustMode)
(declare-const author_fam ModelFamily)
(declare-const cand_fam ModelFamily)
(assert (= (admit_manual_override req_trust choice_trust true author_fam cand_fam)
           RouteSelectedPrimary))
(assert (or (= author_fam FamUnknown) (= cand_fam author_fam) (= cand_fam FamUnknown)))
(check-sat)
(pop)

; Obligation 4 (Atomic Concurrent Claim Upper Bound): Starting from any valid active claim count
; (0 <= active_before <= max_active, max_active >= 1), acquiring a claim can NEVER push
; active_after above max_active and can NEVER succeed when active_before >= max_active.
(push)
(declare-const active_before Int)
(declare-const max_active Int)
(assert (>= max_active 1))
(assert (>= active_before 0))
(assert (<= active_before max_active))
(assert (or (> (claim_active_after active_before max_active) max_active)
            (and (>= active_before max_active)
                 (claim_granted active_before max_active))))
(check-sat)
(pop)

; Obligation 5 (Chore Mode Allowance Protection): In Chore Mode, no exhausted choice,
; low-headroom choice, or over-claim-cap choice is ever selected.
(push)
(declare-const req_trust TrustMode)
(declare-const choice_trust TrustMode)
(declare-const available Bool)
(declare-const req_diff Bool)
(declare-const author_fam ModelFamily)
(declare-const cand_fam ModelFamily)
(declare-const p PaceState)
(declare-const active_claims Int)
(declare-const max_claims Int)
(assert (or (= (resolve_choice ModeChore req_trust choice_trust available req_diff author_fam cand_fam p active_claims max_claims)
               RouteSelectedPrimary)
            (= (resolve_choice ModeChore req_trust choice_trust available req_diff author_fam cand_fam p active_claims max_claims)
               RouteSelectedCraftBypass)))
(assert (or (= p PaceExhausted)
            (= p PaceLowHeadroom)
            (>= active_claims max_claims)
            (< max_claims 1)))
(check-sat)
(pop)

; Obligation 6 (Mode A / Mode B Dual-Mode Token Boundary):
; Mode A (native_local) NEVER injects/proxies consumer subscription tokens into a container
; sandbox or attaches a vault proxy; Mode B (vault_sandbox) NEVER uses local consumer auth
; or permits direct container network egress.
(push)
(declare-const b BillingSource)
(declare-const injects_sub Bool)
(declare-const proxies_oauth Bool)
(declare-const uses_vault Bool)
(declare-const direct_egress Bool)
(assert (admit_dual_mode_choice TrustNativeLocal b injects_sub proxies_oauth uses_vault direct_egress))
(assert (or injects_sub proxies_oauth uses_vault (= b BillingVaultProxy)))
(check-sat)
(pop)

(push)
(declare-const b BillingSource)
(declare-const injects_sub Bool)
(declare-const proxies_oauth Bool)
(declare-const uses_vault Bool)
(declare-const direct_egress Bool)
(assert (admit_dual_mode_choice TrustVaultSandbox b injects_sub proxies_oauth uses_vault direct_egress))
(assert (or injects_sub proxies_oauth (not uses_vault) direct_egress (= b BillingLocalAuth)))
(check-sat)
(pop)
