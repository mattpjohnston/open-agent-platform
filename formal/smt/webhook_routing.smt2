; Formal SMT-LIB2 proof for M12 Event-Driven GitHub/Forge Webhook Routing (#81):
;   1. Fail-closed signature, SecretBackstop, and delivery-ID authentication boundary.
;   2. Fail-closed event type, repository allowlist, and action allowlist matching.
;   3. Fail-closed actor authorization: missing/unknown author_association is always denied;
;      untrusted associations (NONE, FIRST_TIME_CONTRIBUTOR, FIRST_TIMER, CONTRIBUTOR, MANNEQUIN)
;      are never authorized unless explicitly configured; allowed_senders is conjunctive;
;      when sender != author (e.g. labeled/reopened/edited by another actor), author_association
;      cannot authorize the distinct sender without explicit allowed_senders;
;      rules with empty actor allowlists are invalid and can never authorize.
;   4. Fail-closed label, /oap command prefix, subcommand allowlist, and review-comment path safety.
;   5. Delivery-ID and authenticated body-digest deduplication prevents any duplicate run admission
;      under retries (same delivery ID) or header-swapped replays (same body digest).
;   6. Unsafe repo/prompt templates or non-static commands fail closed at rule validation.
;   7. Label-action semantics: issues/labeled matches strictly against the newly added label
;      (regardless of existing issue labels), while opened/edited/reopened and issue_comment
;      match strictly against existing issue labels (regardless of added label).
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

; Event type encoding:
;   1 = issues, 2 = issue_comment, 3 = pull_request_review_comment, other = invalid
(define-fun valid_event ((ev Int)) Bool
  (or (= ev 1) (= ev 2) (= ev 3)))

; Event action encoding:
;   1 = opened, 2 = edited, 3 = reopened, 4 = labeled, 5 = created, other = invalid
(define-fun valid_event_action ((ev Int) (act Int)) Bool
  (ite (= ev 1)
       (and (>= act 1) (<= act 4))
       (ite (or (= ev 2) (= ev 3))
            (or (= act 5) (= act 2))
            false)))

; Author association encoding:
;   1 = OWNER, 2 = MEMBER, 3 = COLLABORATOR (trusted default set)
;   4 = CONTRIBUTOR, 5 = FIRST_TIME_CONTRIBUTOR, 6 = FIRST_TIMER, 7 = MANNEQUIN, 8 = NONE
;   other (<= 0 or > 8) = missing or unknown association
(define-fun valid_assoc ((a Int)) Bool
  (and (>= a 1) (<= a 8)))

(define-fun trusted_default_assoc ((a Int)) Bool
  (and (>= a 1) (<= a 3)))

; Effective label match derived from event/action:
;   - issues (1) with action labeled (4) matches ONLY added_label_matched
;   - all other label-supporting events/actions match ONLY existing_labels_matched.
(define-fun effective_label_matched ((ev_event Int) (ev_action Int)
                                     (added_label_matched Bool)
                                     (existing_labels_matched Bool)) Bool
  (ite (and (= ev_event 1) (= ev_action 4))
       added_label_matched
       existing_labels_matched))

; Structural validity of a declarative server-side WebhookRule (enforced at startup/load time).
(define-fun rule_valid ((rule_event Int)
                        (has_actions Bool)
                        (has_repos Bool)
                        (has_senders Bool)
                        (has_assocs Bool)
                        (has_labels Bool)
                        (has_cmd_prefix Bool)
                        (has_allowed_cmds Bool)
                        (repo_tmpl_safe Bool)
                        (prompt_tmpl_safe Bool)
                        (cmd_static Bool)) Bool
  (and (valid_event rule_event)
       has_actions
       has_repos
       (or has_senders has_assocs)
       ; issues forbids command_prefix; issue_comment requires command_prefix;
       ; pull_request_review_comment forbids labels.
       (=> (= rule_event 1) (not has_cmd_prefix))
       (=> (= rule_event 2) has_cmd_prefix)
       (=> (= rule_event 3) (not has_labels))
       (=> has_allowed_cmds has_cmd_prefix)
       repo_tmpl_safe
       prompt_tmpl_safe
       cmd_static))

; Complete fail-closed authorization predicate for one rule against one incoming webhook delivery.
(define-fun rule_authorizes ((hmac_ok Bool)
                             (secret_clean Bool)
                             (delivery_id_valid Bool)
                             (ev_event Int)
                             (ev_action Int)
                             (ev_assoc Int)
                             (sender_valid Bool)
                             (sender_matches_author Bool)
                             (review_path_safe Bool)
                             (rule_event Int)
                             (has_actions Bool)
                             (has_repos Bool)
                             (has_senders Bool)
                             (has_assocs Bool)
                             (has_labels Bool)
                             (has_cmd_prefix Bool)
                             (has_allowed_cmds Bool)
                             (repo_tmpl_safe Bool)
                             (prompt_tmpl_safe Bool)
                             (cmd_static Bool)
                             (action_matched Bool)
                             (repo_matched Bool)
                             (sender_in_allowlist Bool)
                             (assoc_in_allowlist Bool)
                             (added_label_matched Bool)
                             (existing_labels_matched Bool)
                             (cmd_prefix_matched Bool)
                             (subcmd_matched Bool)) Bool
  (and hmac_ok
       secret_clean
       delivery_id_valid
       (valid_event ev_event)
       (valid_event_action ev_event ev_action)
       (valid_assoc ev_assoc)
       sender_valid
       (=> (= ev_event 3) review_path_safe)
       (rule_valid rule_event has_actions has_repos has_senders has_assocs
                   has_labels has_cmd_prefix has_allowed_cmds
                   repo_tmpl_safe prompt_tmpl_safe cmd_static)
       (= ev_event rule_event)
       action_matched
       repo_matched
       (ite has_assocs assoc_in_allowlist (trusted_default_assoc ev_assoc))
       (=> (not sender_matches_author) (and has_senders sender_in_allowlist))
       (=> has_senders sender_in_allowlist)
       (=> has_labels (effective_label_matched ev_event ev_action added_label_matched existing_labels_matched))
       (=> has_cmd_prefix cmd_prefix_matched)
       (=> has_allowed_cmds (and cmd_prefix_matched subcmd_matched))))

; Delivery-ID and body-digest deduplication admission against persisted seen-sets.
(define-fun admit_delivery ((authorized Bool)
                            (seen_delivery (Array Int Bool))
                            (seen_body (Array Int Bool))
                            (deliv_id Int)
                            (body_digest Int)) Bool
  (and authorized
       (not (select seen_delivery deliv_id))
       (not (select seen_body body_digest))))

; Property 1: Unauthenticated HMAC, SecretBackstop hit, or invalid/missing delivery ID
; can NEVER authorize a webhook run.
(push)
(declare-const hmac_ok Bool)
(declare-const secret_clean Bool)
(declare-const delivery_id_valid Bool)
(declare-const ev_event Int)
(declare-const ev_action Int)
(declare-const ev_assoc Int)
(declare-const sender_valid Bool)
(declare-const sender_matches_author Bool)
(declare-const review_path_safe Bool)
(declare-const rule_event Int)
(declare-const has_actions Bool)
(declare-const has_repos Bool)
(declare-const has_senders Bool)
(declare-const has_assocs Bool)
(declare-const has_labels Bool)
(declare-const has_cmd_prefix Bool)
(declare-const has_allowed_cmds Bool)
(declare-const repo_tmpl_safe Bool)
(declare-const prompt_tmpl_safe Bool)
(declare-const cmd_static Bool)
(declare-const action_matched Bool)
(declare-const repo_matched Bool)
(declare-const sender_in_allowlist Bool)
(declare-const assoc_in_allowlist Bool)
(declare-const added_label_matched Bool)
(declare-const existing_labels_matched Bool)
(declare-const cmd_prefix_matched Bool)
(declare-const subcmd_matched Bool)
(assert (or (not hmac_ok) (not secret_clean) (not delivery_id_valid)))
(assert (rule_authorizes hmac_ok secret_clean delivery_id_valid ev_event ev_action ev_assoc sender_valid sender_matches_author review_path_safe
                         rule_event has_actions has_repos has_senders has_assocs has_labels has_cmd_prefix has_allowed_cmds
                         repo_tmpl_safe prompt_tmpl_safe cmd_static
                         action_matched repo_matched sender_in_allowlist assoc_in_allowlist
                         added_label_matched existing_labels_matched cmd_prefix_matched subcmd_matched))
(check-sat)
(pop)

; Property 2: Unsupported/unmatched event, invalid/unmatched action, or unmatched repository
; can NEVER authorize a webhook run.
(push)
(declare-const hmac_ok Bool)
(declare-const secret_clean Bool)
(declare-const delivery_id_valid Bool)
(declare-const ev_event Int)
(declare-const ev_action Int)
(declare-const ev_assoc Int)
(declare-const sender_valid Bool)
(declare-const sender_matches_author Bool)
(declare-const review_path_safe Bool)
(declare-const rule_event Int)
(declare-const has_actions Bool)
(declare-const has_repos Bool)
(declare-const has_senders Bool)
(declare-const has_assocs Bool)
(declare-const has_labels Bool)
(declare-const has_cmd_prefix Bool)
(declare-const has_allowed_cmds Bool)
(declare-const repo_tmpl_safe Bool)
(declare-const prompt_tmpl_safe Bool)
(declare-const cmd_static Bool)
(declare-const action_matched Bool)
(declare-const repo_matched Bool)
(declare-const sender_in_allowlist Bool)
(declare-const assoc_in_allowlist Bool)
(declare-const added_label_matched Bool)
(declare-const existing_labels_matched Bool)
(declare-const cmd_prefix_matched Bool)
(declare-const subcmd_matched Bool)
(assert (or (not (valid_event ev_event))
            (not (valid_event_action ev_event ev_action))
            (not (= ev_event rule_event))
            (not repo_matched)
            (not action_matched)
            (not has_repos)
            (not has_actions)))
(assert (rule_authorizes hmac_ok secret_clean delivery_id_valid ev_event ev_action ev_assoc sender_valid sender_matches_author review_path_safe
                         rule_event has_actions has_repos has_senders has_assocs has_labels has_cmd_prefix has_allowed_cmds
                         repo_tmpl_safe prompt_tmpl_safe cmd_static
                         action_matched repo_matched sender_in_allowlist assoc_in_allowlist
                         added_label_matched existing_labels_matched cmd_prefix_matched subcmd_matched))
(check-sat)
(pop)

; Property 3: Fail-closed actor & author_association invariants:
;   - missing/unknown association ALWAYS denied (even if sender is allowlisted)
;   - NONE (8) or FIRST_TIME_CONTRIBUTOR (5) or FIRST_TIMER (6) or CONTRIBUTOR (4) or MANNEQUIN (7)
;     NEVER authorized unless rule explicitly configures allowed_author_associations AND matches it
;   - when allowed_senders is configured, unlisted sender is ALWAYS denied (even for OWNER)
;   - when sender != author (or author is absent), association-only rule (not has_senders) NEVER authorizes
;   - rule with neither allowed_senders nor allowed_author_associations NEVER authorizes.
(push)
(declare-const hmac_ok Bool)
(declare-const secret_clean Bool)
(declare-const delivery_id_valid Bool)
(declare-const ev_event Int)
(declare-const ev_action Int)
(declare-const ev_assoc Int)
(declare-const sender_valid Bool)
(declare-const sender_matches_author Bool)
(declare-const review_path_safe Bool)
(declare-const rule_event Int)
(declare-const has_actions Bool)
(declare-const has_repos Bool)
(declare-const has_senders Bool)
(declare-const has_assocs Bool)
(declare-const has_labels Bool)
(declare-const has_cmd_prefix Bool)
(declare-const has_allowed_cmds Bool)
(declare-const repo_tmpl_safe Bool)
(declare-const prompt_tmpl_safe Bool)
(declare-const cmd_static Bool)
(declare-const action_matched Bool)
(declare-const repo_matched Bool)
(declare-const sender_in_allowlist Bool)
(declare-const assoc_in_allowlist Bool)
(declare-const added_label_matched Bool)
(declare-const existing_labels_matched Bool)
(declare-const cmd_prefix_matched Bool)
(declare-const subcmd_matched Bool)
(assert (or (not (valid_assoc ev_assoc))
            (not sender_valid)
            (and (not has_senders) (not has_assocs))
            (and (not sender_matches_author) (not has_senders))
            (and has_senders (not sender_in_allowlist))
            (and has_assocs (not assoc_in_allowlist))
            (and (not has_assocs) (not (trusted_default_assoc ev_assoc)))))
(assert (rule_authorizes hmac_ok secret_clean delivery_id_valid ev_event ev_action ev_assoc sender_valid sender_matches_author review_path_safe
                         rule_event has_actions has_repos has_senders has_assocs has_labels has_cmd_prefix has_allowed_cmds
                         repo_tmpl_safe prompt_tmpl_safe cmd_static
                         action_matched repo_matched sender_in_allowlist assoc_in_allowlist
                         added_label_matched existing_labels_matched cmd_prefix_matched subcmd_matched))
(check-sat)
(pop)

; Property 4: Fail-closed /oap command prefix, subcommand, and review file path invariants:
;   - issue_comment (2) missing command prefix ALWAYS denied
;   - any rule with command_prefix missing prefix or unmatched subcommand ALWAYS denied
;   - pull_request_review_comment (3) with unsafe/traversal file path ALWAYS denied.
(push)
(declare-const hmac_ok Bool)
(declare-const secret_clean Bool)
(declare-const delivery_id_valid Bool)
(declare-const ev_event Int)
(declare-const ev_action Int)
(declare-const ev_assoc Int)
(declare-const sender_valid Bool)
(declare-const sender_matches_author Bool)
(declare-const review_path_safe Bool)
(declare-const rule_event Int)
(declare-const has_actions Bool)
(declare-const has_repos Bool)
(declare-const has_senders Bool)
(declare-const has_assocs Bool)
(declare-const has_labels Bool)
(declare-const has_cmd_prefix Bool)
(declare-const has_allowed_cmds Bool)
(declare-const repo_tmpl_safe Bool)
(declare-const prompt_tmpl_safe Bool)
(declare-const cmd_static Bool)
(declare-const action_matched Bool)
(declare-const repo_matched Bool)
(declare-const sender_in_allowlist Bool)
(declare-const assoc_in_allowlist Bool)
(declare-const added_label_matched Bool)
(declare-const existing_labels_matched Bool)
(declare-const cmd_prefix_matched Bool)
(declare-const subcmd_matched Bool)
(assert (or (and (= ev_event 2) (not cmd_prefix_matched))
            (and has_cmd_prefix (not cmd_prefix_matched))
            (and has_allowed_cmds (not subcmd_matched))
            (and (= ev_event 3) (not review_path_safe))))
(assert (rule_authorizes hmac_ok secret_clean delivery_id_valid ev_event ev_action ev_assoc sender_valid sender_matches_author review_path_safe
                         rule_event has_actions has_repos has_senders has_assocs has_labels has_cmd_prefix has_allowed_cmds
                         repo_tmpl_safe prompt_tmpl_safe cmd_static
                         action_matched repo_matched sender_in_allowlist assoc_in_allowlist
                         added_label_matched existing_labels_matched cmd_prefix_matched subcmd_matched))
(check-sat)
(pop)

; Property 5: Duplicate delivery ID OR replayed body digest can NEVER admit a second run.
(push)
(declare-const seen_deliv0 (Array Int Bool))
(declare-const seen_body0 (Array Int Bool))
(declare-const seen_deliv1 (Array Int Bool))
(declare-const seen_body1 (Array Int Bool))
(declare-const d1 Int)
(declare-const b1 Int)
(declare-const d2 Int)
(declare-const b2 Int)
(declare-const auth1 Bool)
(declare-const auth2 Bool)
; First delivery is admitted and atomically records both d1 and b1.
(assert (admit_delivery auth1 seen_deliv0 seen_body0 d1 b1))
(assert (= seen_deliv1 (store seen_deliv0 d1 true)))
(assert (= seen_body1 (store seen_body0 b1 true)))
; Second delivery reuses either the same delivery ID (d2 = d1) or the same body digest (b2 = b1).
(assert (or (= d2 d1) (= b2 b1)))
(assert (admit_delivery auth2 seen_deliv1 seen_body1 d2 b2))
(check-sat)
(pop)

; Property 6: Unsafe repo/prompt templates or non-static commands fail closed at rule validation
; and can NEVER authorize a run.
(push)
(declare-const hmac_ok Bool)
(declare-const secret_clean Bool)
(declare-const delivery_id_valid Bool)
(declare-const ev_event Int)
(declare-const ev_action Int)
(declare-const ev_assoc Int)
(declare-const sender_valid Bool)
(declare-const sender_matches_author Bool)
(declare-const review_path_safe Bool)
(declare-const rule_event Int)
(declare-const has_actions Bool)
(declare-const has_repos Bool)
(declare-const has_senders Bool)
(declare-const has_assocs Bool)
(declare-const has_labels Bool)
(declare-const has_cmd_prefix Bool)
(declare-const has_allowed_cmds Bool)
(declare-const repo_tmpl_safe Bool)
(declare-const prompt_tmpl_safe Bool)
(declare-const cmd_static Bool)
(declare-const action_matched Bool)
(declare-const repo_matched Bool)
(declare-const sender_in_allowlist Bool)
(declare-const assoc_in_allowlist Bool)
(declare-const added_label_matched Bool)
(declare-const existing_labels_matched Bool)
(declare-const cmd_prefix_matched Bool)
(declare-const subcmd_matched Bool)
(assert (or (not repo_tmpl_safe) (not prompt_tmpl_safe) (not cmd_static)))
(assert (rule_authorizes hmac_ok secret_clean delivery_id_valid ev_event ev_action ev_assoc sender_valid sender_matches_author review_path_safe
                         rule_event has_actions has_repos has_senders has_assocs has_labels has_cmd_prefix has_allowed_cmds
                         repo_tmpl_safe prompt_tmpl_safe cmd_static
                         action_matched repo_matched sender_in_allowlist assoc_in_allowlist
                         added_label_matched existing_labels_matched cmd_prefix_matched subcmd_matched))
(check-sat)
(pop)

; Property 7: Label-action semantics:
;   - issues (1) / labeled (4) with labels filter NEVER authorizes when added_label_matched is false
;     (regardless of existing_labels_matched).
;   - issues (1) / opened (1), edited (2), reopened (3), or issue_comment (2) with labels filter
;     NEVER authorizes when existing_labels_matched is false (regardless of added_label_matched).
(push)
(declare-const hmac_ok Bool)
(declare-const secret_clean Bool)
(declare-const delivery_id_valid Bool)
(declare-const ev_event Int)
(declare-const ev_action Int)
(declare-const ev_assoc Int)
(declare-const sender_valid Bool)
(declare-const sender_matches_author Bool)
(declare-const review_path_safe Bool)
(declare-const rule_event Int)
(declare-const has_actions Bool)
(declare-const has_repos Bool)
(declare-const has_senders Bool)
(declare-const has_assocs Bool)
(declare-const has_cmd_prefix Bool)
(declare-const has_allowed_cmds Bool)
(declare-const repo_tmpl_safe Bool)
(declare-const prompt_tmpl_safe Bool)
(declare-const cmd_static Bool)
(declare-const action_matched Bool)
(declare-const repo_matched Bool)
(declare-const sender_in_allowlist Bool)
(declare-const assoc_in_allowlist Bool)
(declare-const added_label_matched Bool)
(declare-const existing_labels_matched Bool)
(declare-const cmd_prefix_matched Bool)
(declare-const subcmd_matched Bool)
(assert (or (and (= ev_event 1) (= ev_action 4) (not added_label_matched))
            (and (or (and (= ev_event 1) (not (= ev_action 4))) (= ev_event 2))
                 (not existing_labels_matched))))
(assert (rule_authorizes hmac_ok secret_clean delivery_id_valid ev_event ev_action ev_assoc sender_valid sender_matches_author review_path_safe
                         rule_event has_actions has_repos has_senders has_assocs true has_cmd_prefix has_allowed_cmds
                         repo_tmpl_safe prompt_tmpl_safe cmd_static
                         action_matched repo_matched sender_in_allowlist assoc_in_allowlist
                         added_label_matched existing_labels_matched cmd_prefix_matched subcmd_matched))
(check-sat)
(pop)
