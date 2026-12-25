; Formal SMT-LIB2 proofs for M11.1 progressive guidance, scoped .agents/checks,
; cross-session SQLite FTS5 memory, and read-only foreign session import:
;   1. Repository .mcp.json is never trusted/loaded regardless of skill or check declarations.
;   2. Effective skill-scoped MCP server allowlist is always a subset of host oap.yaml allowlist,
;      and explicit empty mcp_servers: [] excludes all servers.
;   3. No unredacted secret or canary can bypass SecretBackstop + Canary on find_session,
;      read_session, .agents/checks findings, or oap craft import.
;   4. Parallel .agents/checks sessions are strictly read-only, preserve parent trust mode,
;      and enforce fail-closed cross-family distinctness (rejecting FamilyUnknown, matching
;      formal/smt/role_routing.smt2).
;   5. Cross-session memory enforces same-repo isolation by default and foreign import is
;      strictly read-only, symlink-free, traversal-free, and size-bounded.
; Every (check-sat) asserts the NEGATION of a safety invariant and must return unsat.

(declare-sort ServerID 0)
(declare-sort RepoID 0)

(declare-datatypes () (
  (TrustMode (NativeLocal) (VaultSandbox))
  (ModelFamily (FamilyClaude) (FamilyOpenAI) (FamilyGemini) (FamilyGrok) (FamilyLocal) (FamilyUnknown))
  (MemorySurface (SurfaceFindSession) (SurfaceReadSession) (SurfaceCheckFinding) (SurfaceForeignImport))
))

; --- Model 1: Fail-Closed .mcp.json Ban & Skill-Scoped MCP Allowlist Narrowing ---
(declare-fun host_allowed_mcp (ServerID) Bool)
(declare-fun skill_requests_mcp (ServerID) Bool)
(declare-fun repo_mcp_json_declares (ServerID) Bool)

(define-fun guidance_load_admitted
  ((repo_has_mcp_json Bool) (has_repo_symlink Bool) (has_canary Bool)) Bool
  (and (not repo_has_mcp_json)
       (not has_repo_symlink)
       (not has_canary)))

(define-fun effective_mcp
  ((s ServerID) (repo_has_mcp_json Bool) (any_skill_specifies_mcp Bool)) Bool
  (and (not repo_has_mcp_json)
       (host_allowed_mcp s)
       (ite any_skill_specifies_mcp (skill_requests_mcp s) true)))

; Runtime MCP broker admission predicate enforced by proxy.MCPProxy.ServeHTTP/handleSearch.
(define-fun mcp_call_admitted
  ((s ServerID) (repo_has_mcp_json Bool) (any_skill_specifies_mcp Bool) (from_repo_mcp_json Bool) (broker_enforces_scope Bool)) Bool
  (and broker_enforces_scope
       (not from_repo_mcp_json)
       (not repo_has_mcp_json)
       (host_allowed_mcp s)
       (effective_mcp s repo_has_mcp_json any_skill_specifies_mcp)))

; Obligation 1 (Repo .mcp.json Fail-Closed): If any server is declared by a repository
; .mcp.json file (implying repo_has_mcp_json), guidance loading fails closed and zero MCP
; calls are admitted regardless of skill, check, broker, or host allowlists.
(push)
(declare-const s ServerID)
(declare-const repo_has_mcp_json Bool)
(declare-const any_skill_specifies Bool)
(declare-const has_symlink Bool)
(declare-const has_canary Bool)
(declare-const from_repo_mcp_json Bool)
(declare-const broker_enforces_scope Bool)
(assert (forall ((x ServerID)) (=> (repo_mcp_json_declares x) repo_has_mcp_json)))
(assert (repo_mcp_json_declares s))
(assert (or (guidance_load_admitted repo_has_mcp_json has_symlink has_canary)
            (effective_mcp s repo_has_mcp_json any_skill_specifies)
            (mcp_call_admitted s repo_has_mcp_json any_skill_specifies from_repo_mcp_json broker_enforces_scope)))
(check-sat)
(pop)

; Obligation 2 (Skill-Scoped MCP Subset & Broker Admission Invariant): Every admitted MCP call
; strictly implies broker_enforces_scope, host_allowed_mcp(s), in_effective_set, and !from_repo_mcp_json.
(push)
(declare-const s ServerID)
(declare-const repo_has_mcp_json Bool)
(declare-const any_skill_specifies Bool)
(declare-const from_repo_mcp_json Bool)
(declare-const broker_enforces_scope Bool)
(assert (mcp_call_admitted s repo_has_mcp_json any_skill_specifies from_repo_mcp_json broker_enforces_scope))
(assert (or (not broker_enforces_scope)
            (not (host_allowed_mcp s))
            (not (effective_mcp s repo_has_mcp_json any_skill_specifies))
            from_repo_mcp_json))
(check-sat)
(pop)

; Obligation 3a (Skill Narrowing Exclusion at Broker): When active skills explicitly scope
; mcp_servers, any call to a server NOT requested by active skills is denied by the broker
; even if host_allowed_mcp(s) is true.
(push)
(declare-const s ServerID)
(declare-const repo_has_mcp_json Bool)
(declare-const from_repo_mcp_json Bool)
(declare-const broker_enforces_scope Bool)
(assert (host_allowed_mcp s))
(assert (not (skill_requests_mcp s)))
(assert (mcp_call_admitted s repo_has_mcp_json true from_repo_mcp_json broker_enforces_scope))
(check-sat)
(pop)

; Obligation 3b (Empty Skill MCP Scope Denies All at Broker): When an active skill explicitly
; sets mcp_servers: [] (any_skill_specifies=true and no server requested), zero MCP calls pass.
(push)
(declare-const s ServerID)
(declare-const repo_has_mcp_json Bool)
(declare-const from_repo_mcp_json Bool)
(declare-const broker_enforces_scope Bool)
(assert (forall ((x ServerID)) (not (skill_requests_mcp x))))
(assert (mcp_call_admitted s repo_has_mcp_json true from_repo_mcp_json broker_enforces_scope))
(check-sat)
(pop)

; --- Model 2: SecretBackstop + Canary Dominance Across All 4 Surfaces ---
(define-fun surface_output_permitted
  ((surface MemorySurface) (has_canary Bool) (has_raw_secret Bool) (secret_redacted Bool)) Bool
  (and (not has_canary)
       (=> has_raw_secret secret_redacted)))

; Obligation 4 (Canary Fail-Closed Dominance): A runtime canary leak MUST block output
; and persistence across find_session, read_session, .agents/checks findings, and import,
; even if secret_redacted is true.
(push)
(declare-const surf MemorySurface)
(declare-const has_raw_secret Bool)
(declare-const secret_redacted Bool)
(assert (surface_output_permitted surf true has_raw_secret secret_redacted))
(check-sat)
(pop)

; Obligation 5 (No Unredacted Secret Bypass): An unredacted secret can NEVER pass
; SecretBackstop + Canary on find_session, read_session, .agents/checks findings, or import.
(push)
(declare-const surf MemorySurface)
(declare-const has_canary Bool)
(assert (surface_output_permitted surf has_canary true false))
(check-sat)
(pop)

; --- Model 3: Parallel .agents/checks Read-Only & Fail-Closed Cross-Family Enforcement ---
; Mirrors violates_cross_family in formal/smt/role_routing.smt2: FamilyUnknown on either
; author or reviewer fails closed.
(define-fun cross_family_valid
  ((author_family ModelFamily) (reviewer_family ModelFamily)) Bool
  (and (not (= author_family FamilyUnknown))
       (not (= reviewer_family FamilyUnknown))
       (not (= reviewer_family author_family))))

(define-fun admit_scoped_check
  ((parent_mode TrustMode) (check_mode TrustMode)
   (read_only Bool) (perm_allows_write Bool)
   (author_family ModelFamily) (reviewer_family ModelFamily)) Bool
  (and (= check_mode parent_mode)
       read_only
       (not perm_allows_write)
       (cross_family_valid author_family reviewer_family)))

; Obligation 6 (Scoped Check Strict Read-Only & Trust Non-Downgrade): An admitted parallel
; check session MUST have read_only=true, deny write permissions, and never downgrade
; VaultSandbox to NativeLocal.
(push)
(declare-const check_mode TrustMode)
(declare-const read_only Bool)
(declare-const perm_write Bool)
(declare-const author_fam ModelFamily)
(declare-const rev_fam ModelFamily)
(assert (admit_scoped_check VaultSandbox check_mode read_only perm_write author_fam rev_fam))
(assert (or (not read_only) perm_write (= check_mode NativeLocal)))
(check-sat)
(pop)

; Obligation 7 (Fail-Closed Cross-Family Distinctness): An admitted scoped check session
; can NEVER run with the same model family as author OR with FamilyUnknown on either side.
(push)
(declare-const parent_mode TrustMode)
(declare-const check_mode TrustMode)
(declare-const read_only Bool)
(declare-const perm_write Bool)
(declare-const author_fam ModelFamily)
(declare-const rev_fam ModelFamily)
(assert (admit_scoped_check parent_mode check_mode read_only perm_write author_fam rev_fam))
(assert (or (= rev_fam author_fam)
            (= author_fam FamilyUnknown)
            (= rev_fam FamilyUnknown)))
(check-sat)
(pop)

; --- Model 4: Cross-Session Repo Isolation & Read-Only Foreign Import ---
(define-fun memory_access_allowed
  ((current_repo RepoID) (target_repo RepoID) (allow_cross_repo Bool)) Bool
  (or allow_cross_repo (= current_repo target_repo)))

; Obligation 8 (Default Same-Repo Isolation): By default (allow_cross_repo = false),
; find_session and read_session can NEVER return sessions from a different repository.
(push)
(declare-const r1 RepoID)
(declare-const r2 RepoID)
(assert (not (= r1 r2)))
(assert (memory_access_allowed r1 r2 false))
(check-sat)
(pop)

; Read-only foreign session import admission:
(define-fun import_source_admitted
  ((opened_read_only Bool) (mutated_source_dir Bool)
   (is_symlink Bool) (has_traversal Bool) (size_bytes Int) (max_bytes Int)) Bool
  (and opened_read_only
       (not mutated_source_dir)
       (not is_symlink)
       (not has_traversal)
       (>= size_bytes 0)
       (<= size_bytes max_bytes)))

; Obligation 9 (Foreign Importer Read-Only Confinement): An admitted import can NEVER
; mutate the source directory, follow symlinks, traverse "..", or exceed the 32 MiB cap.
(push)
(declare-const opened_ro Bool)
(declare-const mutated_dir Bool)
(declare-const is_symlink Bool)
(declare-const has_traversal Bool)
(declare-const size_bytes Int)
(assert (import_source_admitted opened_ro mutated_dir is_symlink has_traversal size_bytes 33554432))
(assert (or (not opened_ro) mutated_dir is_symlink has_traversal (> size_bytes 33554432)))
(check-sat)
(pop)
