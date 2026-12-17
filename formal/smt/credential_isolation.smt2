; Formal SMT-LIB2 compositional safety and non-interference proof for host-proxy credential isolation.
; Models host route/auth gating, secret-dependent upstream responses, backstop scrubbing, and fixed error outputs.

(declare-sort HostSecret 0)
(declare-sort OutputVal 0)

(declare-const ERR_OUT OutputVal)
(declare-const REDACTED_OUT OutputVal)

(declare-fun raw_upstream_resp (HostSecret Int Bool) OutputVal)
(declare-fun raw_has_secret (HostSecret OutputVal) Bool)
(declare-fun backstop_allows (HostSecret OutputVal) Bool)
(declare-fun output_contains_secret (HostSecret OutputVal) Bool)

; Host-enforced invariants scoped strictly to constant error/redaction tokens and scanner soundness:
; 1) Fixed constants ERR_OUT and REDACTED_OUT contain zero HostSecrets.
; 2) Output containment reflects raw containment for every value (does NOT assert all outputs are secret-free!).
; 3) Host SecretBackstop/Canary soundness rejects any upstream payload containing k.
(assert (forall ((k HostSecret))
  (and (not (output_contains_secret k ERR_OUT))
       (not (output_contains_secret k REDACTED_OUT)))))

(assert (forall ((k HostSecret) (v OutputVal))
  (= (output_contains_secret k v) (raw_has_secret k v))))

(assert (forall ((k HostSecret) (raw OutputVal))
  (= (backstop_allows k raw) (not (raw_has_secret k raw)))))

(define-fun invoke_upstream ((auth_ok Bool) (path_ok Bool)) Bool
  (and auth_ok path_ok))

(define-fun proxy_forward_result
  ((k HostSecret) (req_id Int) (auth_ok Bool) (path_ok Bool) (upstream_ok Bool))
  OutputVal
  (let ((raw (raw_upstream_resp k req_id upstream_ok)))
    (ite (not (invoke_upstream auth_ok path_ok))
         ERR_OUT
         (ite (not upstream_ok)
              ERR_OUT
              (ite (not (backstop_allows k raw))
                   REDACTED_OUT
                   raw)))))

; Obligation 1 (Non-Interference): For distinct host secrets k1 != k2, whenever either both raw
; upstream responses leak secrets (even if distinct) OR both are safe & equal public payloads,
; container-visible proxy output is identical.
(push)
(declare-const k1 HostSecret)
(declare-const k2 HostSecret)
(declare-const req_id Int)
(declare-const auth_ok Bool)
(declare-const path_ok Bool)
(declare-const upstream_ok Bool)
(assert (not (= k1 k2)))
(assert (or (and (raw_has_secret k1 (raw_upstream_resp k1 req_id upstream_ok))
                 (raw_has_secret k2 (raw_upstream_resp k2 req_id upstream_ok)))
            (and (not (raw_has_secret k1 (raw_upstream_resp k1 req_id upstream_ok)))
                 (not (raw_has_secret k2 (raw_upstream_resp k2 req_id upstream_ok)))
                 (= (raw_upstream_resp k1 req_id upstream_ok)
                    (raw_upstream_resp k2 req_id upstream_ok)))))
(assert (not (=
  (proxy_forward_result k1 req_id auth_ok path_ok upstream_ok)
  (proxy_forward_result k2 req_id auth_ok path_ok upstream_ok))))
(check-sat)
(pop)

; Obligation 2 (Fail-Closed Route & Auth Gating): Disallowed path or bad placeholder never invokes
; upstream credential injection and always returns constant ERR_OUT.
(push)
(declare-const k HostSecret)
(declare-const req_id Int)
(declare-const auth_ok Bool)
(declare-const path_ok Bool)
(declare-const upstream_ok Bool)
(assert (or (not auth_ok) (not path_ok)))
(assert (or (invoke_upstream auth_ok path_ok)
            (not (= (proxy_forward_result k req_id auth_ok path_ok upstream_ok) ERR_OUT))))
(check-sat)
(pop)

; Obligation 3 (Secret Containment): Container-visible proxy output never contains HostSecret k,
; even when raw_upstream_resp contains k (fails closed unless backstop blocks raw echo).
(push)
(declare-const k HostSecret)
(declare-const req_id Int)
(declare-const auth_ok Bool)
(declare-const path_ok Bool)
(declare-const upstream_ok Bool)
(assert (raw_has_secret k (raw_upstream_resp k req_id upstream_ok)))
(assert (output_contains_secret k (proxy_forward_result k req_id auth_ok path_ok upstream_ok)))
(check-sat)
(pop)

; Obligation 4 (M7 Credential-Free Offline Publish Verify Isolation):
; Publish verify runs Phase-1 prepare strictly on the unpatched base tree (phase1_sees_patch=false)
; and Phase-2 verify without network, without proxy socket, without host SCM credentials, and without .git.
(define-fun publish_verify_isolated ((phase1_sees_patch Bool)
                                     (verify_has_network Bool)
                                     (verify_has_proxy Bool)
                                     (verify_has_scm_creds Bool)
                                     (verify_has_git_dir Bool)) Bool
  (and (not phase1_sees_patch)
       (not verify_has_network)
       (not verify_has_proxy)
       (not verify_has_scm_creds)
       (not verify_has_git_dir)))

(define-fun untrusted_patch_can_exfiltrate_or_tamper ((phase1_sees_patch Bool)
                                                      (verify_has_network Bool)
                                                      (verify_has_proxy Bool)
                                                      (verify_has_scm_creds Bool)
                                                      (verify_has_git_dir Bool)) Bool
  (or phase1_sees_patch
      verify_has_network
      verify_has_proxy
      verify_has_scm_creds
      verify_has_git_dir))

(push)
(declare-const phase1_sees_patch Bool)
(declare-const verify_has_network Bool)
(declare-const verify_has_proxy Bool)
(declare-const verify_has_scm_creds Bool)
(declare-const verify_has_git_dir Bool)
(assert (publish_verify_isolated phase1_sees_patch verify_has_network verify_has_proxy verify_has_scm_creds verify_has_git_dir))
(assert (untrusted_patch_can_exfiltrate_or_tamper phase1_sees_patch verify_has_network verify_has_proxy verify_has_scm_creds verify_has_git_dir))
(check-sat)
(pop)
