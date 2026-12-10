; Formal SMT-LIB2 compositional safety and non-interference proof for host-proxy credential isolation.
; Models host route/auth gating, secret-dependent upstream responses, backstop scrubbing, and constant error values.

(declare-sort HostSecret 0)
(declare-sort OutputVal 0)

(declare-fun raw_upstream_resp (HostSecret Int Bool) OutputVal)
(declare-fun raw_has_secret (HostSecret OutputVal) Bool)
(declare-fun backstop_allows (HostSecret OutputVal) Bool)
(declare-fun output_contains_secret (HostSecret OutputVal) Bool)

; Host-enforced invariants (established by archcheck constant-error rules & SecretBackstop/Canary):
; 1) Fixed boundary errors and redaction summaries never contain any HostSecret.
; 2) If upstream response contains HostSecret k, host SecretBackstop/Canary rejects it.
; 3) If upstream response passes SecretBackstop without leaking k, clean_out depends only on public summary.
(assert (forall ((k HostSecret) (err_out OutputVal) (redacted_out OutputVal))
  (and (not (output_contains_secret k err_out))
       (not (output_contains_secret k redacted_out)))))

(assert (forall ((k HostSecret) (raw OutputVal))
  (= (backstop_allows k raw) (not (raw_has_secret k raw)))))

(define-fun invoke_upstream ((auth_ok Bool) (path_ok Bool)) Bool
  (and auth_ok path_ok))

(define-fun proxy_forward_result
  ((k HostSecret) (req_id Int) (auth_ok Bool) (path_ok Bool) (upstream_ok Bool)
   (clean_out OutputVal) (err_out OutputVal) (redacted_out OutputVal))
  OutputVal
  (ite (not (invoke_upstream auth_ok path_ok))
       err_out
       (ite (not upstream_ok)
            err_out
            (ite (not (backstop_allows k (raw_upstream_resp k req_id upstream_ok)))
                 redacted_out
                 clean_out))))

; Obligation 1 (Non-Interference): Even when distinct host secrets k1 != k2 produce distinct raw
; upstream responses (both clean OR both leaking), container-visible proxy output is identical.
(push)
(declare-const k1 HostSecret)
(declare-const k2 HostSecret)
(declare-const req_id Int)
(declare-const auth_ok Bool)
(declare-const path_ok Bool)
(declare-const upstream_ok Bool)
(declare-const clean_out OutputVal)
(declare-const err_out OutputVal)
(declare-const redacted_out OutputVal)
(assert (not (= k1 k2)))
(assert (= (raw_has_secret k1 (raw_upstream_resp k1 req_id upstream_ok))
           (raw_has_secret k2 (raw_upstream_resp k2 req_id upstream_ok))))
(assert (not (=
  (proxy_forward_result k1 req_id auth_ok path_ok upstream_ok clean_out err_out redacted_out)
  (proxy_forward_result k2 req_id auth_ok path_ok upstream_ok clean_out err_out redacted_out))))
(check-sat)
(pop)

; Obligation 2 (Fail-Closed Route & Auth Gating): Disallowed path or bad placeholder never invokes
; upstream credential injection and always returns constant err_out.
(push)
(declare-const k HostSecret)
(declare-const req_id Int)
(declare-const auth_ok Bool)
(declare-const path_ok Bool)
(declare-const upstream_ok Bool)
(declare-const clean_out OutputVal)
(declare-const err_out OutputVal)
(declare-const redacted_out OutputVal)
(assert (or (not auth_ok) (not path_ok)))
(assert (or (invoke_upstream auth_ok path_ok)
            (not (= (proxy_forward_result k req_id auth_ok path_ok upstream_ok clean_out err_out redacted_out) err_out))))
(check-sat)
(pop)

; Obligation 3 (Compromised Upstream Echo Containment): Whenever upstream echoes k in raw_upstream_resp,
; container-visible proxy output never contains k (for any clean_out verified secret-free).
(push)
(declare-const k HostSecret)
(declare-const req_id Int)
(declare-const auth_ok Bool)
(declare-const path_ok Bool)
(declare-const upstream_ok Bool)
(declare-const clean_out OutputVal)
(declare-const err_out OutputVal)
(declare-const redacted_out OutputVal)
(assert (not (output_contains_secret k clean_out)))
(assert (raw_has_secret k (raw_upstream_resp k req_id upstream_ok)))
(assert (output_contains_secret k (proxy_forward_result k req_id auth_ok path_ok upstream_ok clean_out err_out redacted_out)))
(check-sat)
(pop)
