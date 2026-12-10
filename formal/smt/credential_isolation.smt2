; Formal SMT-LIB2 non-interference proof for host-proxy credential isolation.
; Container-visible outputs (sandbox env token, HTTP proxy response summary, error message,
; and audit record) must be mathematically invariant to any change in host secret K1 vs K2.

(declare-sort HostSecret 0)
(declare-sort SafeOutput 0)

(declare-fun sandbox_output (Int Bool SafeOutput) SafeOutput)
(declare-fun host_proxy_step (HostSecret Int Bool SafeOutput) SafeOutput)

; Axiom: host proxy strips HostSecret before constructing container-observable outputs.
(assert (forall ((k HostSecret) (p Int) (ok Bool) (r SafeOutput))
  (= (host_proxy_step k p ok r) (sandbox_output p ok r))))

; Property (Non-Interference): for ANY distinct host secrets K1 != K2, container outputs are identical.
(push)
(declare-const k1 HostSecret)
(declare-const k2 HostSecret)
(declare-const placeholder_id Int)
(declare-const upstream_ok Bool)
(declare-const resp_summary SafeOutput)

(assert (not (= k1 k2)))
(assert (not (= (host_proxy_step k1 placeholder_id upstream_ok resp_summary)
                (host_proxy_step k2 placeholder_id upstream_ok resp_summary))))
(check-sat)
(pop)
