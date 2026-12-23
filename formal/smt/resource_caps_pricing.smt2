; Formal SMT-LIB2 proof for M11 monotonic sandbox resource caps and per-model pricing invariants.
; Every (check-sat) asserts the NEGATION of an invariant and must return unsat.

(define-fun min_pos_real ((a Real) (b Real)) Real
  (ite (<= a 0.0)
       b
       (ite (<= b 0.0)
            a
            (ite (< a b) a b))))

(define-fun cap_valid ((v Real) (lo Real) (hi Real)) Bool
  (or (= v 0.0) (and (>= v lo) (<= v hi))))

(define-fun select_max_dur ((is_craft Bool) (chore_dur Real) (verify_timeout Real)) Real
  (ite is_craft 0.0 chore_dur))

(define-fun select_max_reqs ((is_craft Bool) (chore_reqs Int)) Int
  (ite is_craft 0 chore_reqs))

(define-fun select_max_spend ((is_craft Bool) (chore_spend Real)) Real
  (ite is_craft 0.0 chore_spend))

(define-fun inference_breaker_trips ((is_craft Bool)
                                     (chore_dur Real) (verify_timeout Real) (elapsed Real)
                                     (chore_reqs Int) (reqs Int)
                                     (chore_spend Real) (spend Real)) Bool
  (let ((lim_dur (select_max_dur is_craft chore_dur verify_timeout))
        (lim_reqs (select_max_reqs is_craft chore_reqs))
        (lim_spend (select_max_spend is_craft chore_spend)))
    (or
      (and (> lim_dur 0.0) (>= elapsed lim_dur))
      (and (> lim_reqs 0) (>= reqs lim_reqs))
      (and (> lim_spend 0.0) (>= spend lim_spend)))))

(define-fun estimate_usd ((total_in Real) (cached_in Real) (cache_write_in Real) (out_tok Real)
                          (in_rate Real) (has_cached_rate Bool) (cached_rate Real)
                          (has_write_rate Bool) (write_rate Real) (out_rate Real)) Real
  (let ((clamped_in (ite (< total_in 0.0) 0.0 total_in))
        (clamped_out (ite (< out_tok 0.0) 0.0 out_tok)))
    (let ((clamped_cached (ite (< cached_in 0.0) 0.0 (ite (> cached_in clamped_in) clamped_in cached_in))))
      (let ((rem_in (- clamped_in clamped_cached)))
        (let ((clamped_write (ite (< cache_write_in 0.0) 0.0 (ite (> cache_write_in rem_in) rem_in cache_write_in))))
          (let ((uncached (- rem_in clamped_write))
                (eff_cached (ite has_cached_rate cached_rate in_rate))
                (eff_write (ite has_write_rate write_rate in_rate)))
            (/ (+ (* uncached in_rate)
                  (* clamped_cached eff_cached)
                  (* clamped_write eff_write)
                  (* clamped_out out_rate))
               1000000.0)))))))

; Property 1: Monotonic resource bounding — effective cap NEVER exceeds positive host ceiling,
; NEVER disables a positive ceiling, and NEVER weakens a stricter positive repo cap.
(push)
(declare-const ceiling Real)
(declare-const requested Real)
(declare-const eff Real)
(assert (cap_valid ceiling 6.0 1048576.0))
(assert (cap_valid requested 6.0 1048576.0))
(assert (= eff (min_pos_real ceiling requested)))
(assert (or
  (not (cap_valid eff 6.0 1048576.0))
  (and (> ceiling 0.0) (or (<= eff 0.0) (> eff ceiling)))
  (and (> requested 0.0) (or (<= eff 0.0) (> eff requested)))
  (and (> ceiling 0.0) (> requested 0.0) (< requested ceiling) (not (= eff requested)))
  (and (> ceiling 0.0) (> requested 0.0) (> requested ceiling) (not (= eff ceiling)))))
(check-sat)
(pop)

; Property 2: Meet-semilattice laws (commutativity, associativity, idempotence) for monotonic tightening.
(push)
(declare-const a Real)
(declare-const b Real)
(declare-const c Real)
(assert (>= a 0.0))
(assert (>= b 0.0))
(assert (>= c 0.0))
(assert (or
  (not (= (min_pos_real a b) (min_pos_real b a)))
  (not (= (min_pos_real (min_pos_real a b) c) (min_pos_real a (min_pos_real b c))))
  (not (= (min_pos_real a a) a))
  (not (= (min_pos_real a 0.0) a))))
(check-sat)
(pop)

; Property 3: Craft Mode policy selection drops all chore limits and verify_timeout from
; inference enforcement, so Craft Mode never trips for any caps, pricing, or worker chore settings.
(push)
(declare-const mem_mb Real)
(declare-const cpus Real)
(declare-const verify_timeout Real)
(declare-const chore_dur Real)
(declare-const chore_reqs Int)
(declare-const chore_spend Real)
(declare-const elapsed Real)
(declare-const reqs Int)
(declare-const spend Real)
(assert (and (> mem_mb 0.0) (> cpus 0.0) (> verify_timeout 0.0)))
(assert (and (>= chore_dur 0.0) (>= chore_reqs 0) (>= chore_spend 0.0)))
(assert (or
  (> (select_max_dur true chore_dur verify_timeout) 0.0)
  (> (select_max_reqs true chore_reqs) 0)
  (> (select_max_spend true chore_spend) 0.0)
  (inference_breaker_trips true chore_dur verify_timeout elapsed chore_reqs reqs chore_spend spend)))
(check-sat)
(pop)

; Property 4: Per-model pricing is always non-negative and cached-input discount never increases cost
; when cached_rate <= in_rate (with cache_write_rate == in_rate).
(push)
(declare-const total_in Real)
(declare-const cached_in Real)
(declare-const cache_write_in Real)
(declare-const out_tok Real)
(declare-const in_rate Real)
(declare-const cached_rate Real)
(declare-const write_rate Real)
(declare-const out_rate Real)
(assert (and (>= in_rate 0.0) (>= cached_rate 0.0) (<= cached_rate in_rate) (>= write_rate 0.0) (>= out_rate 0.0)))
(assert (or
  (< (estimate_usd total_in cached_in cache_write_in out_tok in_rate false cached_rate false write_rate out_rate) 0.0)
  (< (estimate_usd total_in cached_in cache_write_in out_tok in_rate true cached_rate true write_rate out_rate) 0.0)
  (> (estimate_usd total_in cached_in cache_write_in out_tok in_rate true cached_rate false write_rate out_rate)
     (estimate_usd total_in cached_in cache_write_in out_tok in_rate false cached_rate false write_rate out_rate))))
(check-sat)
(pop)
