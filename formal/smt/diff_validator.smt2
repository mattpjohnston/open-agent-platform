; Formal SMT-LIB2 bitvector & state-machine proof for plugin diff validation.
; Every (check-sat) asserts a counterexample and must return unsat.

(define-fun is_allowed_regular_mode ((m (_ BitVec 32))) Bool
  (= (bvand m (bvnot #x000001ff)) #x00008000)) ; (m &^ 0o777) == 0o100000

; Property 1: Across all 32-bit modes m, is_allowed_regular_mode NEVER admits
; symlinks (0120xxx), gitlinks (0160xxx), directories (0040xxx), sockets (0140xxx),
; block/char/FIFO (0010xxx/0020xxx/0060xxx), or setuid/setgid/sticky bits (0007000).
(push)
(declare-const m (_ BitVec 32))
(declare-const s_ifmt (_ BitVec 32))
(assert (= s_ifmt (bvand m #x0000f000)))
(assert (is_allowed_regular_mode m))
(assert (or
  (not (= s_ifmt #x00008000))
  (not (= (bvand m #xffff0000) #x00000000))
  (not (= (bvand m #x00000e00) #x00000000))))
(check-sat)
(pop)

; Property 2: Hunk state-machine reachability invariant:
; (saw_old, hunk_allowed, in_hunk) cannot enter in_hunk unless a validated "---" + "+++"
; pair preceded "@@" with no resetting token in between.
(define-fun step_inv ((in_hunk Bool) (hunk_allowed Bool)) Bool
  (=> in_hunk hunk_allowed))

(define-fun transition_ok ((in_hunk Bool) (saw_old Bool) (hunk_allowed Bool) (kind Int)
                           (in_hunk2 Bool) (saw_old2 Bool) (hunk_allowed2 Bool)) Bool
  ; kind: 0=diff_git, 1=old_hdr(---), 2=new_hdr(+++), 3=hunk_hdr(@@), 4=hunk_line, 5=hunk_end, 6=blank
  (ite (= kind 0) (and (= in_hunk2 false) (= saw_old2 false) (= hunk_allowed2 false))
  (ite (= kind 1) (and (not in_hunk) (= in_hunk2 false) (= saw_old2 true) (= hunk_allowed2 false))
  (ite (= kind 2) (and (not in_hunk) (= in_hunk2 false) (= saw_old2 false) (= hunk_allowed2 saw_old))
  (ite (= kind 3) (and (not in_hunk) hunk_allowed (= in_hunk2 true) (= saw_old2 saw_old) (= hunk_allowed2 true))
  (ite (= kind 4) (and in_hunk (= in_hunk2 true) (= saw_old2 saw_old) (= hunk_allowed2 hunk_allowed))
  (ite (= kind 5) (and in_hunk (= in_hunk2 false) (= saw_old2 saw_old) (= hunk_allowed2 hunk_allowed))
                  (and (not in_hunk) (= in_hunk2 false) (= saw_old2 false) (= hunk_allowed2 false)))))))))

(push)
(declare-const in_hunk Bool)
(declare-const saw_old Bool)
(declare-const hunk_allowed Bool)
(declare-const kind Int)
(declare-const in_hunk2 Bool)
(declare-const saw_old2 Bool)
(declare-const hunk_allowed2 Bool)
(assert (step_inv in_hunk hunk_allowed))
(assert (and (>= kind 0) (<= kind 6)))
(assert (transition_ok in_hunk saw_old hunk_allowed kind in_hunk2 saw_old2 hunk_allowed2))
(assert (not (step_inv in_hunk2 hunk_allowed2)))
(check-sat)
(pop)
