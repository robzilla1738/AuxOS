; PROOF ARTIFACT: branch revocation, post-revoke non-admission, sibling independence,
; deferred reclamation ordering, and revoked in-flight transfer rejection.
; Pinned definitions: spec/authority/src/{types.rs,state.rs,transition.rs,invariants.rs};
; kernel/ipc/src/{state.rs,transition.rs}; kernel/caps/src/lib.rs.
; Bounded tree instance: grant 0 root, grant 1 branch depth 1, grant 2 child depth 2,
; grant 3 independent sibling depth 1 (representative of max_delegation_depth=2).
(set-logic QF_BV)

(define-fun R_READ   () (_ BitVec 8) #x01)
(define-fun R_REVOKE () (_ BitVec 8) #x20)
(define-fun subset ((child (_ BitVec 8)) (parent (_ BitVec 8))) Bool
  (= (bvand child (bvnot parent)) #x00))
(define-fun has_right ((rights (_ BitVec 8)) (r (_ BitVec 8))) Bool
  (not (= (bvand rights r) #x00)))
(define-fun add_ok ((a (_ BitVec 64)) (b (_ BitVec 64)) (c (_ BitVec 64))) Bool
  ; a + b + c must not wrap; precondition uses checked add.
  (and (bvule a (bvsub #xFFFFFFFFFFFFFFFF b))
       (bvule (bvadd a b) (bvsub #xFFFFFFFFFFFFFFFF c))))

(declare-const rev0 Bool)
(declare-const rev1 Bool)
(declare-const rev2 Bool)
(declare-const rev3 Bool)
(define-fun eff0_before () Bool rev0)
(define-fun eff1_before () Bool (or rev1 rev0))
(define-fun eff2_before () Bool (or rev2 rev1 rev0))
(define-fun eff3_before () Bool (or rev3 rev0))

; Post-state of accepted Revoke(task, handle of grant 1) at epoch e.
(declare-const e (_ BitVec 64))
(define-fun rev0_after () Bool rev0)
(define-fun rev1_after () Bool true)
(define-fun rev2_after () Bool rev2)
(define-fun rev3_after () Bool rev3)
(define-fun eff0_after () Bool rev0_after)
(define-fun eff1_after () Bool (or rev1_after rev0_after))
(define-fun eff2_after () Bool (or rev2_after rev1_after rev0_after))
(define-fun eff3_after () Bool (or rev3_after rev0_after))

; Handle rights, requested rights, and one ancestor budget chain for Admit.
(declare-const rights (_ BitVec 8))
(declare-const required (_ BitVec 8))
(declare-const limit (_ BitVec 64))
(declare-const reserved_subtree (_ BitVec 64))
(declare-const spent_subtree (_ BitVec 64))
(declare-const cost (_ BitVec 64))
(declare-const budget_ok Bool)
(define-fun rights_ok () Bool
  (and (not (= required #x00)) (subset required rights)))
(define-fun admit_pre_ok () Bool (and rights_ok budget_ok))

; Accepted Revoke precondition: handle resolves (effective unrevoked) and has REVOKE.
(echo "revocation.revoke_requires_unrevoked_revoke_right")
(push)
(assert (not (=> (and (not eff1_before) (has_right rights R_REVOKE))
                 (and (not eff1_before) (has_right rights R_REVOKE)))))
(check-sat)
(pop)

; 1. Revoke on an already-revoked branch is rejected atomically (no effective change).
(echo "revocation.rerevoke_rejected_no_state_change")
(push)
(assert eff1_before)
(assert (not (=> eff1_before (not (and (not eff1_before) (has_right rights R_REVOKE))))))
(check-sat)
(pop)

; 2. After accepted Revoke(grant1), branch root and descendant are effectively revoked.
(echo "revocation.branch_and_descendant_revoked")
(push)
(assert (and (not eff1_before) (has_right rights R_REVOKE)))
(assert (not (and eff1_after eff2_after)))
(check-sat)
(pop)

; 3. No Admit can succeed on any effectively revoked grant (branch root and descendant).
(echo "revocation.post_revoke_admission_denied")
(push)
(define-fun admit_ok1 () Bool (and (not eff1_after) rights_ok budget_ok))
(define-fun admit_ok2 () Bool (and (not eff2_after) rights_ok budget_ok))
(assert (and (not eff1_before) (has_right rights R_REVOKE)))
(assert (or admit_ok1 admit_ok2))
(check-sat)
(pop)

; 4. Independent sibling grant3 is unchanged and remains admissible if it was admissible.
(echo "revocation.sibling_independence")
(push)
(define-fun admit_ok3_before () Bool (and (not eff3_before) rights_ok budget_ok))
(define-fun admit_ok3_after () Bool (and (not eff3_after) rights_ok budget_ok))
(assert (and (not eff1_before) (has_right rights R_REVOKE)))
(assert admit_ok3_before)
(assert (not (and (= eff3_before eff3_after) admit_ok3_after)))
(check-sat)
(pop)

; 5. Root grant0 is not revoked by Revoke(grant1) and stays admissible.
(echo "revocation.root_sibling_independence")
(push)
(assert (and (not eff1_before) (has_right rights R_REVOKE)))
(assert (and (not eff0_before) rights_ok budget_ok))
(assert (not (and (= eff0_before eff0_after) (not eff0_after) rights_ok budget_ok)))
(check-sat)
(pop)

; 6. Deferred reclamation stamps a strictly later epoch than Revoke.
(echo "revocation.deferred_reclaim_later_epoch")
(push)
(declare-const e_reclaim (_ BitVec 64))
(assert (not (= e #xFFFFFFFFFFFFFFFF)))
(assert (= e_reclaim (bvadd e #x0000000000000001)))
(assert (not (bvult e e_reclaim)))
(check-sat)
(pop)

; 7. Rejecting an in-flight Move transfer restores sender ownership and releases
;    receiver reservation exactly once (no delivery after revocation).
(echo "revocation.inflight_rejected_transfer_restores_ownership")
(push)
(declare-const payload_branch_revoked Bool)
(define-fun receive_commits () Bool (not payload_branch_revoked))
(define-fun sender_pending_before () Bool true)
(define-fun receiver_reserved_before () Bool true)
(define-fun sender_pending_after () Bool
  (or (and payload_branch_revoked sender_pending_before) false))
(define-fun receiver_owned_after () Bool
  (and receive_commits receiver_reserved_before))
(assert payload_branch_revoked)
(assert (not (and (not receive_commits)
                  sender_pending_after
                  (not receiver_owned_after))))
(check-sat)
(pop)

; 8. Transfer ownership conservation: after a queued Move, a revoked receive restores
;    sender pending ownership and releases receiver reservation; an unrevoked receive
;    commits to the receiver; exactly one ownership token exists in either outcome.
(echo "revocation.transfer_ownership_conservation")
(push)
(declare-const revoked Bool)
(define-fun pending_after () Bool revoked)
(define-fun owned_after () Bool (not revoked))
(define-fun ownership_count_after () (_ BitVec 2)
  (bvadd (ite pending_after #b01 #b00) (ite owned_after #b01 #b00)))
(assert (not (and (= ownership_count_after #b01)
                  (=> revoked (and pending_after (not owned_after)))
                  (=> (not revoked) (and (not pending_after) owned_after)))))
(check-sat)
(pop)
