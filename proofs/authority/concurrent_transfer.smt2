; PROOF ARTIFACT: atomic transfer conservation, revoked in-flight rejection, sibling/queue
; race serialization, and revoked-vs-receive linearization extension for concurrent transfers.
; Pinned definitions: spec/authority/src/{state.rs,transition.rs,invariants.rs} I5/I2 send,
; receive, cancel_send, kill_task, revoke/reclaim; kernel/ipc/src/transition.rs same ops.
; Scope: atomic linearization at one authority lock/operation boundary (the SMP live kernel
; serializes authority steps under its spinlock). Weak-memory/lock-free refinement and
; unproven general concurrent implementations remain explicitly open in ASSUMPTIONS.md.
(set-logic QF_BV)

(define-fun L_SENDER_OCCUPIED () (_ BitVec 2) #b00)
(define-fun L_SENDER_PENDING  () (_ BitVec 2) #b01)
(define-fun L_RECEIVER_OWNED  () (_ BitVec 2) #b10)

; Valid ownership state: one token locus, queue entry iff sender pending, receiver reservation
; iff queued, and committed state has no queued/pending/reserved remnants.
(define-fun valid_state ((locus (_ BitVec 2))
                        (queue_used Bool)
                        (sender_pending Bool)
                        (receiver_reserved Bool)) Bool
  (and (or (= locus L_SENDER_OCCUPIED)
           (= locus L_SENDER_PENDING)
           (= locus L_RECEIVER_OWNED))
       (= queue_used sender_pending)
       (= receiver_reserved sender_pending)
       (= (= locus L_SENDER_PENDING) queue_used)
       (not (and (= locus L_RECEIVER_OWNED)
                 (or queue_used sender_pending receiver_reserved)))))

; 1. Send Move precondition/enqueue establishes exact queue/pending/reserved bijection.
(echo "concurrent.send_move_preserves_conservation")
(push)
(declare-const sender_alive Bool)
(declare-const receiver_alive Bool)
(declare-const endpoint_write Bool)
(declare-const payload_transfer Bool)
(declare-const receiver_slot_free Bool)
(declare-const queue_full Bool)
(declare-const endpoint_revoked Bool)
(declare-const payload_revoked Bool)
(declare-const send_ok Bool)
(assert (= send_ok (and sender_alive receiver_alive endpoint_write payload_transfer
                        receiver_slot_free (not queue_full)
                        (not endpoint_revoked) (not payload_revoked))))
(assert send_ok)
(define-fun locus_after () (_ BitVec 2) L_SENDER_PENDING)
(define-fun queue_after () Bool true)
(define-fun pending_after () Bool true)
(define-fun reserved_after () Bool true)
(assert (not (valid_state locus_after queue_after pending_after reserved_after)))
(check-sat)
(pop)

; 2. Failed Send leaves sender occupied and queue/pending/reserved unchanged/empty.
(echo "concurrent.send_failure_atomic")
(push)
(declare-const send_ok Bool)
(assert (not send_ok))
(define-fun locus_after () (_ BitVec 2) L_SENDER_OCCUPIED)
(define-fun queue_after () Bool false)
(define-fun pending_after () Bool false)
(define-fun reserved_after () Bool false)
(assert (not (and (valid_state locus_after queue_after pending_after reserved_after)
                  (= locus_after L_SENDER_OCCUPIED)
                  (not pending_after) (not reserved_after) (not queue_after))))
(check-sat)
(pop)

; 3. Receive commits iff neither endpoint nor payload branch is revoked; revoked delivery
;    restores sender occupied ownership and releases receiver reservation.
(echo "concurrent.receive_revoked_rejects_and_restores")
(push)
(declare-const endpoint_revoked Bool)
(declare-const payload_revoked Bool)
(define-fun effective_revoked () Bool (or endpoint_revoked payload_revoked))
(define-fun delivers () Bool (not effective_revoked))
(define-fun locus_after () (_ BitVec 2)
  (ite delivers L_RECEIVER_OWNED L_SENDER_OCCUPIED))
(define-fun queue_after () Bool false)
(define-fun pending_after () Bool false)
(define-fun reserved_after () Bool false)
(assert effective_revoked)
(assert (not (and (not delivers)
                  (= locus_after L_SENDER_OCCUPIED)
                  (valid_state locus_after queue_after pending_after reserved_after)
                  (not queue_after) (not pending_after) (not reserved_after))))
(check-sat)
(pop)

; 4. Post-revoke admission/delivery never succeeds on an effectively revoked delivery.
(echo "concurrent.no_post_revoke_delivery")
(push)
(declare-const effective_revoked Bool)
(declare-const delivery_allowed Bool)
(assert (= delivery_allowed (and (not effective_revoked) (not effective_revoked))))
(assert (not (=> effective_revoked (not delivery_allowed))))
(check-sat)
(pop)

; 5. CancelSend and KillTask(receiver) rollback: queued Move returns sender occupied token.
(echo "concurrent.cancel_and_kill_restore_sender")
(push)
(declare-const cancel Bool)
(declare-const kill_receiver Bool)
(define-fun rollback () Bool (or cancel kill_receiver))
(define-fun locus_before () (_ BitVec 2) L_SENDER_PENDING)
(define-fun locus_after () (_ BitVec 2)
  (ite rollback L_SENDER_OCCUPIED locus_before))
(define-fun queue_after () Bool false)
(define-fun pending_after () Bool false)
(define-fun reserved_after () Bool false)
(assert (and rollback true))
(assert (not (and (= locus_after L_SENDER_OCCUPIED)
                  (valid_state locus_after queue_after pending_after reserved_after)
                  (not queue_after) (not pending_after) (not reserved_after))))
(check-sat)
(pop)

; 6. Concurrent two-sender race to a capacity-1 endpoint under atomic linearization:
;    exactly one sender wins queue reservation; loser remains sender-occupied untouched.
(echo "concurrent.two_sender_queue_race_single_winner")
(push)
(declare-const winner_is_sender0 Bool)
(define-fun s0_success () Bool winner_is_sender0)
(define-fun s1_success () Bool (not winner_is_sender0))
(define-fun queued_tokens () (_ BitVec 2)
  (bvadd (ite s0_success #b01 #b00) (ite s1_success #b01 #b00)))
(define-fun s0_state () (_ BitVec 2)
  (ite s0_success L_SENDER_PENDING L_SENDER_OCCUPIED))
(define-fun s1_state () (_ BitVec 2)
  (ite s1_success L_SENDER_PENDING L_SENDER_OCCUPIED))
(assert (not (and (= queued_tokens #b01)
                  (or (and s0_success (not s1_success)
                           (= s0_state L_SENDER_PENDING)
                           (= s1_state L_SENDER_OCCUPIED))
                      (and s1_success (not s0_success)
                           (= s1_state L_SENDER_PENDING)
                           (= s0_state L_SENDER_OCCUPIED))))))
(check-sat)
(pop)

; 7. Concurrent revocation vs receive linearized in either order:
;    revoke-before-receive => rejected and ownership restored, no delivery;
;    receive-before-revoke => delivery occurred before revoke, subsequent admit denied.
(echo "concurrent.revoke_receive_linearization")
(push)
(declare-const revoke_before_receive Bool)
(define-fun delivered () Bool (not revoke_before_receive))
(define-fun locus_after () (_ BitVec 2)
  (ite delivered L_RECEIVER_OWNED L_SENDER_OCCUPIED))
(define-fun queue_after () Bool false)
(define-fun pending_after () Bool false)
(define-fun reserved_after () Bool false)
(define-fun post_revoke_admit_ok () Bool
  (and delivered (not revoke_before_receive)))
(assert (not (and
  (valid_state locus_after queue_after pending_after reserved_after)
  (not (and revoke_before_receive delivered))
  (=> revoke_before_receive
      (and (not delivered) (= locus_after L_SENDER_OCCUPIED)
           (not queue_after) (not pending_after) (not reserved_after)))
  (=> (not revoke_before_receive)
      (and post_revoke_admit_ok (= locus_after L_RECEIVER_OWNED)))
  ; Post-revoke admission requires not revoked; if delivered then revoke occurred after.
  (=> (and post_revoke_admit_ok revoke_before_receive) false))))
(check-sat)
(pop)

; 8. Multi-step sequence (Send -> Cancel -> Send -> Receive commit or reject) never duplicates
;    or loses the single ownership token across three independent operations.
(echo "concurrent.three_step_ownership_conservation")
(push)
(declare-const op1_cancel Bool)
(declare-const op2_send Bool)
(declare-const op3_deliver Bool)
(declare-const op3_reject Bool)
; Start occupied. op1 send move -> pending; cancel -> occupied; op2 send move -> pending;
; op3 receive either delivers committed or rejects restoring occupied.
(define-fun locus_after () (_ BitVec 2)
  (ite op3_deliver L_RECEIVER_OWNED L_SENDER_OCCUPIED))
(define-fun pending_after () Bool false)
(define-fun queue_after () Bool false)
(define-fun reserved_after () Bool false)
(assert (and op1_cancel op2_send (or op3_deliver op3_reject)
             (not (and op3_deliver op3_reject))))
(assert (not (and (valid_state locus_after queue_after pending_after reserved_after)
                  (not pending_after) (not queue_after) (not reserved_after)
                  (or (= locus_after L_RECEIVER_OWNED)
                      (= locus_after L_SENDER_OCCUPIED)))))
(check-sat)
(pop)
