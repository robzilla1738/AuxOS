; MIGRATE proof artifact: acknowledged-object retention, atomic publish,
; checkpoint/rollback safety, and recovery completion for the storage
; migration model. Software model only; no hardware claims.
; Pinned definitions: services/storage/src/lib.rs, services/update/src/lib.rs,
; services/block/src/lib.rs, research/upgrades/src/model.rs,
; research/upgrades/proofs/model.json.
(set-logic ALL)

; Pinned native constants.
(define-fun STORAGE_STATE_SCHEMA () Int 1)
(define-fun STORAGE_EXPORT_SCHEMA () Int 1)
(define-fun MAX_OBJECTS () Int 4)
(define-fun UPDATE_MIN_SCHEMA () Int 1)
(define-fun UPDATE_MAX_SCHEMA () Int 4)
(define-fun MIGRATION_SCHEMA_V1 () Int 1)
(define-fun MIGRATION_SCHEMA_V2 () Int 2)
(define-fun PUBLISH_FLUSH_BOUNDARIES () Int 2)
(define-fun MODEL_PHASE_COUNT () Int 6)
(define-fun MODEL_ACTION_COUNT () Int 4)
(define-fun MODEL_FAULT_COUNT () Int 5)
(define-fun V1_MIN_SCHEMA () Int 1)
(define-fun V1_MAX_SCHEMA () Int 1)
(define-fun V2_MIN_SCHEMA () Int 1)
(define-fun V2_MAX_SCHEMA () Int 2)

; Abstract phases.
(define-fun P_SOURCE_READY () Int 0)
(define-fun P_EXPORTED () Int 1)
(define-fun P_RESTORE_INTERRUPTED () Int 2)
(define-fun P_RESTORED () Int 3)
(define-fun P_CHECKPOINT_INTERRUPTED () Int 4)
(define-fun P_MIGRATED () Int 5)

; Abstract actions.
(define-fun ACT_EXPORT () Int 0)
(define-fun ACT_RESTORE () Int 1)
(define-fun ACT_COMMIT () Int 2)
(define-fun ACT_CONFIRM () Int 3)

; Abstract faults at the two publish flush boundaries.
(define-fun FAULT_NONE () Int 0)
(define-fun FAULT_BEFORE_FLUSH_1 () Int 1)
(define-fun FAULT_AFTER_FLUSH_1 () Int 2)
(define-fun FAULT_BEFORE_FLUSH_2 () Int 3)
(define-fun FAULT_AFTER_FLUSH_2 () Int 4)

; Target presence and result encodings.
(define-fun TARGET_CLEAN () Int 0)
(define-fun TARGET_RESTORED () Int 1)
(define-fun RESULT_OK () Int 0)
(define-fun RESULT_ERR_IO () Int 1)

(define-fun valid_phase ((p Int)) Bool
  (and (<= P_SOURCE_READY p) (<= p P_MIGRATED)))
(define-fun valid_action ((a Int)) Bool
  (and (<= ACT_EXPORT a) (<= a ACT_CONFIRM)))
(define-fun valid_fault ((f Int)) Bool
  (and (<= FAULT_NONE f) (<= f FAULT_AFTER_FLUSH_2)))

; Block/root outcome: only flush boundary 2 makes the new root durable.
(define-fun publish_committed ((f Int)) Bool
  (or (= f FAULT_NONE) (= f FAULT_AFTER_FLUSH_2)))
(define-fun publish_old_root_fault ((f Int)) Bool
  (or (= f FAULT_BEFORE_FLUSH_1)
      (= f FAULT_AFTER_FLUSH_1)
      (= f FAULT_BEFORE_FLUSH_2)))
(define-fun step_ok ((f Int)) Bool (= f FAULT_NONE))
(define-fun step_result ((f Int)) Int
  (ite (= f FAULT_NONE) RESULT_OK RESULT_ERR_IO))

; Phase-derived observations matching the Rust/Python model.
(define-fun target_presence ((p Int)) Int
  (ite (or (= p P_RESTORED)
           (= p P_CHECKPOINT_INTERRUPTED)
           (= p P_MIGRATED))
       TARGET_RESTORED
       TARGET_CLEAN))
(define-fun target_exact ((p Int)) Bool
  (or (= (target_presence p) TARGET_CLEAN)
      (= (target_presence p) TARGET_RESTORED)))
(define-fun checkpoint_schema ((p Int)) Int
  (ite (= p P_MIGRATED) MIGRATION_SCHEMA_V2 MIGRATION_SCHEMA_V1))
(define-fun active_version ((_p Int)) Int MIGRATION_SCHEMA_V2)
(define-fun rollback_allowed ((cp Int)) Bool
  (and (<= V1_MIN_SCHEMA cp) (<= cp V1_MAX_SCHEMA)))
(define-fun v1_supports ((cp Int)) Bool
  (and (<= V1_MIN_SCHEMA cp) (<= cp V1_MAX_SCHEMA)))
(define-fun v2_supports ((cp Int)) Bool
  (and (<= V2_MIN_SCHEMA cp) (<= cp V2_MAX_SCHEMA)))
(define-fun phase_invariant ((p Int)) Bool
  (and (valid_phase p)
       (or (= (target_presence p) TARGET_CLEAN)
           (= (target_presence p) TARGET_RESTORED))
       (target_exact p)
       (or (= (checkpoint_schema p) MIGRATION_SCHEMA_V1)
           (= (checkpoint_schema p) MIGRATION_SCHEMA_V2))
       (= (rollback_allowed (checkpoint_schema p))
          (= (checkpoint_schema p) MIGRATION_SCHEMA_V1))
       (= (active_version p) MIGRATION_SCHEMA_V2)))

; Deterministic transition relation of the migration model.
(define-fun step_phase ((p Int) (a Int) (f Int)) Int
  (ite (and (= p P_SOURCE_READY) (= a ACT_EXPORT) (= f FAULT_NONE))
       P_EXPORTED
  (ite (and (or (= p P_EXPORTED) (= p P_RESTORE_INTERRUPTED))
            (= a ACT_RESTORE)
            (publish_committed f))
       P_RESTORED
  (ite (and (or (= p P_EXPORTED) (= p P_RESTORE_INTERRUPTED))
            (= a ACT_RESTORE)
            (publish_old_root_fault f))
       P_RESTORE_INTERRUPTED
  (ite (and (or (= p P_RESTORED) (= p P_CHECKPOINT_INTERRUPTED))
            (= a ACT_COMMIT)
            (publish_committed f))
       P_MIGRATED
  (ite (and (or (= p P_RESTORED) (= p P_CHECKPOINT_INTERRUPTED))
            (= a ACT_COMMIT)
            (publish_old_root_fault f))
       P_CHECKPOINT_INTERRUPTED
  (ite (and (= p P_MIGRATED) (= a ACT_CONFIRM) (= f FAULT_NONE))
       P_MIGRATED
       -1)))))))

(define-fun recovery_action ((p Int)) Int
  (ite (or (= p P_EXPORTED) (= p P_RESTORE_INTERRUPTED))
       ACT_RESTORE
  (ite (or (= p P_RESTORED) (= p P_CHECKPOINT_INTERRUPTED))
       ACT_COMMIT
  (ite (= p P_MIGRATED) ACT_CONFIRM -1))))

(define-fun recover_once ((p Int)) Int
  (step_phase p (recovery_action p) FAULT_NONE))

; 1. Copy-on-write publish mounts either the old complete root or the new
;    complete root, never a torn/absent image, across both flush boundaries.
(echo "migration.block_publish_old_or_new_no_torn")
(push)
(declare-const fault Int)
(declare-const old_complete Bool)
(declare-const new_complete Bool)
(assert (valid_fault fault))
(assert old_complete)
(assert new_complete)
(define-fun mounted_old () Bool (not (publish_committed fault)))
(define-fun mounted_new () Bool (publish_committed fault))
(assert (not (or (and mounted_old old_complete (not mounted_new))
                 (and mounted_new new_complete (not mounted_old)))))
(check-sat)
(pop)

; 2. Every restore fault retains acknowledged objects: a durable restore commit
;    copies the source object into the restored target; earlier faults leave the
;    old clean target root while the source frame is unchanged.
(echo "migration.restore_faults_retain_acknowledged_object")
(push)
(declare-const phase Int)
(declare-const fault Int)
(declare-const ack_obj Bool)
(declare-const source_has Bool)
(declare-const copied Bool)
(assert (or (= phase P_EXPORTED) (= phase P_RESTORE_INTERRUPTED)))
(assert (valid_fault fault))
(assert ack_obj)
(assert source_has)
(assert (=> (and ack_obj source_has) copied))
(define-fun committed () Bool (publish_committed fault))
(define-fun after () Int (step_phase phase ACT_RESTORE fault))
(define-fun source_present_after () Bool source_has)
(define-fun target_present_after () Bool
  (and (= (target_presence after) TARGET_RESTORED) copied))
(define-fun retained_after () Bool (or source_present_after target_present_after))
(assert (not (and retained_after
                  (=> committed (and (= (target_presence after) TARGET_RESTORED) copied))
                  (=> (not committed) (= (target_presence after) TARGET_CLEAN)))))
(check-sat)
(pop)

; 3. Restore interruption never exposes a partial target: faults before the
;    second flush leave a clean target at checkpoint 1; committed restores leave
;    a complete target at checkpoint 1.
(echo "migration.restore_target_never_partial")
(push)
(declare-const phase Int)
(declare-const fault Int)
(assert (or (= phase P_EXPORTED) (= phase P_RESTORE_INTERRUPTED)))
(assert (valid_fault fault))
(define-fun committed () Bool (publish_committed fault))
(define-fun after () Int (step_phase phase ACT_RESTORE fault))
(assert (not (and (valid_phase after)
                  (= (target_presence after)
                     (ite committed TARGET_RESTORED TARGET_CLEAN))
                  (= (checkpoint_schema after) MIGRATION_SCHEMA_V1)
                  (target_exact after))))
(check-sat)
(pop)

; 4. Checkpoint publish is atomic across both flush boundaries and the v1
;    rollback compatibility rule matches the checkpoint schema.
(echo "migration.checkpoint_faults_old_or_new_with_rollback_rule")
(push)
(declare-const phase Int)
(declare-const fault Int)
(assert (or (= phase P_RESTORED) (= phase P_CHECKPOINT_INTERRUPTED)))
(assert (valid_fault fault))
(define-fun committed () Bool (publish_committed fault))
(define-fun after () Int (step_phase phase ACT_COMMIT fault))
(define-fun cp () Int (checkpoint_schema after))
(assert (not (and (valid_phase after)
                  (= (target_presence after) TARGET_RESTORED)
                  (= cp (ite committed MIGRATION_SCHEMA_V2 MIGRATION_SCHEMA_V1))
                  (= (rollback_allowed cp) (not committed)))))
(check-sat)
(pop)

; 5. Reaching Migrated establishes schema 2 safety: v2 supports checkpoint 2,
;    v1 does not, rollback to v1 is rejected, and the target is complete.
(echo "migration.migrated_state_schema_safe_and_target_complete")
(push)
(declare-const phase Int)
(declare-const fault Int)
(assert (or (= phase P_RESTORED) (= phase P_CHECKPOINT_INTERRUPTED)))
(assert (valid_fault fault))
(assert (publish_committed fault))
(define-fun after () Int (step_phase phase ACT_COMMIT fault))
(define-fun cp () Int (checkpoint_schema after))
(assert (not (and (= after P_MIGRATED)
                  (= cp MIGRATION_SCHEMA_V2)
                  (v2_supports cp)
                  (not (v1_supports cp))
                  (not (rollback_allowed cp))
                  (= (target_presence after) TARGET_RESTORED)
                  (target_exact after))))
(check-sat)
(pop)

; 6. The deterministic recovery planner reaches Migrated with schema 2 and a
;    complete target within at most two actions from every non-initial phase.
(echo "migration.recovery_plan_reaches_migrated_within_two_steps")
(push)
(declare-const phase Int)
(assert (valid_phase phase))
(assert (not (= phase P_SOURCE_READY)))
(define-fun once () Int (recover_once phase))
(define-fun twice () Int (recover_once once))
(assert (not (and (= twice P_MIGRATED)
                  (= (checkpoint_schema twice) MIGRATION_SCHEMA_V2)
                  (= (target_presence twice) TARGET_RESTORED)
                  (target_exact twice))))
(check-sat)
(pop)

; 7. Every valid transition preserves the phase invariant and result class.
(echo "migration.all_transitions_preserve_invariant")
(push)
(declare-const phase Int)
(declare-const action Int)
(declare-const fault Int)
(assert (valid_phase phase))
(assert (valid_action action))
(assert (valid_fault fault))
(define-fun after () Int (step_phase phase action fault))
(assert (not (= after -1)))
(assert (not (and (phase_invariant after)
                  (= (step_result fault)
                     (ite (= fault FAULT_NONE) RESULT_OK RESULT_ERR_IO)))))
(check-sat)
(pop)

; 8. Any valid two-step sequence that reaches Migrated retains acknowledged
;    objects in the restored target with schema 2.
(echo "migration.two_step_interruption_to_migrated_retains_acknowledged_object")
(push)
(declare-const phase0 Int)
(declare-const action1 Int)
(declare-const fault1 Int)
(declare-const action2 Int)
(declare-const fault2 Int)
(declare-const ack_obj Bool)
(declare-const source_has Bool)
(declare-const copied Bool)
(assert (valid_phase phase0))
(assert (valid_action action1))
(assert (valid_fault fault1))
(assert (valid_action action2))
(assert (valid_fault fault2))
(define-fun phase1 () Int (step_phase phase0 action1 fault1))
(define-fun phase2 () Int (step_phase phase1 action2 fault2))
(assert (not (= phase1 -1)))
(assert (not (= phase2 -1)))
(assert (= phase2 P_MIGRATED))
(assert ack_obj)
(assert source_has)
(assert (=> (and ack_obj source_has) copied))
(define-fun source_present ((p Int)) Bool source_has)
(define-fun target_present ((p Int)) Bool
  (and (= (target_presence p) TARGET_RESTORED) copied))
(define-fun retained ((p Int)) Bool (or (source_present p) (target_present p)))
(assert (not (and (retained phase0)
                  (retained phase1)
                  (retained phase2)
                  (target_present phase2)
                  (= (checkpoint_schema phase2) MIGRATION_SCHEMA_V2))))
(check-sat)
(pop)
