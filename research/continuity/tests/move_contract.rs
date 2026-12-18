//! MOVE continuity contract tests: typed workspaces, snapshots, fresh attenuated grants,
//! component/schema compatibility, deterministic edit conflict reconciliation, pending
//! external effect idempotency/fencing, disconnect recovery, and simulated dual-architecture
//! drill reporting with explicit physical/cross-architecture blockers.

use auxos_continuity::{
    Architecture, ComponentRequirement, ComponentVersion, ConflictChoice, ConflictChoiceSide,
    ContinuityError, DispatchOutcome, EditOpId, EditRecord, EffectDispatch, EffectLedger,
    EffectState, Endpoint, EndpointCapabilities, ExternalEffect, Grant, GrantRequest,
    HandoffPackage, MAX_BYTES_VALUE, MAX_COMPONENTS, MAX_EDIT_LOG, MAX_EFFECTS, MAX_GRANTS,
    MAX_STAGED_HANDOFFS, MAX_TEXT_BYTES, MAX_WORKSPACE_FIELDS, Rights, TypedValue, Version,
    Workspace, WorkspaceEnvelope, WorkspaceKind, WorkspaceSnapshot, run_drill, three_way_reconcile,
};

const OWNER: u64 = 1;
const BOB: u64 = 2;
const CAROL: u64 = 3;
const WS: u64 = 7;
const MACHINE_X86: u64 = 101;
const MACHINE_ARM: u64 = 202;
const NOW: u64 = 100;
const EXPIRES: u64 = 5_000;

fn must_ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!(),
    }
}

fn must_err<T, E: core::fmt::Debug>(result: Result<T, E>) -> E {
    match result {
        Ok(_) => unreachable!(),
        Err(error) => error,
    }
}

fn must_some<T>(value: Option<T>) -> T {
    match value {
        Some(inner) => inner,
        None => unreachable!(),
    }
}

fn requirements() -> Vec<ComponentRequirement> {
    vec![
        must_ok(ComponentRequirement::new(
            "aurora.canvas",
            Version::new(3, 0, 0),
            Version::new(3, 9, 9),
        )),
        must_ok(ComponentRequirement::new(
            "aurora.notes",
            Version::new(2, 0, 0),
            Version::new(2, 9, 9),
        )),
    ]
}

fn caps(
    architecture: Architecture,
    schema: u32,
    canvas: Version,
    notes: Option<Version>,
) -> EndpointCapabilities {
    let mut components = vec![must_ok(ComponentVersion::new("aurora.canvas", canvas))];
    if let Some(notes) = notes {
        components.push(must_ok(ComponentVersion::new("aurora.notes", notes)));
    }
    must_ok(EndpointCapabilities::new(architecture, schema, components))
}

fn origin_endpoint() -> Endpoint {
    must_ok(Endpoint::new(
        MACHINE_X86,
        OWNER,
        caps(
            Architecture::X86_64,
            2,
            Version::new(3, 4, 0),
            Some(Version::new(2, 1, 0)),
        ),
    ))
}

fn destination_endpoint() -> Endpoint {
    must_ok(Endpoint::new(
        MACHINE_ARM,
        OWNER,
        caps(
            Architecture::Aarch64,
            2,
            Version::new(3, 4, 2),
            Some(Version::new(2, 3, 0)),
        ),
    ))
}

fn empty_workspace(id: u64, schema: u32, reqs: Vec<ComponentRequirement>) -> Workspace {
    must_ok(Workspace::new(id, WorkspaceKind::Canvas, schema, reqs))
}

fn apply_edit(
    workspace: &mut Workspace,
    replica: u64,
    seq: u64,
    key: &str,
    value: Option<TypedValue>,
) -> Result<bool, ContinuityError> {
    workspace.apply_edit(EditRecord {
        id: EditOpId { replica, seq },
        key: String::from(key),
        value,
    })
}

fn create_origin_workspace(id: u64) -> (Endpoint, Grant) {
    let mut origin = origin_endpoint();
    must_ok(origin.create_workspace(OWNER, empty_workspace(id, 2, requirements())));
    let grant = must_ok(origin.issue_fresh_grant(
        OWNER,
        id,
        GrantRequest::new(OWNER, Rights::ALL, NOW, EXPIRES),
    ));
    (origin, grant)
}

fn full_offered() -> Rights {
    Rights::READ | Rights::EDIT | Rights::EXPORT | Rights::EFFECT
}

#[test]
fn drill_report_is_deterministic_and_honest() {
    let first = must_ok(run_drill());
    let second = must_ok(run_drill());
    assert_eq!(first.render(), second.render());
    assert_eq!(first.status(), "pass_simulated");
    assert!(first.passed());
    assert_eq!(first.duplicate_effects(), 0);
    assert_eq!(first.physical_devices_status(), "blocked");
    assert_eq!(first.cross_arch_hardware_status(), "blocked");
    let report = first.render();
    assert!(report.starts_with("MOVE_DRILL status=pass_simulated "));
    assert!(report.contains("origin_arch=x86_64 destination_arch=aarch64 reverse_direction=1"));
    assert!(report.contains("disconnect_point=after_accept_before_resume"));
    assert!(report.contains("disconnect_mid_handoff=2"));
    assert!(report.contains("snapshot_integrity=2"));
    assert!(report.contains("edits_preserved=2"));
    assert!(report.contains("fresh_grants=2"));
    assert!(report.contains("fresh_grants_attenuated=2"));
    assert!(report.contains("old_tokens_rejected=6"));
    assert!(report.contains("rights_escalation_denied=2"));
    assert!(report.contains("component_compat=2"));
    assert!(report.contains("schema_compat=2"));
    assert!(report.contains("conflicts_detected=2"));
    assert!(report.contains("conflicts_reconciled=2"));
    assert!(report.contains("pending_effects_reconciled=4"));
    assert!(report.contains("duplicate_effects=0"));
    assert!(report.contains("stale_effects_fenced=2"));
    assert!(report.contains("physical_devices=blocked"));
    assert!(report.contains("cross_arch_hardware=blocked"));
    assert!(report.contains("blocker=no_physical_devices_or_cross_arch_transport"));
}

#[test]
fn typed_workspace_bounds_versions_and_edit_invariants() {
    assert_eq!(
        must_ok(Version::parse("12.34.5678")),
        Version::new(12, 34, 5678)
    );
    assert_eq!(
        must_err(Version::parse("1.2")),
        ContinuityError::InvalidComponentVersion
    );
    assert_eq!(
        must_err(Version::parse("01.2.3")),
        ContinuityError::InvalidComponentVersion
    );
    assert_eq!(
        must_err(Version::parse("1.2.3.4")),
        ContinuityError::InvalidComponentVersion
    );
    let req = must_ok(ComponentRequirement::new(
        "aurora.canvas",
        Version::new(3, 0, 0),
        Version::new(3, 9, 9),
    ));
    assert!(req.accepts(&Version::new(3, 4, 2)));
    assert!(!req.accepts(&Version::new(4, 0, 0)));
    assert_eq!(
        must_err(ComponentRequirement::new(
            "aurora.canvas",
            Version::new(4, 0, 0),
            Version::new(3, 0, 0),
        )),
        ContinuityError::InvalidComponentVersion
    );

    assert!(TypedValue::text(&"t".repeat(MAX_TEXT_BYTES)).is_ok());
    assert_eq!(
        must_err(TypedValue::text(&"t".repeat(MAX_TEXT_BYTES + 1))),
        ContinuityError::InvalidValue
    );
    assert!(TypedValue::bytes(&[7u8; MAX_BYTES_VALUE]).is_ok());
    assert_eq!(
        must_err(TypedValue::bytes(&[7u8; MAX_BYTES_VALUE + 1])),
        ContinuityError::InvalidValue
    );

    assert_eq!(
        must_err(Workspace::new(0, WorkspaceKind::Canvas, 1, vec![])),
        ContinuityError::InvalidArgument
    );
    assert_eq!(
        must_err(Workspace::new(1, WorkspaceKind::Canvas, 0, vec![])),
        ContinuityError::InvalidArgument
    );
    let duplicate_component = vec![
        must_ok(ComponentRequirement::new(
            "aurora.canvas",
            Version::new(1, 0, 0),
            Version::new(1, 0, 0),
        )),
        must_ok(ComponentRequirement::new(
            "aurora.canvas",
            Version::new(1, 0, 0),
            Version::new(1, 0, 0),
        )),
    ];
    assert_eq!(
        must_err(Workspace::new(
            1,
            WorkspaceKind::Canvas,
            1,
            duplicate_component
        )),
        ContinuityError::DuplicateComponent
    );

    let mut workspace = empty_workspace(WS, 2, vec![]);
    let before = workspace.digest();
    assert!(must_ok(apply_edit(
        &mut workspace,
        1,
        1,
        "doc.title",
        Some(must_ok(TypedValue::text("hello"))),
    )));
    assert!(!must_ok(apply_edit(
        &mut workspace,
        1,
        1,
        "doc.title",
        Some(must_ok(TypedValue::text("hello"))),
    )));
    assert_eq!(
        must_err(apply_edit(
            &mut workspace,
            1,
            1,
            "doc.title",
            Some(must_ok(TypedValue::text("different"))),
        )),
        ContinuityError::EditIdCollision
    );
    assert!(must_ok(apply_edit(
        &mut workspace,
        1,
        2,
        "canvas.zoom",
        Some(TypedValue::integer(100)),
    )));
    assert_eq!(
        must_err(apply_edit(
            &mut workspace,
            1,
            3,
            "BAD KEY",
            Some(TypedValue::integer(1)),
        )),
        ContinuityError::InvalidFieldKey
    );
    assert_eq!(
        must_err(apply_edit(
            &mut workspace,
            1,
            4,
            "doc.title",
            Some(TypedValue::Text("x".repeat(MAX_TEXT_BYTES + 1))),
        )),
        ContinuityError::InvalidValue
    );
    assert_eq!(
        must_err(apply_edit(&mut workspace, 1, 5, "missing.key", None)),
        ContinuityError::FieldNotFound
    );
    assert!(workspace.check_invariants());
    assert_ne!(workspace.digest(), before);
    let field_keys: Vec<&str> = workspace
        .fields()
        .iter()
        .map(|field| field.key.as_str())
        .collect();
    assert_eq!(field_keys, vec!["canvas.zoom", "doc.title"]);
    assert!(must_ok(apply_edit(&mut workspace, 1, 6, "doc.title", None)));
    assert_eq!(workspace.field("doc.title"), None);
    assert!(workspace.check_invariants());

    let mut full = empty_workspace(WS + 1, 2, vec![]);
    for index in 0..MAX_WORKSPACE_FIELDS {
        let key = format!("field.{index:02}");
        assert!(must_ok(apply_edit(
            &mut full,
            OWNER,
            index as u64 + 1,
            &key,
            Some(TypedValue::integer(index as i64)),
        )));
    }
    let full_digest = full.digest();
    assert_eq!(
        must_err(apply_edit(
            &mut full,
            OWNER,
            MAX_WORKSPACE_FIELDS as u64 + 1,
            "field.overflow",
            Some(TypedValue::integer(1)),
        )),
        ContinuityError::FieldLimitReached
    );
    assert_eq!(full.edit_log().len(), MAX_WORKSPACE_FIELDS);
    assert_eq!(full.digest(), full_digest);

    let mut logged = empty_workspace(WS + 2, 2, vec![]);
    assert!(must_ok(apply_edit(
        &mut logged,
        OWNER,
        1,
        "doc.title",
        Some(must_ok(TypedValue::text("start"))),
    )));
    for seq in 2..=(MAX_EDIT_LOG as u64) {
        assert!(must_ok(apply_edit(
            &mut logged,
            OWNER,
            seq,
            "doc.title",
            Some(TypedValue::integer(seq as i64)),
        )));
    }
    let logged_digest = logged.digest();
    assert_eq!(
        must_err(apply_edit(
            &mut logged,
            OWNER,
            MAX_EDIT_LOG as u64 + 1,
            "doc.title",
            Some(TypedValue::integer(0)),
        )),
        ContinuityError::EditLogFull
    );
    assert_eq!(logged.digest(), logged_digest);
}

#[test]
fn component_schema_compatibility_and_snapshot_integrity() {
    let (mut origin, root) = create_origin_workspace(WS);
    let _ = must_ok(origin.edit_workspace(
        &root.token,
        WS,
        "doc.title",
        Some(must_ok(TypedValue::text("review"))),
        NOW + 1,
    ));
    let package =
        must_ok(origin.export_handoff(&root.token, WS, MACHINE_ARM, full_offered(), NOW + 2));
    assert!(package.verify().is_ok());
    let package_digest_before = package.package_digest;

    let read_only = must_ok(origin.issue_fresh_grant(
        OWNER,
        WS,
        GrantRequest::new(BOB, Rights::READ, NOW, EXPIRES),
    ));
    assert_eq!(
        must_err(origin.export_handoff(&read_only.token, WS, MACHINE_ARM, Rights::READ, NOW + 3)),
        ContinuityError::InsufficientRights
    );
    assert_eq!(
        must_err(origin.export_handoff(
            &root.token,
            WS,
            MACHINE_ARM,
            Rights::READ | Rights::MANAGE,
            NOW + 3,
        )),
        ContinuityError::RightsEscalation
    );
    assert_eq!(
        must_err(origin.export_handoff(&root.token, WS, MACHINE_ARM, Rights::ALL, NOW + 3,)),
        ContinuityError::RightsEscalation
    );
    assert_eq!(
        must_err(origin.export_handoff(&root.token, WS, MACHINE_ARM, Rights::NONE, NOW + 3)),
        ContinuityError::InvalidRights
    );
    assert_eq!(
        must_err(origin.export_handoff(&root.token, WS, MACHINE_ARM, Rights::EDIT, NOW + 3)),
        ContinuityError::InvalidRights
    );
    assert_eq!(
        must_err(origin.export_handoff(&root.token, WS, 0, full_offered(), NOW + 3)),
        ContinuityError::InvalidArgument
    );

    let mut compatible = destination_endpoint();
    assert_eq!(
        must_err(compatible.accept_handoff(BOB, &package, NOW + 4)),
        ContinuityError::Unauthorized
    );
    assert_eq!(compatible.staged_handoff_count(), 0);

    let mut wrong_target = must_ok(Endpoint::new(
        303,
        OWNER,
        caps(
            Architecture::Aarch64,
            2,
            Version::new(3, 4, 2),
            Some(Version::new(2, 3, 0)),
        ),
    ));
    assert_eq!(
        must_err(wrong_target.accept_handoff(OWNER, &package, NOW + 4)),
        ContinuityError::WrongTargetMachine
    );

    let mut missing_component = must_ok(Endpoint::new(
        MACHINE_ARM,
        OWNER,
        caps(Architecture::Aarch64, 2, Version::new(3, 4, 0), None),
    ));
    assert_eq!(
        must_err(missing_component.accept_handoff(OWNER, &package, NOW + 4)),
        ContinuityError::MissingComponent
    );

    let mut incompatible_version = must_ok(Endpoint::new(
        MACHINE_ARM,
        OWNER,
        caps(
            Architecture::Aarch64,
            2,
            Version::new(4, 0, 0),
            Some(Version::new(2, 1, 0)),
        ),
    ));
    assert_eq!(
        must_err(incompatible_version.accept_handoff(OWNER, &package, NOW + 4)),
        ContinuityError::IncompatibleComponentVersion
    );

    let mut incompatible_schema = must_ok(Endpoint::new(
        MACHINE_ARM,
        OWNER,
        caps(
            Architecture::Aarch64,
            3,
            Version::new(3, 4, 2),
            Some(Version::new(2, 3, 0)),
        ),
    ));
    assert_eq!(
        must_err(incompatible_schema.accept_handoff(OWNER, &package, NOW + 4)),
        ContinuityError::IncompatibleSchema
    );

    let accepted = must_ok(compatible.accept_handoff(OWNER, &package, NOW + 4));
    let duplicate_accepted = must_ok(compatible.accept_handoff(OWNER, &package, NOW + 5));
    assert_eq!(accepted.handoff_id, duplicate_accepted.handoff_id);
    assert_eq!(compatible.staged_handoff_count(), 1);
    let resume = must_ok(compatible.resume_handoff(OWNER, accepted.handoff_id, NOW + 6));
    let fresh = must_ok(compatible.issue_fresh_grant(
        OWNER,
        WS,
        GrantRequest::new(OWNER, Rights::READ | Rights::EDIT, NOW + 7, EXPIRES),
    ));
    let _ = must_ok(compatible.edit_workspace(
        &fresh.token,
        WS,
        "doc.title",
        Some(must_ok(TypedValue::text("destination edit"))),
        NOW + 8,
    ));
    let duplicate_resume = must_ok(compatible.resume_handoff(OWNER, accepted.handoff_id, NOW + 9));
    assert_eq!(resume, duplicate_resume);
    assert_eq!(
        compatible
            .workspace(WS)
            .map(|workspace| { workspace.field("doc.title").cloned() }),
        Ok(Some(must_ok(TypedValue::text("destination edit"))))
    );

    let mut tampered_package = package.clone();
    tampered_package.package_digest[0] ^= 1;
    let mut fresh_dest = destination_endpoint();
    assert_eq!(
        must_err(fresh_dest.accept_handoff(OWNER, &tampered_package, NOW + 10)),
        ContinuityError::HandoffIntegrity
    );

    let mut tampered_snapshot = package.clone();
    tampered_snapshot.snapshot.digest[0] ^= 1;
    assert_eq!(
        must_err(fresh_dest.accept_handoff(OWNER, &tampered_snapshot, NOW + 10)),
        ContinuityError::SnapshotIntegrity
    );

    let mut tampered_time = package.clone();
    tampered_time.snapshot.exported_at += 1;
    assert_eq!(
        must_err(fresh_dest.accept_handoff(OWNER, &tampered_time, NOW + 10)),
        ContinuityError::SnapshotIntegrity
    );

    let mut tampered_version = package.clone();
    tampered_version.snapshot.format_version = 99;
    assert_eq!(
        must_err(fresh_dest.accept_handoff(OWNER, &tampered_version, NOW + 10)),
        ContinuityError::UnsupportedSnapshotVersion
    );

    let mut tampered_workspace = package.clone();
    assert!(must_ok(apply_edit(
        &mut tampered_workspace.snapshot.workspace,
        99,
        1,
        "doc.title",
        Some(must_ok(TypedValue::text("tampered"))),
    )));
    assert_eq!(
        must_err(fresh_dest.accept_handoff(OWNER, &tampered_workspace, NOW + 10)),
        ContinuityError::SnapshotIntegrity
    );
    assert_eq!(package.package_digest, package_digest_before);
    assert_eq!(fresh_dest.staged_handoff_count(), 0);
}

#[test]
fn fresh_attenuated_grants_and_old_token_revocation() {
    let (mut origin, root) = create_origin_workspace(WS);
    let _ = must_ok(origin.edit_workspace(
        &root.token,
        WS,
        "doc.title",
        Some(must_ok(TypedValue::text("base"))),
        NOW + 1,
    ));
    let bob_origin = must_ok(origin.attenuate_grant(
        OWNER,
        &root.token,
        WS,
        GrantRequest::new(BOB, Rights::READ, NOW + 1, EXPIRES),
    ));
    let package =
        must_ok(origin.export_handoff(&root.token, WS, MACHINE_ARM, full_offered(), NOW + 2));
    let mut destination = destination_endpoint();
    let accepted = must_ok(destination.accept_handoff(OWNER, &package, NOW + 3));
    let resume = must_ok(destination.resume_handoff(OWNER, accepted.handoff_id, NOW + 4));
    assert_eq!(resume.generation, 2);
    assert_eq!(destination.grant_count(WS), 0);
    assert_eq!(destination.active_grant_count(WS), 0);

    assert_eq!(
        must_err(destination.authorize_grant(&root.token, WS, Rights::READ, NOW + 5)),
        ContinuityError::WrongMachine
    );
    assert_eq!(
        must_err(destination.authorize_grant(&bob_origin.token, WS, Rights::READ, NOW + 5)),
        ContinuityError::WrongMachine
    );
    assert_eq!(
        must_err(destination.issue_fresh_grant(
            OWNER,
            WS,
            GrantRequest::new(OWNER, Rights::ALL, NOW + 6, EXPIRES),
        )),
        ContinuityError::RightsEscalation
    );
    assert_eq!(
        must_err(destination.issue_fresh_grant(
            OWNER,
            WS,
            GrantRequest::new(OWNER, Rights::READ | Rights::MANAGE, NOW + 6, EXPIRES),
        )),
        ContinuityError::RightsEscalation
    );
    let fresh_rights = Rights::READ | Rights::EDIT | Rights::EFFECT;
    let fresh = must_ok(destination.issue_fresh_grant(
        OWNER,
        WS,
        GrantRequest::new(OWNER, fresh_rights, NOW + 6, EXPIRES),
    ));
    assert_ne!(fresh.token, root.token);
    assert_eq!(fresh.token.machine, MACHINE_ARM);
    assert_eq!(fresh.token.epoch, resume.generation);
    assert_eq!(fresh.rights, fresh_rights);
    assert!(fresh.rights.is_subset_of(full_offered()));
    assert_eq!(fresh.parent, None);
    assert_eq!(destination.grant_count(WS), 1);
    assert_eq!(destination.active_grant_count(WS), 1);
    assert_eq!(
        must_err(destination.authorize_grant(&root.token, WS, Rights::READ, NOW + 7)),
        ContinuityError::WrongMachine
    );

    let child = must_ok(destination.attenuate_grant(
        OWNER,
        &fresh.token,
        WS,
        GrantRequest::new(BOB, Rights::READ, NOW + 7, EXPIRES),
    ));
    assert_eq!(child.parent, Some(fresh.id));
    assert_eq!(child.rights, Rights::READ);
    assert_ne!(child.token, fresh.token);
    assert!(
        must_ok(destination.authorize_grant(&child.token, WS, Rights::READ, NOW + 8)).rights
            == Rights::READ
    );
    assert_eq!(
        must_err(destination.authorize_grant(&child.token, WS, Rights::EDIT, NOW + 8)),
        ContinuityError::InsufficientRights
    );
    assert_eq!(
        must_err(destination.attenuate_grant(
            BOB,
            &child.token,
            WS,
            GrantRequest::new(BOB, Rights::EDIT, NOW + 8, EXPIRES),
        )),
        ContinuityError::RightsEscalation
    );
    assert_eq!(
        must_err(destination.attenuate_grant(
            CAROL,
            &child.token,
            WS,
            GrantRequest::new(CAROL, Rights::READ, NOW + 8, EXPIRES),
        )),
        ContinuityError::Unauthorized
    );
    let mut parent = fresh.clone();
    for _ in 0..4u8 {
        let derived = must_ok(destination.attenuate_grant(
            OWNER,
            &parent.token,
            WS,
            GrantRequest::new(OWNER, Rights::READ, NOW + 9, EXPIRES),
        ));
        assert_eq!(derived.parent, Some(parent.id));
        parent = derived;
    }
    assert_eq!(
        must_err(destination.attenuate_grant(
            OWNER,
            &parent.token,
            WS,
            GrantRequest::new(OWNER, Rights::READ, NOW + 9, EXPIRES),
        )),
        ContinuityError::GrantDepthExceeded
    );

    assert_eq!(
        must_err(destination.issue_fresh_grant(
            OWNER,
            WS,
            GrantRequest::new(OWNER, Rights::READ, NOW + 10, NOW + 10),
        )),
        ContinuityError::InvalidExpiry
    );
    assert_eq!(
        must_err(destination.issue_fresh_grant(
            OWNER,
            WS,
            GrantRequest::new(OWNER, Rights::NONE, NOW + 10, EXPIRES),
        )),
        ContinuityError::InvalidRights
    );
    assert_eq!(
        must_err(destination.issue_fresh_grant(
            OWNER,
            WS,
            GrantRequest::new(0, Rights::READ, NOW + 10, EXPIRES),
        )),
        ContinuityError::InvalidPrincipal
    );
    assert_eq!(
        must_err(destination.issue_fresh_grant(
            BOB,
            WS,
            GrantRequest::new(BOB, Rights::READ, NOW + 10, EXPIRES),
        )),
        ContinuityError::Unauthorized
    );
    let short = must_ok(destination.issue_fresh_grant(
        OWNER,
        WS,
        GrantRequest::new(OWNER, Rights::READ, NOW + 10, NOW + 20),
    ));
    assert!(
        destination
            .authorize_grant(&short.token, WS, Rights::READ, NOW + 19)
            .is_ok()
    );
    assert_eq!(
        must_err(destination.authorize_grant(&short.token, WS, Rights::READ, NOW + 20)),
        ContinuityError::GrantExpired
    );
    must_ok(destination.revoke_grant(OWNER, &short.token));
    assert_eq!(
        must_err(destination.authorize_grant(&short.token, WS, Rights::READ, NOW + 11)),
        ContinuityError::GrantRevoked
    );
    assert_eq!(
        must_err(destination.revoke_grant(BOB, &fresh.token)),
        ContinuityError::Unauthorized
    );
    assert_eq!(
        must_err(destination.revoke_grant(OWNER, &root.token)),
        ContinuityError::WrongMachine
    );
    assert_eq!(
        must_err(destination.revoke_grant(
            OWNER,
            &auxos_continuity::GrantToken {
                machine: MACHINE_ARM,
                epoch: resume.generation,
                nonce: 99_999,
            }
        )),
        ContinuityError::UnknownToken
    );

    let other_ws = must_ok(Workspace::new(WS + 1, WorkspaceKind::Document, 2, vec![]));
    must_ok(destination.create_workspace(OWNER, other_ws));
    let other_grant = must_ok(destination.issue_fresh_grant(
        OWNER,
        WS + 1,
        GrantRequest::new(OWNER, Rights::READ, NOW + 12, EXPIRES),
    ));
    assert_eq!(
        must_err(destination.authorize_grant(&other_grant.token, WS, Rights::READ, NOW + 12)),
        ContinuityError::GrantScopeMismatch
    );

    let envelope = must_ok(origin.export_state(&root.token, WS, NOW + 13));
    assert!(envelope.verify().is_ok());
    let mut tampered_envelope = envelope.clone();
    tampered_envelope.digest[0] ^= 1;
    assert_eq!(
        must_err(destination.preview_reconciliation(
            &fresh.token,
            WS,
            &tampered_envelope,
            NOW + 14,
        )),
        ContinuityError::WorkspaceIntegrity
    );
    let mut changed_envelope = envelope.clone();
    assert!(must_ok(apply_edit(
        &mut changed_envelope.workspace,
        55,
        1,
        "doc.title",
        Some(must_ok(TypedValue::text("changed"))),
    )));
    assert_eq!(
        must_err(destination.preview_reconciliation(&fresh.token, WS, &changed_envelope, NOW + 14)),
        ContinuityError::WorkspaceIntegrity
    );
    let mismatch_envelope = WorkspaceEnvelope::new(empty_workspace(WS + 2, 2, requirements()));
    assert_eq!(
        must_err(destination.preview_reconciliation(
            &fresh.token,
            WS,
            &mismatch_envelope,
            NOW + 14
        )),
        ContinuityError::WorkspaceMismatch
    );

    let mut wrong_receipt = resume.clone();
    wrong_receipt.workspace_id = WS + 9;
    assert_eq!(
        must_err(origin.finalize_handoff_reconnect(OWNER, WS, &wrong_receipt, NOW + 15)),
        ContinuityError::ReceiptMismatch
    );
    let mut wrong_source = resume.clone();
    wrong_source.source_machine = MACHINE_ARM;
    assert_eq!(
        must_err(origin.finalize_handoff_reconnect(OWNER, WS, &wrong_source, NOW + 15)),
        ContinuityError::ReceiptMismatch
    );
    assert_eq!(
        must_err(origin.finalize_handoff_reconnect(BOB, WS, &resume, NOW + 15)),
        ContinuityError::Unauthorized
    );
    origin.disconnect();
    assert_eq!(
        must_err(origin.finalize_handoff_reconnect(OWNER, WS, &resume, NOW + 15)),
        ContinuityError::LinkDown
    );
    origin.connect();
    let retire = must_ok(origin.finalize_handoff_reconnect(OWNER, WS, &resume, NOW + 16));
    assert!(retire.retired);
    assert_eq!(retire.revoked_grants, 2);
    assert_eq!(origin.active_grant_count(WS), 0);
    assert_eq!(
        must_err(origin.authorize_grant(&root.token, WS, Rights::READ, NOW + 17)),
        ContinuityError::GrantRevoked
    );
    assert_eq!(
        must_err(origin.authorize_grant(&bob_origin.token, WS, Rights::READ, NOW + 17)),
        ContinuityError::GrantRevoked
    );
    assert_eq!(
        must_err(origin.edit_workspace(
            &root.token,
            WS,
            "doc.title",
            Some(must_ok(TypedValue::text("late"))),
            NOW + 17,
        )),
        ContinuityError::GrantRevoked
    );
    assert_eq!(
        must_err(origin.export_handoff(&root.token, WS, MACHINE_ARM, full_offered(), NOW + 17,)),
        ContinuityError::GrantRevoked
    );
    assert_eq!(
        must_err(origin.issue_fresh_grant(
            OWNER,
            WS,
            GrantRequest::new(OWNER, Rights::READ, NOW + 17, EXPIRES),
        )),
        ContinuityError::WorkspaceMoved
    );
    let second_retire = must_ok(origin.finalize_handoff_reconnect(OWNER, WS, &resume, NOW + 18));
    assert!(!second_retire.retired);
    assert_eq!(second_retire.revoked_grants, 0);
    assert!(
        destination
            .authorize_grant(&fresh.token, WS, Rights::READ, NOW + 18)
            .is_ok()
    );
}

#[test]
fn three_way_reconciliation_clean_conflict_and_explicit_resolution() {
    let mut base = empty_workspace(WS, 2, vec![]);
    let base_edits = [
        ("a.title", must_ok(TypedValue::text("base"))),
        ("b.count", TypedValue::integer(1)),
        ("c.keep", must_ok(TypedValue::text("same"))),
        ("d.flag", TypedValue::boolean(true)),
        ("e.gone", must_ok(TypedValue::text("old"))),
    ];
    for (index, (key, value)) in base_edits.into_iter().enumerate() {
        let _ = must_ok(apply_edit(
            &mut base,
            OWNER,
            index as u64 + 1,
            key,
            Some(value),
        ));
    }
    let base_digest = base.digest();

    let mut origin = base.clone();
    let _ = must_ok(apply_edit(
        &mut origin,
        10,
        1,
        "a.title",
        Some(must_ok(TypedValue::text("origin"))),
    ));
    let _ = must_ok(apply_edit(
        &mut origin,
        10,
        2,
        "b.count",
        Some(TypedValue::integer(2)),
    ));
    let _ = must_ok(apply_edit(
        &mut origin,
        10,
        3,
        "f.origin",
        Some(must_ok(TypedValue::text("o"))),
    ));
    let _ = must_ok(apply_edit(&mut origin, 10, 4, "e.gone", None));

    let mut destination_clean = base.clone();
    let _ = must_ok(apply_edit(
        &mut destination_clean,
        20,
        1,
        "g.dest",
        Some(TypedValue::integer(9)),
    ));
    let _ = must_ok(apply_edit(
        &mut destination_clean,
        20,
        2,
        "d.flag",
        Some(TypedValue::boolean(false)),
    ));

    let clean = must_ok(three_way_reconcile(&base, &origin, &destination_clean));
    assert!(clean.is_clean());
    let merged = must_some(clean.merged().cloned());
    assert_eq!(
        merged.field("a.title"),
        Some(&must_ok(TypedValue::text("origin")))
    );
    assert_eq!(merged.field("b.count"), Some(&TypedValue::integer(2)));
    assert_eq!(
        merged.field("c.keep"),
        Some(&must_ok(TypedValue::text("same")))
    );
    assert_eq!(merged.field("d.flag"), Some(&TypedValue::boolean(false)));
    assert_eq!(
        merged.field("f.origin"),
        Some(&must_ok(TypedValue::text("o")))
    );
    assert_eq!(merged.field("g.dest"), Some(&TypedValue::integer(9)));
    assert_eq!(merged.field("e.gone"), None);
    assert_eq!(merged.edit_log().len(), 11);
    assert!(merged.check_invariants());
    let clean_again = must_ok(three_way_reconcile(&base, &origin, &destination_clean));
    assert_eq!(merged.digest(), must_some(clean_again.merged()).digest());
    assert_eq!(base.digest(), base_digest);

    let mut destination_conflict = base.clone();
    let _ = must_ok(apply_edit(
        &mut destination_conflict,
        20,
        1,
        "a.title",
        Some(must_ok(TypedValue::text("destination"))),
    ));
    let _ = must_ok(apply_edit(
        &mut destination_conflict,
        20,
        2,
        "d.flag",
        Some(TypedValue::boolean(false)),
    ));
    let _ = must_ok(apply_edit(
        &mut destination_conflict,
        20,
        3,
        "f.origin",
        Some(must_ok(TypedValue::text("d"))),
    ));
    let _ = must_ok(apply_edit(
        &mut destination_conflict,
        20,
        4,
        "g.dest",
        Some(TypedValue::integer(9)),
    ));

    let conflict = must_ok(three_way_reconcile(&base, &origin, &destination_conflict));
    assert!(!conflict.is_clean());
    assert_eq!(conflict.merged(), None);
    assert_eq!(conflict.conflict_count(), 2);
    let report = must_some(conflict.conflict_report());
    let keys: Vec<&str> = report
        .conflicts()
        .iter()
        .map(|field| field.key.as_str())
        .collect();
    assert_eq!(keys, vec!["a.title", "f.origin"]);
    let title_conflict = &report.conflicts()[0];
    assert_eq!(title_conflict.base, Some(must_ok(TypedValue::text("base"))));
    assert_eq!(
        title_conflict.origin,
        Some(must_ok(TypedValue::text("origin")))
    );
    assert_eq!(
        title_conflict.destination,
        Some(must_ok(TypedValue::text("destination")))
    );
    assert_eq!(report.conflict_count(), 2);
    assert_eq!(report.base_digest(), base.digest());
    assert_eq!(report.origin_digest(), origin.digest());
    assert_eq!(report.destination_digest(), destination_conflict.digest());

    assert_eq!(
        must_err(report.resolve(
            &base,
            &origin,
            &destination_conflict,
            &[ConflictChoice::new(
                "a.title",
                ConflictChoiceSide::KeepDestination
            )],
        )),
        ContinuityError::UnresolvedConflict
    );
    assert_eq!(
        must_err(report.resolve(
            &base,
            &origin,
            &destination_conflict,
            &[
                ConflictChoice::new("a.title", ConflictChoiceSide::KeepDestination),
                ConflictChoice::new("a.title", ConflictChoiceSide::KeepOrigin),
                ConflictChoice::new("f.origin", ConflictChoiceSide::KeepOrigin),
            ],
        )),
        ContinuityError::InvalidConflictChoice
    );
    assert_eq!(
        must_err(report.resolve(
            &base,
            &origin,
            &destination_conflict,
            &[
                ConflictChoice::new("a.title", ConflictChoiceSide::KeepDestination),
                ConflictChoice::new("f.origin", ConflictChoiceSide::KeepOrigin),
                ConflictChoice::new("b.count", ConflictChoiceSide::KeepOrigin),
            ],
        )),
        ContinuityError::InvalidConflictChoice
    );
    let choices_a = [
        ConflictChoice::new("a.title", ConflictChoiceSide::KeepDestination),
        ConflictChoice::new("f.origin", ConflictChoiceSide::KeepOrigin),
    ];
    let choices_b = [
        ConflictChoice::new("f.origin", ConflictChoiceSide::KeepOrigin),
        ConflictChoice::new("a.title", ConflictChoiceSide::KeepDestination),
    ];
    let resolved_a = must_ok(report.resolve(&base, &origin, &destination_conflict, &choices_a));
    let resolved_b = must_ok(report.resolve(&base, &origin, &destination_conflict, &choices_b));
    assert_eq!(resolved_a, resolved_b);
    assert_eq!(
        resolved_a.field("a.title"),
        Some(&must_ok(TypedValue::text("destination")))
    );
    assert_eq!(
        resolved_a.field("f.origin"),
        Some(&must_ok(TypedValue::text("o")))
    );
    assert_eq!(resolved_a.field("b.count"), Some(&TypedValue::integer(2)));
    assert_eq!(
        resolved_a.field("d.flag"),
        Some(&TypedValue::boolean(false))
    );
    assert_eq!(resolved_a.field("e.gone"), None);
    assert_eq!(resolved_a.edit_log().len(), 13);
    assert!(resolved_a.check_invariants());

    assert_eq!(
        must_err(report.resolve(&base, &origin, &destination_clean, &choices_a,)),
        ContinuityError::ConflictResolutionMismatch
    );

    let mut mismatched = empty_workspace(WS + 4, 2, vec![]);
    assert!(must_ok(apply_edit(
        &mut mismatched,
        1,
        1,
        "a.title",
        Some(must_ok(TypedValue::text("base"))),
    )));
    assert_eq!(
        must_err(three_way_reconcile(&base, &origin, &mismatched)),
        ContinuityError::WorkspaceMismatch
    );

    let mut foreign = empty_workspace(WS, 2, vec![]);
    let _ = must_ok(apply_edit(
        &mut foreign,
        OWNER,
        1,
        "a.title",
        Some(must_ok(TypedValue::text("foreign"))),
    ));
    assert_eq!(
        must_err(three_way_reconcile(&base, &foreign, &destination_clean)),
        ContinuityError::EditIdCollision
    );

    let mut duplicate_history = origin.clone();
    let _ = must_ok(apply_edit(
        &mut duplicate_history,
        10,
        1,
        "a.title",
        Some(must_ok(TypedValue::text("origin"))),
    ));
    let clean_with_duplicate = must_ok(three_way_reconcile(
        &base,
        &duplicate_history,
        &destination_clean,
    ));
    assert_eq!(
        must_some(clean_with_duplicate.merged()).edit_log().len(),
        11
    );
}

#[test]
fn pending_effects_reconcile_idempotently_and_fence_stale_origin() {
    let effect = must_ok(ExternalEffect::new(1, 9001, "calendar.publish", b"payload"));
    let request = must_ok(EffectDispatch::from_effect(&effect, 1));
    let mut ledger = EffectLedger::new();
    ledger.inject_ack_loss(9001);
    assert_eq!(
        must_err(ledger.dispatch(&request)),
        ContinuityError::AckLost
    );
    assert_eq!(ledger.execution_count(9001), 1);
    assert_eq!(ledger.total_executions(), 1);
    let receipt = must_some(ledger.query(9001));
    let duplicate = must_ok(ledger.dispatch(&request));
    assert!(!duplicate.executed);
    assert_eq!(duplicate.receipt, receipt);
    assert_eq!(ledger.execution_count(9001), 1);
    assert_eq!(ledger.duplicate_suppressed(), 1);

    let different = must_ok(ExternalEffect::new(1, 9001, "calendar.publish", b"other"));
    let different_request = must_ok(EffectDispatch::from_effect(&different, 1));
    assert_eq!(
        must_err(ledger.dispatch(&different_request)),
        ContinuityError::IdempotencyConflict
    );
    assert_eq!(ledger.execution_count(9001), 1);

    must_ok(ledger.fence(9001, 2));
    must_ok(ledger.fence(9001, 2));
    assert_eq!(ledger.fence_epoch(9001), Some(2));
    assert_eq!(
        must_err(ledger.dispatch(&request)),
        ContinuityError::StaleLease
    );
    assert_eq!(ledger.stale_rejected(), 1);
    assert_eq!(ledger.execution_count(9001), 1);
    let next_effect = must_ok(ExternalEffect::new(2, 9002, "mail.send", b"next"));
    let next_request = must_ok(EffectDispatch::from_effect(&next_effect, 2));
    let dispatched = must_ok(ledger.dispatch(&next_request));
    assert!(dispatched.executed);
    assert_eq!(ledger.execution_count(9002), 1);

    let (mut origin, root) = create_origin_workspace(WS);
    let _ = must_ok(origin.edit_workspace(
        &root.token,
        WS,
        "doc.title",
        Some(must_ok(TypedValue::text("effects"))),
        NOW + 1,
    ));
    must_ok(origin.schedule_effect(
        &root.token,
        WS,
        must_ok(ExternalEffect::new(1, 9101, "calendar.publish", b"one")),
        NOW + 2,
    ));
    must_ok(origin.schedule_effect(
        &root.token,
        WS,
        must_ok(ExternalEffect::new(2, 9102, "mail.send", b"two")),
        NOW + 2,
    ));
    let mut handoff_ledger = EffectLedger::new();
    handoff_ledger.inject_ack_loss(9101);
    let outcome = must_ok(origin.dispatch_effect(&root.token, WS, 1, &mut handoff_ledger, NOW + 3));
    assert_eq!(outcome, DispatchOutcome::UnknownAck);
    assert_eq!(
        origin
            .workspace(WS)
            .map(|ws| ws.effect(1).map(ExternalEffect::state)),
        Ok(Some(EffectState::Dispatched))
    );

    let package =
        must_ok(origin.export_handoff(&root.token, WS, MACHINE_ARM, full_offered(), NOW + 4));
    let mut destination = destination_endpoint();
    let accepted = must_ok(destination.accept_handoff(OWNER, &package, NOW + 5));
    origin.disconnect();
    let resume = must_ok(destination.resume_handoff(OWNER, accepted.handoff_id, NOW + 6));
    assert_eq!(resume.pending_effect_count, 2);
    assert_eq!(destination.grant_count(WS), 0);
    let fresh = must_ok(destination.issue_fresh_grant(
        OWNER,
        WS,
        GrantRequest::new(
            OWNER,
            Rights::READ | Rights::EDIT | Rights::EFFECT,
            NOW + 7,
            EXPIRES,
        ),
    ));
    let report =
        must_ok(destination.reconcile_effects(&fresh.token, WS, &mut handoff_ledger, NOW + 8));
    assert_eq!(report.reconciled_from_service, 1);
    assert_eq!(report.dispatched_pending, 1);
    assert_eq!(report.retried_after_dispatch, 0);
    assert_eq!(report.ack_unknown, 0);
    assert_eq!(report.pending_remaining, 0);
    assert_eq!(report.total_executions, 2);
    assert_eq!(handoff_ledger.execution_count(9101), 1);
    assert_eq!(handoff_ledger.execution_count(9102), 1);
    assert_eq!(handoff_ledger.total_executions(), 2);
    let second =
        must_ok(destination.reconcile_effects(&fresh.token, WS, &mut handoff_ledger, NOW + 9));
    assert_eq!(second.already_committed, 2);
    assert_eq!(second.pending_remaining, 0);
    assert_eq!(second.total_executions, 2);
    assert_eq!(
        destination.dispatch_effect(&fresh.token, WS, 1, &mut handoff_ledger, NOW + 10),
        Ok(DispatchOutcome::AlreadyCommitted { receipt_id: 1 })
    );
    origin.connect();
    assert_eq!(
        must_err(origin.dispatch_effect(&root.token, WS, 1, &mut handoff_ledger, NOW + 11)),
        ContinuityError::StaleLease
    );
    assert_eq!(handoff_ledger.total_executions(), 2);

    let mut ack_loss_origin = create_origin_workspace(WS + 10).0;
    let ack_grant = must_ok(ack_loss_origin.issue_fresh_grant(
        OWNER,
        WS + 10,
        GrantRequest::new(OWNER, Rights::ALL, NOW, EXPIRES),
    ));
    must_ok(ack_loss_origin.schedule_effect(
        &ack_grant.token,
        WS + 10,
        must_ok(ExternalEffect::new(5, 9201, "mail.send", b"ack-loss")),
        NOW + 1,
    ));
    let ack_package = must_ok(ack_loss_origin.export_handoff(
        &ack_grant.token,
        WS + 10,
        MACHINE_ARM,
        full_offered(),
        NOW + 2,
    ));
    let mut ack_dest = destination_endpoint();
    let ack_accepted = must_ok(ack_dest.accept_handoff(OWNER, &ack_package, NOW + 3));
    let _ = must_ok(ack_dest.resume_handoff(OWNER, ack_accepted.handoff_id, NOW + 4));
    let ack_fresh = must_ok(ack_dest.issue_fresh_grant(
        OWNER,
        WS + 10,
        GrantRequest::new(
            OWNER,
            Rights::READ | Rights::EDIT | Rights::EFFECT,
            NOW + 5,
            EXPIRES,
        ),
    ));
    let mut ack_ledger = EffectLedger::new();
    ack_ledger.inject_ack_loss(9201);
    let first_ack =
        must_ok(ack_dest.reconcile_effects(&ack_fresh.token, WS + 10, &mut ack_ledger, NOW + 6));
    assert_eq!(first_ack.ack_unknown, 1);
    assert_eq!(first_ack.pending_remaining, 1);
    assert_eq!(first_ack.total_executions, 1);
    let second_ack =
        must_ok(ack_dest.reconcile_effects(&ack_fresh.token, WS + 10, &mut ack_ledger, NOW + 7));
    assert_eq!(second_ack.reconciled_from_service, 1);
    assert_eq!(second_ack.ack_unknown, 0);
    assert_eq!(second_ack.pending_remaining, 0);
    assert_eq!(second_ack.total_executions, 1);
    assert_eq!(ack_ledger.execution_count(9201), 1);

    let mut already_origin = create_origin_workspace(WS + 11).0;
    let already_grant = must_ok(already_origin.issue_fresh_grant(
        OWNER,
        WS + 11,
        GrantRequest::new(OWNER, Rights::ALL, NOW, EXPIRES),
    ));
    let pending_effect = must_ok(ExternalEffect::new(6, 9301, "calendar.publish", b"already"));
    must_ok(already_origin.schedule_effect(
        &already_grant.token,
        WS + 11,
        pending_effect.clone(),
        NOW + 1,
    ));
    let mut already_ledger = EffectLedger::new();
    let pre_request = must_ok(EffectDispatch::from_effect(&pending_effect, 1));
    assert!(must_ok(already_ledger.dispatch(&pre_request)).executed);
    let already_package = must_ok(already_origin.export_handoff(
        &already_grant.token,
        WS + 11,
        MACHINE_ARM,
        full_offered(),
        NOW + 2,
    ));
    assert_eq!(
        already_package
            .snapshot
            .workspace
            .effect(6)
            .map(ExternalEffect::state),
        Some(EffectState::Pending)
    );
    let mut already_dest = destination_endpoint();
    let already_accepted = must_ok(already_dest.accept_handoff(OWNER, &already_package, NOW + 3));
    let _ = must_ok(already_dest.resume_handoff(OWNER, already_accepted.handoff_id, NOW + 4));
    let already_fresh = must_ok(already_dest.issue_fresh_grant(
        OWNER,
        WS + 11,
        GrantRequest::new(
            OWNER,
            Rights::READ | Rights::EDIT | Rights::EFFECT,
            NOW + 5,
            EXPIRES,
        ),
    ));
    let already_report = must_ok(already_dest.reconcile_effects(
        &already_fresh.token,
        WS + 11,
        &mut already_ledger,
        NOW + 6,
    ));
    assert_eq!(already_report.reconciled_from_service, 1);
    assert_eq!(already_report.dispatched_pending, 0);
    assert_eq!(already_report.pending_remaining, 0);
    assert_eq!(already_ledger.execution_count(9301), 1);
    assert_eq!(already_ledger.total_executions(), 1);
}

#[test]
fn effect_limits_and_authorization_are_enforced() {
    let (mut origin, root) = create_origin_workspace(WS);
    let read_only = must_ok(origin.issue_fresh_grant(
        OWNER,
        WS,
        GrantRequest::new(OWNER, Rights::READ, NOW, EXPIRES),
    ));
    let effect = must_ok(ExternalEffect::new(1, 9401, "calendar.publish", b"one"));
    assert_eq!(
        must_err(origin.schedule_effect(&read_only.token, WS, effect.clone(), NOW + 1)),
        ContinuityError::InsufficientRights
    );
    let mut ledger = EffectLedger::new();
    for index in 1..=MAX_EFFECTS {
        let scheduled = must_ok(ExternalEffect::new(
            index as u64,
            9_400 + index as u64,
            "mail.send",
            &[index as u8],
        ));
        must_ok(origin.schedule_effect(&root.token, WS, scheduled, NOW + 1));
    }
    let overflow = must_ok(ExternalEffect::new(
        MAX_EFFECTS as u64 + 1,
        9_499,
        "mail.send",
        b"overflow",
    ));
    assert_eq!(
        must_err(origin.schedule_effect(&root.token, WS, overflow, NOW + 2)),
        ContinuityError::EffectLimitReached
    );
    assert_eq!(
        must_err(origin.schedule_effect(&root.token, WS, effect, NOW + 2)),
        ContinuityError::EffectIdCollision
    );
    let duplicate_key = must_ok(ExternalEffect::new(
        MAX_EFFECTS as u64 + 2,
        9_401,
        "mail.send",
        b"duplicate-key",
    ));
    assert_eq!(
        must_err(origin.schedule_effect(&root.token, WS, duplicate_key, NOW + 2)),
        ContinuityError::IdempotencyConflict
    );

    let (mut effect_origin, effect_root) = create_origin_workspace(WS + 1);
    must_ok(effect_origin.schedule_effect(
        &effect_root.token,
        WS + 1,
        must_ok(ExternalEffect::new(7, 9501, "mail.send", b"auth")),
        NOW + 1,
    ));
    let read_only_effect = must_ok(effect_origin.issue_fresh_grant(
        OWNER,
        WS + 1,
        GrantRequest::new(OWNER, Rights::READ, NOW, EXPIRES),
    ));
    assert_eq!(
        must_err(effect_origin.dispatch_effect(
            &read_only_effect.token,
            WS + 1,
            7,
            &mut ledger,
            NOW + 2,
        )),
        ContinuityError::InsufficientRights
    );
    assert_eq!(
        must_err(effect_origin.reconcile_effects(
            &read_only_effect.token,
            WS + 1,
            &mut ledger,
            NOW + 2,
        )),
        ContinuityError::InsufficientRights
    );
    effect_origin.disconnect();
    assert_eq!(
        must_err(effect_origin.dispatch_effect(
            &effect_root.token,
            WS + 1,
            7,
            &mut ledger,
            NOW + 3,
        )),
        ContinuityError::LinkDown
    );
    assert_eq!(
        must_err(
            effect_origin.reconcile_effects(&effect_root.token, WS + 1, &mut ledger, NOW + 3,)
        ),
        ContinuityError::LinkDown
    );
    effect_origin.connect();
    let outcome =
        must_ok(effect_origin.dispatch_effect(&effect_root.token, WS + 1, 7, &mut ledger, NOW + 4));
    assert!(matches!(
        outcome,
        DispatchOutcome::Committed { executed: true, .. }
    ));
    let cached =
        must_ok(effect_origin.dispatch_effect(&effect_root.token, WS + 1, 7, &mut ledger, NOW + 5));
    assert!(matches!(cached, DispatchOutcome::AlreadyCommitted { .. }));
    assert_eq!(ledger.execution_count(9501), 1);
}

#[test]
fn disconnect_mid_handoff_transitions_preserve_state_and_idempotency() {
    let (mut origin, root) = create_origin_workspace(WS);
    let _ = must_ok(origin.edit_workspace(
        &root.token,
        WS,
        "doc.title",
        Some(must_ok(TypedValue::text("before"))),
        NOW + 1,
    ));
    origin.disconnect();
    assert_eq!(
        must_err(origin.export_handoff(&root.token, WS, MACHINE_ARM, full_offered(), NOW + 2,)),
        ContinuityError::LinkDown
    );
    assert!(
        origin
            .authorize_grant(&root.token, WS, Rights::READ, NOW + 3)
            .is_ok()
    );
    let _ = must_ok(origin.edit_workspace(
        &root.token,
        WS,
        "canvas.pan",
        Some(TypedValue::integer(7)),
        NOW + 3,
    ));
    assert_eq!(
        origin
            .workspace(WS)
            .map(|workspace| { workspace.field("canvas.pan").cloned() }),
        Ok(Some(TypedValue::integer(7)))
    );
    origin.connect();
    let package =
        must_ok(origin.export_handoff(&root.token, WS, MACHINE_ARM, full_offered(), NOW + 4));
    assert_eq!(
        package.snapshot.workspace.field("canvas.pan"),
        Some(&TypedValue::integer(7))
    );
    let mut destination = destination_endpoint();
    let accepted = must_ok(destination.accept_handoff(OWNER, &package, NOW + 5));
    origin.disconnect();
    assert_eq!(
        must_err(origin.export_state(&root.token, WS, NOW + 6)),
        ContinuityError::LinkDown
    );
    let resume = must_ok(destination.resume_handoff(OWNER, accepted.handoff_id, NOW + 7));
    assert_eq!(destination.grant_count(WS), 0);
    let fresh = must_ok(destination.issue_fresh_grant(
        OWNER,
        WS,
        GrantRequest::new(OWNER, Rights::READ | Rights::EDIT, NOW + 8, EXPIRES),
    ));
    let _ = must_ok(destination.edit_workspace(
        &fresh.token,
        WS,
        "doc.title",
        Some(must_ok(TypedValue::text("after"))),
        NOW + 9,
    ));
    let duplicate_resume =
        must_ok(destination.resume_handoff(OWNER, accepted.handoff_id, NOW + 10));
    assert_eq!(resume, duplicate_resume);
    assert_eq!(
        destination
            .workspace(WS)
            .map(|workspace| { workspace.field("doc.title").cloned() }),
        Ok(Some(must_ok(TypedValue::text("after"))))
    );
    let duplicate_accept = must_ok(destination.accept_handoff(OWNER, &package, NOW + 11));
    assert_eq!(duplicate_accept.handoff_id, accepted.handoff_id);
    assert_eq!(destination.staged_handoff_count(), 1);
    assert_eq!(
        destination.authorize_grant(&root.token, WS, Rights::READ, NOW + 12),
        Err(ContinuityError::WrongMachine)
    );
    let second_fresh = must_ok(destination.issue_fresh_grant(
        OWNER,
        WS,
        GrantRequest::new(OWNER, Rights::READ | Rights::EDIT, NOW + 12, EXPIRES),
    ));
    assert_ne!(second_fresh.token, fresh.token);
    assert_eq!(destination.active_grant_count(WS), 2);
}

#[test]
fn grant_attenuation_bounds_expiry_and_revocation_cascades() {
    let (mut origin, root) = create_origin_workspace(WS);
    assert_eq!(
        must_err(origin.attenuate_grant(
            OWNER,
            &root.token,
            WS,
            GrantRequest::new(BOB, Rights::READ, NOW + 1, EXPIRES + 1),
        )),
        ContinuityError::InvalidExpiry
    );
    let child = must_ok(origin.attenuate_grant(
        OWNER,
        &root.token,
        WS,
        GrantRequest::new(BOB, Rights::READ | Rights::EDIT, NOW + 1, EXPIRES),
    ));
    let grandchild = must_ok(origin.attenuate_grant(
        BOB,
        &child.token,
        WS,
        GrantRequest::new(CAROL, Rights::READ, NOW + 2, EXPIRES),
    ));
    let sibling = must_ok(origin.attenuate_grant(
        OWNER,
        &root.token,
        WS,
        GrantRequest::new(CAROL, Rights::READ, NOW + 2, EXPIRES),
    ));
    let independent = must_ok(origin.issue_fresh_grant(
        OWNER,
        WS,
        GrantRequest::new(CAROL, Rights::READ, NOW + 2, EXPIRES),
    ));
    assert!(
        origin
            .authorize_grant(&child.token, WS, Rights::READ, NOW + 3)
            .is_ok()
    );
    let fresh_package =
        must_ok(origin.export_handoff(&root.token, WS, MACHINE_ARM, full_offered(), NOW + 3));
    assert!(fresh_package.verify().is_ok());

    must_ok(origin.revoke_grant(OWNER, &child.token));
    assert_eq!(
        must_err(origin.authorize_grant(&child.token, WS, Rights::READ, NOW + 4)),
        ContinuityError::GrantRevoked
    );
    assert_eq!(
        must_err(origin.authorize_grant(&grandchild.token, WS, Rights::READ, NOW + 4)),
        ContinuityError::GrantRevoked
    );
    assert!(
        origin
            .authorize_grant(&root.token, WS, Rights::READ, NOW + 4)
            .is_ok()
    );
    assert!(
        origin
            .authorize_grant(&sibling.token, WS, Rights::READ, NOW + 4)
            .is_ok()
    );
    assert!(
        origin
            .authorize_grant(&independent.token, WS, Rights::READ, NOW + 4)
            .is_ok()
    );

    must_ok(origin.revoke_grant(OWNER, &root.token));
    assert_eq!(
        must_err(origin.authorize_grant(&root.token, WS, Rights::READ, NOW + 5)),
        ContinuityError::GrantRevoked
    );
    assert_eq!(
        must_err(origin.authorize_grant(&sibling.token, WS, Rights::READ, NOW + 5)),
        ContinuityError::GrantRevoked
    );
    assert_eq!(
        must_err(origin.authorize_grant(&grandchild.token, WS, Rights::READ, NOW + 5)),
        ContinuityError::GrantRevoked
    );
    assert!(
        origin
            .authorize_grant(&independent.token, WS, Rights::READ, NOW + 5)
            .is_ok()
    );

    let invalid_schema = EndpointCapabilities {
        architecture: Architecture::Aarch64,
        schema_version: 0,
        components: Vec::new(),
    };
    assert_eq!(
        must_err(Endpoint::new(MACHINE_ARM, OWNER, invalid_schema)),
        ContinuityError::InvalidArgument
    );
    let duplicate_components = EndpointCapabilities {
        architecture: Architecture::Aarch64,
        schema_version: 2,
        components: vec![
            must_ok(ComponentVersion::new(
                "aurora.canvas",
                Version::new(3, 4, 0),
            )),
            must_ok(ComponentVersion::new(
                "aurora.canvas",
                Version::new(3, 5, 0),
            )),
        ],
    };
    assert_eq!(
        must_err(Endpoint::new(MACHINE_ARM, OWNER, duplicate_components)),
        ContinuityError::DuplicateComponent
    );
}

#[test]
fn grant_staged_handoff_and_capability_bounds_fail_closed() {
    let mut endpoint = must_ok(Endpoint::new(
        MACHINE_ARM,
        OWNER,
        caps(
            Architecture::Aarch64,
            2,
            Version::new(3, 4, 0),
            Some(Version::new(2, 1, 0)),
        ),
    ));
    must_ok(endpoint.create_workspace(OWNER, empty_workspace(WS, 2, vec![])));
    for index in 0..MAX_GRANTS {
        let _ = must_ok(endpoint.issue_fresh_grant(
            OWNER,
            WS,
            GrantRequest::new(OWNER + index as u64 + 1, Rights::READ, NOW, EXPIRES),
        ));
    }
    assert_eq!(
        must_err(endpoint.issue_fresh_grant(
            OWNER,
            WS,
            GrantRequest::new(OWNER, Rights::READ, NOW, EXPIRES),
        )),
        ContinuityError::GrantLimitReached
    );

    let mut origin = origin_endpoint();
    let mut destination = destination_endpoint();
    let mut packages = Vec::new();
    for index in 0..=MAX_STAGED_HANDOFFS {
        let workspace_id = 100 + index as u64;
        must_ok(origin.create_workspace(OWNER, empty_workspace(workspace_id, 2, requirements())));
        let grant = must_ok(origin.issue_fresh_grant(
            OWNER,
            workspace_id,
            GrantRequest::new(OWNER, Rights::ALL, NOW, EXPIRES),
        ));
        packages.push(must_ok(origin.export_handoff(
            &grant.token,
            workspace_id,
            MACHINE_ARM,
            full_offered(),
            NOW + 1,
        )));
    }
    for package in packages.iter().take(MAX_STAGED_HANDOFFS) {
        let _ = must_ok(destination.accept_handoff(OWNER, package, NOW + 2));
    }
    assert_eq!(destination.staged_handoff_count(), MAX_STAGED_HANDOFFS);
    let duplicate = must_ok(destination.accept_handoff(OWNER, &packages[0], NOW + 3));
    assert_eq!(duplicate.handoff_id, 1);
    assert_eq!(destination.staged_handoff_count(), MAX_STAGED_HANDOFFS);
    let overflow = must_some(packages.last().cloned());
    assert_eq!(
        must_err(destination.accept_handoff(OWNER, &overflow, NOW + 3)),
        ContinuityError::HandoffLimitReached
    );

    assert_eq!(
        must_err(Endpoint::new(
            0,
            OWNER,
            caps(
                Architecture::Aarch64,
                2,
                Version::new(3, 4, 0),
                Some(Version::new(2, 1, 0)),
            ),
        )),
        ContinuityError::InvalidArgument
    );
    assert_eq!(
        must_err(Endpoint::new(
            MACHINE_ARM,
            0,
            caps(
                Architecture::Aarch64,
                2,
                Version::new(3, 4, 0),
                Some(Version::new(2, 1, 0)),
            ),
        )),
        ContinuityError::InvalidPrincipal
    );
    assert_eq!(
        must_err(EndpointCapabilities::new(
            Architecture::Aarch64,
            0,
            vec![must_ok(ComponentVersion::new(
                "aurora.canvas",
                Version::new(1, 0, 0)
            ))],
        )),
        ContinuityError::InvalidArgument
    );
    assert_eq!(
        must_err(EndpointCapabilities::new(
            Architecture::Aarch64,
            2,
            vec![
                must_ok(ComponentVersion::new(
                    "aurora.canvas",
                    Version::new(1, 0, 0)
                )),
                must_ok(ComponentVersion::new(
                    "aurora.canvas",
                    Version::new(2, 0, 0)
                )),
            ],
        )),
        ContinuityError::DuplicateComponent
    );
    let too_many: Vec<ComponentVersion> = (0..=MAX_COMPONENTS)
        .map(|index| {
            must_ok(ComponentVersion::new(
                &format!("component.{index}"),
                Version::new(1, 0, 0),
            ))
        })
        .collect();
    assert_eq!(
        must_err(EndpointCapabilities::new(
            Architecture::Aarch64,
            2,
            too_many
        )),
        ContinuityError::ComponentLimitReached
    );

    let snapshot = WorkspaceSnapshot::new(
        &empty_workspace(WS + 9, 2, vec![]),
        MACHINE_X86,
        Architecture::X86_64,
        1,
        NOW,
    );
    let mut package = HandoffPackage {
        snapshot,
        target_machine: MACHINE_ARM,
        offered_rights: full_offered(),
        package_digest: [0u8; 32],
    };
    package.package_digest = package.compute_digest();
    assert!(package.verify().is_ok());
    let mut bad_rights = package.clone();
    bad_rights.offered_rights = Rights::READ | Rights::MANAGE;
    bad_rights.package_digest = bad_rights.compute_digest();
    assert_eq!(
        must_err(bad_rights.verify()),
        ContinuityError::RightsEscalation
    );
    let mut bad_empty = package.clone();
    bad_empty.offered_rights = Rights::NONE;
    bad_empty.package_digest = bad_empty.compute_digest();
    assert_eq!(must_err(bad_empty.verify()), ContinuityError::InvalidRights);
}
