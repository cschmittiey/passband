// SPDX-License-Identifier: AGPL-3.0-only
//! Capabilities, proposals, decisions, delegation and votes (RFC 005 §2.1, §4).

mod governance;

use governance::*;
use passband_crypto::{CryptoError, NoAdmissionEvidence};
use passband_dag::{NodeHeader, PostTarget};
use passband_hub::agents::{GrantAdmission, GrantError};
use passband_hub::proposals::{ProposalError, ProposalStatus, SpacePolicy};
use passband_proto::GrantId;
use passband_proto::{
    Capability, CapabilityScope, Decision, LensKind, ModerationOp, NamingOpKind, NodeId, NodeKind,
    ProposalRefusal, ProposedAction, ProposedActionKind, RefusalCode,
};

const ALL: &[Capability] = &[
    Capability::Propose,
    Capability::DecideProposals,
    Capability::NameTopic,
    Capability::MoveRun,
    Capability::RenameTopic,
    Capability::UnnameTopic,
    Capability::Moderate,
    Capability::UpdatePrompt,
];

fn denied(capability: Capability) -> ProposalError {
    ProposalError::Refused(RefusalCode::PermissionDenied { capability })
}

fn refused(code: ProposalRefusal) -> ProposalError {
    ProposalError::Refused(RefusalCode::Proposal(code))
}

fn name_b(w: &World) -> ProposedAction {
    ProposedAction::NameTopic {
        tops: vec![w.graph.b],
        slug: "tangent".into(),
        default_lens: LensKind::Stream,
    }
}

fn name_op(w: &World, approver: &Who, proposal: NodeId) -> passband_proto::SignedNamingOp {
    naming(
        approver,
        NamingOpKind::Name {
            topic_id: passband_dag::new_topic_id(T0 + 9_000, [7; 10]),
            tops: vec![w.graph.b],
            slug: "tangent".into(),
            default_lens: LensKind::Stream,
        },
        proposal,
        T0 + 9_000,
    )
}

fn moderate() -> ProposedAction {
    ProposedAction::Moderate {
        target: NodeId([0xee; 32]),
        op: ModerationOp(vec![0xa0]),
        reason: "spam".into(),
    }
}

/// Snapshot of everything an approval could mutate.
fn snapshot(w: &World) -> (passband_dag::SpaceState, Vec<usize>) {
    (
        w.graph.state.clone(),
        vec![
            w.prompts
                .history(passband_hub::prompts::PromptLayer::Topic(w.graph.topic))
                .len(),
        ],
    )
}

// r[verify req-agt-01]
#[test]
fn agents_and_humans_get_byte_identical_capability_answers() {
    let mut w = World::new();
    let human = w.member(10, &[Capability::Propose]);
    let agent = w.member(11, &[Capability::Propose]);
    let scope = CapabilityScope::Space { id: SPACE };

    // `Name` is gated by NameTopic: both are refused, naming the capability.
    let for_human = w
        .grants
        .require(human.id, &scope, Capability::NameTopic, T0 + 500);
    let for_agent = w
        .grants
        .require(agent.id, &scope, Capability::NameTopic, T0 + 500);
    assert_eq!(
        for_human,
        Err(RefusalCode::PermissionDenied {
            capability: Capability::NameTopic
        })
    );
    assert_eq!(for_human, for_agent);
    assert_eq!(
        w.grants.effective(human.id, &scope, T0 + 500),
        w.grants.effective(agent.id, &scope, T0 + 500)
    );

    // ...but Proposal(NameTopic) succeeds for both with Propose.
    let action = name_b(&w);
    let (hn, hp) = proposal(&human, action.clone(), None, T0 + 1_000, 1);
    let (an, ap) = proposal(&agent, action, None, T0 + 1_000, 1);
    let h = w.submit(&hn, &hp).expect("human proposes");
    let a = w.submit(&an, &ap).expect("agent proposes");
    assert_eq!(
        (h.status, a.status),
        (ProposalStatus::Open, ProposalStatus::Open)
    );

    // Without Propose, both are refused the same way.
    let nobody = w.member(12, &[]);
    let (nn, np) = proposal(&nobody, name_b(&w), None, T0 + 1_000, 2);
    assert_eq!(w.submit(&nn, &np), Err(denied(Capability::Propose)));
}

#[test]
fn grants_need_a_real_signature_and_issuer_authority() {
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let scope = CapabilityScope::Space { id: SPACE };

    // A non-manager cannot grant.
    let forged_authority = grant(&alice, alice.id, scope.clone(), ALL, T0 + 100);
    assert_eq!(
        w.grants.admit(
            forged_authority,
            &w.devices,
            &NoAdmissionEvidence,
            T0 + 1_000
        ),
        Err(GrantError::Refused(RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities
        }))
    );

    // A grant claiming the steward but signed by alice does not verify.
    let mut forged = grant(&w.steward, alice.id, scope.clone(), ALL, T0 + 100);
    forged.signature = alice.sign(&forged);
    assert!(matches!(
        w.grants
            .admit(forged, &w.devices, &NoAdmissionEvidence, T0 + 1_000),
        Err(GrantError::Forged(_))
    ));

    // Revocation is a newer grant with a reduced set; an older one arriving
    // late changes nothing.
    let older = grant(&w.steward, alice.id, scope.clone(), ALL, T0 + 50);
    let newer = grant(&w.steward, alice.id, scope.clone(), &[], T0 + 200);
    assert_eq!(
        w.grants
            .admit(newer, &w.devices, &NoAdmissionEvidence, T0 + 1_000),
        Ok(GrantAdmission::Applied)
    );
    assert_eq!(
        w.grants
            .admit(older, &w.devices, &NoAdmissionEvidence, T0 + 1_000),
        Ok(GrantAdmission::Superseded)
    );
    assert!(w.grants.effective(alice.id, &scope, T0 + 300).is_empty());

    // Topic scope is the union of space and topic grants.
    let topic = CapabilityScope::Topic {
        space_id: SPACE,
        topic_id: w.graph.topic,
    };
    let bob = w.member(13, &[Capability::Propose]);
    let topic_grant = grant(
        &w.steward,
        bob.id,
        topic.clone(),
        &[Capability::RenameTopic],
        T0 + 300,
    );
    w.grants
        .admit(topic_grant, &w.devices, &NoAdmissionEvidence, T0 + 1_000)
        .unwrap();
    assert_eq!(
        w.grants.effective(bob.id, &topic, T0 + 400),
        [Capability::Propose, Capability::RenameTopic].into()
    );
    assert_eq!(
        w.grants.effective(bob.id, &scope, T0 + 400),
        [Capability::Propose].into()
    );
}

// r[verify req-agt-02]
#[test]
fn approval_refusals_are_typed_and_change_nothing() {
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let curator = w.member(20, ALL);
    let other = w.member(21, ALL);

    // AlreadyApproved: a second approval after a real execution.
    let id = w.propose(&alice, name_b(&w));
    let digest = w.digest(&name_b(&w));
    let op = name_op(&w, &curator, id);
    let done = w
        .decide_as(&curator, id, Decision::Approve, digest, Some(&op))
        .expect("first approval executes");
    assert!(done.executed);
    let before = snapshot(&w);
    let op2 = name_op(&w, &other, id);
    assert_eq!(
        w.decide_as(&other, id, Decision::Approve, digest, Some(&op2)),
        Err(refused(ProposalRefusal::AlreadyApproved))
    );
    assert_eq!(snapshot(&w), before);

    // AlreadyDismissed.
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let curator = w.member(20, ALL);
    let id = w.propose(&alice, name_b(&w));
    let digest = w.digest(&name_b(&w));
    w.decide_as(&curator, id, Decision::Dismiss, digest, None)
        .expect("dismiss");
    let before = snapshot(&w);
    let op = name_op(&w, &curator, id);
    assert_eq!(
        w.decide_as(&curator, id, Decision::Approve, digest, Some(&op)),
        Err(refused(ProposalRefusal::AlreadyDismissed))
    );
    assert_eq!(snapshot(&w), before);
    assert_eq!(
        w.engine.proposal(&id).unwrap().status,
        ProposalStatus::Dismissed
    );

    // Expired.
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let curator = w.member(20, ALL);
    let (node, mut payload) = proposal(&alice, name_b(&w), None, T0 + 1_000, 1);
    payload.expires_at_ms = Some(T0 + 2_000);
    let node = signed_node(
        &alice,
        SPACE,
        None,
        node.authored_at_ms,
        1,
        &passband_proto::NodePayload::Proposal(payload.clone()),
    );
    let id = w.submit(&node, &payload).unwrap().id;
    let digest = w.digest(&name_b(&w));
    let before = snapshot(&w);
    let op = name_op(&w, &curator, id);
    assert_eq!(
        w.decide_as(&curator, id, Decision::Approve, digest, Some(&op)),
        Err(refused(ProposalRefusal::Expired))
    );
    assert_eq!(snapshot(&w), before);
    assert_eq!(w.engine.proposal(&id).unwrap().status, ProposalStatus::Open);

    // GraphStale: a reply lands under `c` after the approver saw the plan,
    // so carving `b` would now take `d` too.
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let curator = w.member(20, ALL);
    let id = w.propose(&alice, name_b(&w));
    let shown = w.digest(&name_b(&w));
    let c = w.graph.c;
    reply(&mut w.graph, NodeId([0xd4; 32]), c);
    assert_ne!(w.digest(&name_b(&w)), shown, "the plan really changed");
    let before = snapshot(&w);
    let op = name_op(&w, &curator, id);
    assert_eq!(
        w.decide_as(&curator, id, Decision::Approve, shown, Some(&op)),
        Err(refused(ProposalRefusal::GraphStale))
    );
    assert_eq!(snapshot(&w), before);
    assert_eq!(w.engine.proposal(&id).unwrap().status, ProposalStatus::Open);

    // SelfApproval.
    let mut w = World::new();
    let both = w.member(20, ALL);
    let id = w.propose(&both, name_b(&w));
    let digest = w.digest(&name_b(&w));
    let before = snapshot(&w);
    let op = name_op(&w, &both, id);
    assert_eq!(
        w.decide_as(&both, id, Decision::Approve, digest, Some(&op)),
        Err(refused(ProposalRefusal::SelfApproval))
    );
    assert_eq!(snapshot(&w), before);
}

#[test]
fn an_approved_name_runs_the_real_carve_with_the_approvers_op() {
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let curator = w.member(20, ALL);
    let id = w.propose(&alice, name_b(&w));
    let digest = w.digest(&name_b(&w));

    // No op, or an op for a different action, executes nothing.
    assert!(matches!(
        w.decide_as(&curator, id, Decision::Approve, digest, None),
        Err(ProposalError::ExecutionMismatch(_))
    ));
    let wrong = naming(
        &curator,
        NamingOpKind::Name {
            topic_id: passband_dag::new_topic_id(T0, [8; 10]),
            tops: vec![w.graph.c],
            slug: "tangent".into(),
            default_lens: LensKind::Stream,
        },
        id,
        T0 + 9_000,
    );
    assert!(matches!(
        w.decide_as(&curator, id, Decision::Approve, digest, Some(&wrong)),
        Err(ProposalError::ExecutionMismatch(_))
    ));
    // An op signed by someone else is not the approver's.
    let by_alice = name_op(&w, &alice, id);
    assert!(matches!(
        w.decide_as(&curator, id, Decision::Approve, digest, Some(&by_alice)),
        Err(ProposalError::ExecutionMismatch(_))
    ));
    assert_eq!(w.graph.state.topics.len(), 1);

    let op = name_op(&w, &curator, id);
    let outcome = w
        .decide_as(&curator, id, Decision::Approve, digest, Some(&op))
        .unwrap();
    assert!(outcome.executed);
    assert_eq!(w.graph.state.topics.len(), 2);
    let tangent = w
        .graph
        .state
        .topics
        .values()
        .find(|t| t.slug == "tangent")
        .expect("named");
    assert!(tangent.origins.contains(&w.graph.b));
}

// r[verify req-agt-04+2]
#[test]
fn every_decision_drafts_exactly_one_provenance_row() {
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let curator = w.member(20, ALL);

    // Direct: signer = author, no on_behalf_of, approver = decider.
    let id = w.propose(&alice, name_b(&w));
    let digest = w.digest(&name_b(&w));
    let op = name_op(&w, &curator, id);
    let outcome = w
        .decide_as(&curator, id, Decision::Approve, digest, Some(&op))
        .unwrap();
    assert_eq!(outcome.modlog.signer, alice.id);
    assert_eq!(outcome.modlog.on_behalf_of, None);
    assert_eq!(outcome.modlog.approver, curator.id);
    assert_eq!(outcome.modlog.proposal, id);
    assert_eq!(outcome.modlog.plan_digest, digest);

    // Delegated: the agent signs, ellie is represented, with the cert id.
    let mut w = World::new();
    let ellie = w.member(10, &[Capability::Propose]);
    let agent = w.member(11, &[]);
    let curator = w.member(20, ALL);
    let c = cert(
        &ellie,
        agent.id,
        Some(SPACE),
        &[ProposedActionKind::NameTopic],
        T0 + 100_000,
    );
    w.certs.push(c.clone());
    let (node, payload) = proposal(&agent, name_b(&w), Some(reference(&c)), T0 + 1_000, 1);
    let id = w.submit(&node, &payload).unwrap().id;
    let digest = w.digest(&name_b(&w));
    let op = name_op(&w, &curator, id);
    let outcome = w
        .decide_as(&curator, id, Decision::Approve, digest, Some(&op))
        .unwrap();
    assert_eq!(outcome.modlog.signer, agent.id);
    assert_eq!(outcome.modlog.on_behalf_of, Some(reference(&c)));
    assert_eq!(outcome.modlog.approver, curator.id);
}

// r[verify req-agt-05+2]
#[test]
fn neither_the_author_nor_the_delegator_may_approve() {
    // Author.
    let mut w = World::new();
    let both = w.member(20, ALL);
    let id = w.propose(&both, name_b(&w));
    let digest = w.digest(&name_b(&w));
    let op = name_op(&w, &both, id);
    assert_eq!(
        w.decide_as(&both, id, Decision::Approve, digest, Some(&op)),
        Err(refused(ProposalRefusal::SelfApproval))
    );

    // Delegator: ellie delegates to her own agent and then tries to approve
    // what it proposed on her behalf. She holds full approval rights, so
    // only the self-approval rule stands in the way.
    let mut w = World::new();
    let ellie = w.member(10, ALL);
    let agent = w.member(11, &[]);
    let c = cert(
        &ellie,
        agent.id,
        Some(SPACE),
        &[ProposedActionKind::NameTopic],
        T0 + 100_000,
    );
    w.certs.push(c.clone());
    let (node, payload) = proposal(&agent, name_b(&w), Some(reference(&c)), T0 + 1_000, 1);
    let id = w.submit(&node, &payload).unwrap().id;
    let digest = w.digest(&name_b(&w));
    let before = w.graph.state.clone();
    let op = name_op(&w, &ellie, id);
    assert_eq!(
        w.decide_as(&ellie, id, Decision::Approve, digest, Some(&op)),
        Err(refused(ProposalRefusal::SelfApproval))
    );
    assert_eq!(w.graph.state, before);
    assert_eq!(w.engine.proposal(&id).unwrap().status, ProposalStatus::Open);
}

// r[verify req-agt-07]
#[test]
fn delegated_proposals_work_both_ways_and_refuse_bad_certs() {
    for agent_delegates in [false, true] {
        let mut w = World::new();
        let human = w.member(10, &[Capability::Propose]);
        let agent = w.member(11, &[Capability::Propose]);
        let (delegator, delegate) = if agent_delegates {
            (&agent, &human)
        } else {
            (&human, &agent)
        };
        let c = cert(
            delegator,
            delegate.id,
            Some(SPACE),
            &[ProposedActionKind::NameTopic],
            T0 + 100_000,
        );
        w.certs.push(c.clone());
        let (node, payload) = proposal(delegate, name_b(&w), Some(reference(&c)), T0 + 1_000, 1);
        let record = w.submit(&node, &payload).expect("valid delegation");
        assert_eq!(record.author, delegate.id, "the delegate signs");
        assert_eq!(record.proposer(), delegator.id);
    }

    let mut w = World::new();
    let ellie = w.member(10, &[Capability::Propose]);
    let agent = w.member(11, &[]);
    let kinds = [ProposedActionKind::NameTopic];
    let mut nonce = 0;
    let mut try_with = |w: &mut World, c: &passband_proto::DelegationCert, hold: bool, at: i64| {
        nonce += 1;
        if hold {
            w.certs.push(c.clone());
        }
        let (node, payload) = proposal(&agent, name_b(w), Some(reference(c)), at, nonce);
        w.submit(&node, &payload)
    };

    // Missing: the Hub holds no such cert.
    let missing = cert(&ellie, agent.id, Some(SPACE), &kinds, T0 + 100_000);
    assert_eq!(
        try_with(&mut w, &missing, false, T0 + 1_000),
        Err(ProposalError::UnknownDelegation(missing.cert_id))
    );
    // Expired.
    let expired = cert(&ellie, agent.id, Some(SPACE), &kinds, T0 + 500);
    assert!(matches!(
        try_with(&mut w, &expired, true, T0 + 1_000),
        Err(ProposalError::Delegation(
            CryptoError::DelegationExpired { .. }
        ))
    ));
    // Out of scope: pinned to another space.
    let elsewhere = cert(&ellie, agent.id, Some(OTHER_SPACE), &kinds, T0 + 100_000);
    assert!(matches!(
        try_with(&mut w, &elsewhere, true, T0 + 1_000),
        Err(ProposalError::Delegation(
            CryptoError::DelegationSpaceScopeMismatch { .. }
        ))
    ));
    // Action outside allowed_actions.
    let rename_only = cert(
        &ellie,
        agent.id,
        Some(SPACE),
        &[ProposedActionKind::RenameTopic],
        T0 + 100_000,
    );
    assert!(matches!(
        try_with(&mut w, &rename_only, true, T0 + 1_000),
        Err(ProposalError::Delegation(
            CryptoError::DelegationActionNotGranted { .. }
        ))
    ));
    // Exceeds the delegator: bob holds no Propose.
    let bob = w.member(12, &[]);
    let from_bob = cert(&bob, agent.id, Some(SPACE), &kinds, T0 + 100_000);
    assert_eq!(
        try_with(&mut w, &from_bob, true, T0 + 1_000),
        Err(denied(Capability::Propose))
    );

    // Revoked: history stays, the future is blocked.
    let good = cert(&ellie, agent.id, Some(SPACE), &kinds, T0 + 100_000);
    let earlier = try_with(&mut w, &good, true, T0 + 1_000).expect("before revoke");
    w.revokes.push(revoke(&ellie, &good, T0 + 2_000));
    assert!(matches!(
        try_with(&mut w, &good, false, T0 + 3_000),
        Err(ProposalError::Delegation(
            CryptoError::DelegationRevoked { .. }
        ))
    ));
    // Backdating under a revoked cert proves nothing without stream evidence.
    assert!(matches!(
        try_with(&mut w, &good, false, T0 + 1_500),
        Err(ProposalError::Delegation(
            CryptoError::DelegationRevocationNeedsAdmissionEvidence { .. }
        ))
    ));
    assert_eq!(
        w.engine.proposal(&earlier.id),
        Some(&earlier),
        "provenance unchanged"
    );
    // Even with stream evidence that the signed time predates the
    // revocation, a record *admitted* after it is refused: admission is now.
    w.stream_evidence = true;
    let (node, payload) = proposal(&agent, name_b(&w), Some(reference(&good)), T0 + 1_500, 77);
    assert!(matches!(
        w.submit_at(&node, &payload, T0 + 3_000),
        Err(ProposalError::Delegation(
            CryptoError::DelegationRevoked { .. }
        ))
    ));
    w.stream_evidence = false;
    // A cert valid at the signed time but expired at admission is refused.
    let short = cert(&ellie, agent.id, Some(SPACE), &kinds, T0 + 2_000);
    w.certs.push(short.clone());
    let (node, payload) = proposal(&agent, name_b(&w), Some(reference(&short)), T0 + 1_500, 78);
    assert!(matches!(
        w.submit_at(&node, &payload, T0 + 3_000),
        Err(ProposalError::Delegation(
            CryptoError::DelegationExpired { .. }
        ))
    ));
    assert!(
        w.submit_at(&node, &payload, T0 + 1_600).is_ok(),
        "fine while live"
    );

    // A space that disables delegated proposals refuses them.
    let mut w = World::with_policy(SpacePolicy {
        delegated_proposals: false,
    });
    let ellie = w.member(10, &[Capability::Propose]);
    let agent = w.member(11, &[]);
    let c = cert(&ellie, agent.id, Some(SPACE), &kinds, T0 + 100_000);
    w.certs.push(c.clone());
    let (node, payload) = proposal(&agent, name_b(&w), Some(reference(&c)), T0 + 1_000, 1);
    assert_eq!(w.submit(&node, &payload), Err(denied(Capability::Propose)));
}

// r[verify req-agt-08]
#[test]
fn approval_needs_decide_proposals_and_the_actions_own_capability() {
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let helper = w.member(30, &[Capability::DecideProposals, Capability::NameTopic]);
    let namer = w.member(31, &[Capability::NameTopic]);

    let name = w.propose(&alice, name_b(&w));
    let ban = w.propose(&alice, moderate());
    let digest = w.digest(&name_b(&w));
    let ban_digest = w.digest(&moderate());

    // NameTopic without DecideProposals.
    let op = name_op(&w, &namer, name);
    assert_eq!(
        w.decide_as(&namer, name, Decision::Approve, digest, Some(&op)),
        Err(denied(Capability::DecideProposals))
    );
    // Moderate without Moderate: refused, nothing changes.
    let before = w.graph.state.clone();
    assert_eq!(
        w.decide_as(&helper, ban, Decision::Approve, ban_digest, None),
        Err(denied(Capability::Moderate))
    );
    assert_eq!(
        w.decide_as(&helper, ban, Decision::Dismiss, ban_digest, None),
        Err(denied(Capability::Moderate))
    );
    assert_eq!(w.graph.state, before);
    assert_eq!(
        w.engine.proposal(&ban).unwrap().status,
        ProposalStatus::Open
    );

    // The helper can approve the NameTopic it is paired for.
    let op = name_op(&w, &helper, name);
    assert!(
        w.decide_as(&helper, name, Decision::Approve, digest, Some(&op))
            .unwrap()
            .executed
    );
}

#[test]
fn moderation_cannot_be_approved_into_a_fake_execution() {
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let moderator = w.member(20, ALL);
    let ban = w.propose(&alice, moderate());
    let digest = w.digest(&moderate());
    assert_eq!(
        w.decide_as(&moderator, ban, Decision::Approve, digest, None),
        Err(ProposalError::ExecutionUnavailable(
            ProposedActionKind::Moderate
        ))
    );
    assert_eq!(
        w.engine.proposal(&ban).unwrap().status,
        ProposalStatus::Open
    );
    let dismissed = w
        .decide_as(&moderator, ban, Decision::Dismiss, digest, None)
        .unwrap();
    assert!(!dismissed.executed);
}

#[test]
fn an_approved_topic_prompt_update_lands_in_the_prompt_layer() {
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let curator = w.member(20, ALL);
    let action = ProposedAction::UpdateTopicPrompt {
        topic_id: w.graph.topic,
        new_prompt: "propose crystallizing confirmed root causes".into(),
    };
    let id = w.propose(&alice, action.clone());
    let digest = w.digest(&action);
    let outcome = w
        .decide_as(&curator, id, Decision::Approve, digest, None)
        .unwrap();
    assert!(outcome.executed);
    let history = w
        .prompts
        .history(passband_hub::prompts::PromptLayer::Topic(w.graph.topic));
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].proposal, Some(id));
    assert_eq!(history[0].set_by, curator.id);
}

fn poll(multi_select: bool, allow_change: bool) -> ProposedAction {
    ProposedAction::Poll {
        question: "second mirror hub?".into(),
        options: vec!["yes".into(), "no".into(), "later".into()],
        multi_select,
        allow_change_until_close: allow_change,
        closes_at_ms: T0 + 50_000,
    }
}

// r[verify req-agt-09]
#[test]
fn advisory_and_poll_decisions_mutate_nothing() {
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let assignee = w.member(40, &[]);
    let decider = w.member(41, &[Capability::DecideProposals]);

    let advisory = ProposedAction::Advisory {
        title: "spin up a second Mirror Hub".into(),
        details_markdown: "in another region".into(),
        assignees: vec![assignee.id],
    };
    let adv = w.propose(&alice, advisory.clone());
    let pol = w.propose(&alice, poll(false, false));
    let before = snapshot(&w);

    // An assignee (no grants at all) enacts the advisory.
    let enacted = w
        .decide_as(
            &assignee,
            adv,
            Decision::Enacted {
                note: Some("mirror is live".into()),
            },
            w.digest(&advisory),
            None,
        )
        .expect("assignee enacts");
    assert!(!enacted.executed);
    assert_eq!(enacted.status, ProposalStatus::Enacted);
    assert_eq!(enacted.modlog.approver, assignee.id);

    // A DecideProposals holder approves the poll: nothing executes.
    let approved = w
        .decide_as(
            &decider,
            pol,
            Decision::Approve,
            w.digest(&poll(false, false)),
            None,
        )
        .unwrap();
    assert!(!approved.executed);
    assert_eq!(
        snapshot(&w),
        before,
        "dag, topics, merge_homes, ledger, prompts identical"
    );

    // Enacted only closes an Advisory; strangers cannot enact.
    let name = w.propose(&alice, name_b(&w));
    assert_eq!(
        w.decide_as(
            &decider,
            name,
            Decision::Enacted { note: None },
            w.digest(&name_b(&w)),
            None
        ),
        Err(ProposalError::DecisionNotApplicable)
    );
    // An Advisory closes through Enacted or Dismiss by a steward or an
    // assignee only: not by Approve, and not by a mere DecideProposals holder.
    let adv2 = w.propose(&alice, advisory.clone());
    let stranger = w.member(42, &[]);
    for who in [&stranger, &decider] {
        assert_eq!(
            w.decide_as(
                who,
                adv2,
                Decision::Enacted { note: None },
                w.digest(&advisory),
                None
            ),
            Err(ProposalError::NotStewardOrAssignee)
        );
    }
    assert_eq!(
        w.decide_as(
            &assignee,
            adv2,
            Decision::Approve,
            w.digest(&advisory),
            None
        ),
        Err(ProposalError::DecisionNotApplicable)
    );
    let steward = Who::new(1);
    let closed = w
        .decide_as(&steward, adv2, Decision::Dismiss, w.digest(&advisory), None)
        .expect("a steward dismisses");
    assert_eq!(closed.status, ProposalStatus::Dismissed);
}

// r[verify req-agt-09]
#[test]
fn ballots_count_once_per_principal() {
    for allow_change in [true, false] {
        let mut w = World::new();
        let alice = w.member(10, &[Capability::Propose]);
        let voter = w.member(50, &[]);
        let other = w.member(51, &[]);
        let id = w.propose(&alice, poll(false, allow_change));

        let (first, fp) = vote(&voter, id, &[0], T0 + 10_000, 1);
        let (second, sp) = vote(&voter, id, &[1], T0 + 20_000, 2);
        let (third, tp) = vote(&other, id, &[2], T0 + 20_000, 3);
        for (node, payload) in [(&second, &sp), (&first, &fp), (&third, &tp)] {
            w.vote(node, payload).unwrap();
        }
        // Re-delivering a ballot is not a second ballot.
        w.vote(&first, &fp).unwrap();

        let tally = w.engine.tally_votes(id, T0 + 30_000).unwrap();
        let expected = if allow_change { [0, 1, 1] } else { [1, 0, 1] };
        assert_eq!(tally.per_option, expected, "allow_change = {allow_change}");
        assert_eq!(tally.invalidated, 1);
        assert!(!tally.closed);
    }
}

// r[verify req-agt-09]
#[test]
fn late_and_malformed_ballots_are_not_counted() {
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let id = w.propose(&alice, poll(false, true));
    let early = w.member(50, &[]);
    let late = w.member(51, &[]);
    let greedy = w.member(52, &[]);
    let out_of_range = w.member(53, &[]);

    for (who, choices, at) in [
        (&early, vec![0], T0 + 10_000),
        (&late, vec![1], T0 + 60_000),
        (&greedy, vec![0, 1], T0 + 10_000),
        (&out_of_range, vec![7], T0 + 10_000),
    ] {
        let (node, payload) = vote(who, id, &choices, at, 1);
        w.vote(&node, &payload).expect("a valid DAG node");
    }
    let tally = w.engine.tally_votes(id, T0 + 70_000).unwrap();
    assert_eq!(tally.per_option, [1, 0, 0], "no partial counts");
    assert_eq!(tally.invalidated, 3);
    assert!(tally.closed);
    assert_eq!(tally.closes_at_ms, Some(T0 + 50_000));

    // A vote on an unknown proposal is refused.
    let (node, payload) = vote(&early, NodeId([0x99; 32]), &[0], T0, 9);
    assert_eq!(
        w.vote(&node, &payload),
        Err(ProposalError::Refused(RefusalCode::UnknownNode {
            node_id: NodeId([0x99; 32])
        }))
    );
}

// r[verify req-agt-09]
#[test]
fn five_hundred_ballots_never_touch_leaves_or_block_a_carve() {
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let id = w.propose(&alice, poll(true, true));

    // The Proposal node itself is a reply in the topic.
    let c = w.graph.c;
    passband_dag::post(
        &mut w.graph.state,
        NodeHeader::topology(id, vec![c], NodeKind::Proposal, T0 + 1_000),
        PostTarget::Topic(w.graph.topic),
    )
    .unwrap();
    let leaves = |w: &World| -> Vec<_> {
        w.graph
            .state
            .topics
            .values()
            .map(|t| t.leaves.clone())
            .collect()
    };
    let before_leaves = leaves(&w);
    let before_homes = w.graph.state.merge_homes.clone();
    let before_plan = passband_dag::preview(&w.graph.state, &[w.graph.b]).unwrap();

    for n in 0..500u16 {
        let seed = n.to_be_bytes();
        let who = governance_voter(&mut w, seed);
        let (node, payload) = vote(&who, id, &[n % 3], T0 + 10_000, u128::from(n));
        passband_dag::post(
            &mut w.graph.state,
            NodeHeader::annotation(
                passband_proto::node_id(&node),
                NodeKind::Vote,
                id,
                T0 + 10_000,
            ),
            PostTarget::Topic(w.graph.topic),
        )
        .unwrap();
        w.vote(&node, &payload).unwrap();
    }

    assert_eq!(leaves(&w), before_leaves);
    assert_eq!(w.graph.state.merge_homes, before_homes);
    assert_eq!(
        passband_dag::preview(&w.graph.state, &[w.graph.b]).unwrap(),
        before_plan,
        "the carve is as valid as before the ballots"
    );
    let tally = w.engine.tally_votes(id, T0 + 20_000).unwrap();
    assert_eq!(tally.per_option.iter().sum::<u32>(), 500);
    assert_eq!(tally.invalidated, 0);
}

/// A distinct voter per two-byte seed, with a registered device.
fn governance_voter(w: &mut World, seed: [u8; 2]) -> Who {
    let who = Who::with_id(
        passband_proto::PrincipalId([seed[0], seed[1], 0xbe, 0xef].repeat(8).try_into().unwrap()),
        [seed[0], seed[1], 0x77, 0x11].repeat(8).try_into().unwrap(),
    );
    w.devices.add(&who);
    who
}

#[test]
fn authority_is_judged_at_admission_time_not_the_signed_timestamp() {
    let mut w = World::new();
    let manager = w.member(60, &[]);
    let scope = CapabilityScope::Space { id: SPACE };
    let mut temporary = grant(
        &w.steward,
        manager.id,
        scope.clone(),
        &[Capability::ManageCapabilities],
        T0 + 100,
    );
    temporary.expires_at_ms = Some(T0 + 1_000);
    temporary.grant_id = GrantId::from_bytes(temporary.compute_grant_id());
    temporary.signature = w.steward.sign(&temporary);
    w.grants
        .admit(temporary, &w.devices, &NoAdmissionEvidence, T0 + 100)
        .unwrap();

    // While it lasts, the manager can grant.
    let friend = w.member(61, &[]);
    let live = grant(
        &manager,
        friend.id,
        scope.clone(),
        &[Capability::Propose],
        T0 + 500,
    );
    assert_eq!(
        w.grants
            .admit(live, &w.devices, &NoAdmissionEvidence, T0 + 500),
        Ok(GrantAdmission::Applied)
    );
    // After it lapses, a grant dated inside the old window is refused.
    let backdated = grant(&manager, friend.id, scope.clone(), ALL, T0 + 600);
    assert_eq!(
        w.grants
            .admit(backdated, &w.devices, &NoAdmissionEvidence, T0 + 2_000),
        Err(GrantError::Refused(RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities
        }))
    );
    // A grant from the future is refused outright.
    let future = grant(&w.steward, friend.id, scope, ALL, T0 + 10_000_000);
    assert!(matches!(
        w.grants
            .admit(future, &w.devices, &NoAdmissionEvidence, T0 + 2_000),
        Err(GrantError::Refused(RefusalCode::ClockSkew { .. }))
    ));

    // A decision dated before the proposal expired, admitted after, is late.
    let alice = w.member(10, &[Capability::Propose]);
    let curator = w.member(20, ALL);
    let (node, mut payload) = proposal(&alice, name_b(&w), None, T0 + 1_000, 1);
    payload.expires_at_ms = Some(T0 + 2_000);
    let node = signed_node(
        &alice,
        SPACE,
        None,
        node.authored_at_ms,
        1,
        &passband_proto::NodePayload::Proposal(payload.clone()),
    );
    let id = w.submit(&node, &payload).unwrap().id;
    let digest = w.digest(&name_b(&w));
    let op = name_op(&w, &curator, id);
    let (dnode, dpayload) = decision(&curator, id, Decision::Approve, digest, T0 + 1_500, 99);
    assert_eq!(
        w.decide_at(&dnode, &dpayload, Some(&op), T0 + 3_000),
        Err(refused(ProposalRefusal::Expired))
    );
    // Records dated past the allowed skew are refused at admission.
    let (future_node, future_payload) = proposal(&alice, name_b(&w), None, T0 + 10_000_000, 5);
    assert_eq!(
        w.submit_at(&future_node, &future_payload, T0 + 3_000),
        Err(ProposalError::Refused(RefusalCode::ClockSkew {
            hub_now_ms: T0 + 3_000
        }))
    );
    let (dnode, dpayload) = decision(&curator, id, Decision::Dismiss, digest, T0 + 10_000_000, 98);
    assert_eq!(
        w.decide_at(&dnode, &dpayload, None, T0 + 3_000),
        Err(ProposalError::Refused(RefusalCode::ClockSkew {
            hub_now_ms: T0 + 3_000
        }))
    );
    // A Propose grant that lapsed cannot be used by backdating a proposal.
    let mut w = World::new();
    let ellie = w.member(10, &[]);
    let mut brief = grant(
        &w.steward,
        ellie.id,
        CapabilityScope::Space { id: SPACE },
        &[Capability::Propose],
        T0 + 100,
    );
    brief.expires_at_ms = Some(T0 + 1_000);
    brief.grant_id = GrantId::from_bytes(brief.compute_grant_id());
    brief.signature = w.steward.sign(&brief);
    w.grants
        .admit(brief, &w.devices, &NoAdmissionEvidence, T0 + 100)
        .unwrap();
    let (node, payload) = proposal(&ellie, name_b(&w), None, T0 + 500, 1);
    assert_eq!(
        w.submit_at(&node, &payload, T0 + 5_000),
        Err(denied(Capability::Propose))
    );
}

#[test]
fn moving_a_run_needs_authority_over_its_source_topic_too() {
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let other = passband_dag::new_topic_id(T0, [2; 10]);
    passband_dag::post(
        &mut w.graph.state,
        NodeHeader::topology(NodeId([0xe5; 32]), vec![], NodeKind::Message, T0 + 3),
        PostTarget::NewTopic {
            topic_id: other,
            slug: "other".into(),
            default_lens: LensKind::Stream,
        },
    )
    .unwrap();
    let action = ProposedAction::MoveRun {
        tops: vec![w.graph.b],
        dest_topic: other,
    };
    let id = w.propose(&alice, action.clone());
    let digest = w.digest(&action);

    let mover = w.member(70, &[]);
    let topic_grant = |w: &World, topic_id| {
        grant(
            &w.steward,
            mover.id,
            CapabilityScope::Topic {
                space_id: SPACE,
                topic_id,
            },
            &[Capability::DecideProposals, Capability::MoveRun],
            T0 + 900,
        )
    };
    let dest_only = topic_grant(&w, other);
    w.grants
        .admit(dest_only, &w.devices, &NoAdmissionEvidence, T0 + 900)
        .unwrap();
    let op = naming(
        &mover,
        NamingOpKind::Move {
            tops: vec![w.graph.b],
            dest_topic: other,
        },
        id,
        T0 + 9_000,
    );
    let before = w.graph.state.clone();
    assert_eq!(
        w.decide_as(&mover, id, Decision::Approve, digest, Some(&op)),
        Err(denied(Capability::DecideProposals))
    );
    assert_eq!(w.graph.state, before);

    let source = topic_grant(&w, w.graph.topic);
    w.grants
        .admit(source, &w.devices, &NoAdmissionEvidence, T0 + 900)
        .unwrap();
    assert!(
        w.decide_as(&mover, id, Decision::Approve, digest, Some(&op))
            .unwrap()
            .executed
    );
}

#[test]
fn the_plan_digest_tracks_the_effect_not_unrelated_traffic() {
    // A reply landing in a topic does not make renaming it stale.
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let curator = w.member(20, ALL);
    let topic = w.graph.topic;
    let rename = ProposedAction::RenameTopic {
        topic_id: topic,
        slug: "lobby".into(),
    };
    let id = w.propose(&alice, rename.clone());
    let shown = w.digest(&rename);
    let c = w.graph.c;
    reply(&mut w.graph, NodeId([0xd4; 32]), c);
    let op = naming(
        &curator,
        NamingOpKind::Rename {
            topic_id: topic,
            slug: "lobby".into(),
        },
        id,
        T0 + 9_000,
    );
    assert!(
        w.decide_as(&curator, id, Decision::Approve, shown, Some(&op))
            .expect("an unchanged rename is not stale")
            .executed
    );
    assert_eq!(w.graph.state.topics[&topic].slug, "lobby");

    // Moving the last run out of a carved topic consumes it; once another
    // run lands there, the same carve no longer does, so it is stale.
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let curator = w.member(20, ALL);
    let (general, b, c) = (w.graph.topic, w.graph.b, w.graph.c);
    let side = passband_dag::new_topic_id(T0, [3; 10]);
    let ctx = passband_dag::OpContext::new(curator.id, T0 + 20);
    passband_dag::name(
        &mut w.graph.state,
        &[c],
        "side",
        LensKind::Stream,
        ctx,
        side,
    )
    .unwrap();
    let action = ProposedAction::MoveRun {
        tops: vec![c],
        dest_topic: general,
    };
    let id = w.propose(&alice, action.clone());
    let shown = w.digest(&action);
    let d = NodeId([0xd5; 32]);
    reply(&mut w.graph, d, b);
    passband_dag::move_run(&mut w.graph.state, &[d], side, ctx).unwrap();
    assert_eq!(
        passband_dag::solve(&w.graph.state, &[c]).unwrap().nodes,
        [c].into(),
        "the carve itself is unchanged"
    );
    assert_ne!(w.digest(&action), shown, "but its effect changed");
    let op = naming(
        &curator,
        NamingOpKind::Move {
            tops: vec![c],
            dest_topic: general,
        },
        id,
        T0 + 9_000,
    );
    assert_eq!(
        w.decide_as(&curator, id, Decision::Approve, shown, Some(&op)),
        Err(refused(ProposalRefusal::GraphStale))
    );
}

// r[verify req-agt-09]
#[test]
fn temperature_checks_and_poll_closure_follow_the_clock_and_first_ballot() {
    let mut w = World::new();
    let alice = w.member(10, &[Capability::Propose]);
    let voter = w.member(50, &[]);
    let rename = ProposedAction::RenameTopic {
        topic_id: w.graph.topic,
        slug: "lobby".into(),
    };
    let id = w.propose(&alice, rename);
    // A temperature check has no change policy: the first ballot stands.
    let (first, fp) = vote(&voter, id, &[], T0 + 10_000, 1);
    let mut abstain = fp.clone();
    abstain.abstain = true;
    let second = signed_node(
        &voter,
        SPACE,
        Some(id),
        T0 + 20_000,
        2,
        &passband_proto::NodePayload::Vote(abstain.clone()),
    );
    w.vote(&first, &fp).unwrap();
    w.vote(&second, &abstain).unwrap();
    let tally = w.engine.tally_votes(id, T0 + 30_000).unwrap();
    assert_eq!((tally.support, tally.abstain, tally.invalidated), (1, 0, 1));
    assert!(tally.per_option.is_empty());
    assert_eq!(tally.closes_at_ms, None);

    // A ballot dated after close does not close the poll early.
    let pol = w.propose(&alice, poll(false, true));
    let (late, lp) = vote(&voter, pol, &[0], T0 + 60_000, 3);
    w.vote(&late, &lp).unwrap();
    let open = w.engine.tally_votes(pol, T0 + 40_000).unwrap();
    assert!(!open.closed);
    assert_eq!(open.invalidated, 1);
    assert!(w.engine.tally_votes(pol, T0 + 50_001).unwrap().closed);
}
