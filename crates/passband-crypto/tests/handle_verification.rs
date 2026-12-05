//! Handle verification: the two directions, the canonical form, and the
//! homograph rule (RFC 002 §2.1, §2.5.6, `REQ-CRY-09`).
//!
//! Every claim here is a real hybrid `Ed25519 + ML-DSA-65` signature by a real
//! root key pair, so a passing test proves the production path works rather than
//! that a stub was called. Claims are signed over
//! `BLAKE3(canonical_cbor(unsigned claim))` under `passband:v1:handle-claim`;
//! the root key log is then replayed to get the [`IdentityState`] whose
//! `active_root` the verifier checks against.

#![cfg(feature = "ml-dsa")]

use ml_dsa::Keypair;
use passband_crypto::{
    CryptoError, ForwardRecord, HandleProof, IdentityState, Signature, SignatureContext,
    current_handle_claim, is_homograph_safe, normalize_handle, replay_key_log, resolve_dns_txt,
    resolve_well_known, verify_handle, verify_handle_claim,
};
use passband_proto::{
    HandleClaim, KeyLogEntry, KeyLogOp, PrincipalId, PrincipalKeyLog, PrincipalKind, RootPubKeys,
    SignedObject, next_rotation_digest, signing_message,
};

/// A hybrid root key pair (RFC 002 §2.5.3: every key-log entry is hybrid).
struct Root {
    ed: ed25519_consensus::SigningKey,
    pq: ml_dsa::SigningKey<ml_dsa::MlDsa65>,
}

impl Root {
    fn new(ed_seed: u8, pq_seed: u8) -> Self {
        Self {
            ed: ed25519_consensus::SigningKey::from([ed_seed; 32]),
            pq: ml_dsa::SigningKey::from_seed(&[pq_seed; 32].into()),
        }
    }

    fn pubkeys(&self) -> RootPubKeys {
        RootPubKeys {
            ed25519: self.ed.verification_key().to_bytes().into(),
            ml_dsa_65: passband_proto::MlDsa65PublicKey::new(
                self.pq.verifying_key().encode().to_vec(),
            )
            .expect("1952-byte ML-DSA-65 key"),
        }
    }

    /// Signs any `SignedObject` under its own pinned context, both halves.
    fn sign<T: SignedObject + ?Sized>(&self, object: &T) -> Signature {
        let digest = object.signing_digest();
        let context = T::CONTEXT;
        Signature::Hybrid {
            ed25519: self.ed.sign(&signing_message(context, &digest)).to_bytes(),
            ml_dsa_65: self
                .pq
                .expanded_key()
                .sign_deterministic(&digest, context.as_str().as_bytes())
                .expect("ML-DSA-65 signing")
                .encode()
                .to_vec(),
        }
    }
}

/// A one-entry key log: a human genesis signed by `root`.
fn identity(root: &Root) -> IdentityState {
    let mut genesis = KeyLogEntry {
        log_seq: 0,
        prev_entry_hash: None,
        op: KeyLogOp::Genesis {
            root_pubkeys: root.pubkeys(),
            next_rotation_digest: next_rotation_digest(&Root::new(0x77, 0x78).pubkeys()).into(),
            kind: PrincipalKind::Human,
            created_at_ms: 1_000,
        },
        signature: Signature::Ed25519([0; 64]),
    };
    genesis.signature = root.sign(&genesis);
    replay_key_log(&PrincipalKeyLog::new(vec![genesis]).expect("genesis-only log"))
        .expect("replays")
}

/// A claim signed by `root` for `principal`, listing `handles` bytewise
/// ascending as RFC 002 §2.5.6 requires.
fn claim(root: &Root, principal: PrincipalId, claim_seq: u64, handles: &[&str]) -> HandleClaim {
    let mut handles: Vec<String> = handles.iter().map(|handle| (*handle).to_owned()).collect();
    handles.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let mut claim = HandleClaim {
        principal,
        claim_seq,
        handles,
        issued_at_ms: 5_000 + claim_seq as i64,
        signature: Signature::Hybrid {
            ed25519: [0; 64],
            ml_dsa_65: vec![0; passband_proto::ML_DSA_65_SIGNATURE_LEN],
        },
    };
    claim.signature = root.sign(&claim);
    claim
}

fn proof<'a>(
    identity: &'a IdentityState,
    forward: ForwardRecord,
    requested: &'a str,
    claims: &'a [HandleClaim],
) -> HandleProof<'a> {
    HandleProof {
        forward,
        requested,
        claims,
        identity,
    }
}

// r[verify req-cry-09]
#[test]
fn a_matching_dns_record_and_signed_claim_verify() {
    let root = Root::new(0x21, 0x22);
    let state = identity(&root);
    let principal = state.principal_id();
    let claims = [claim(&root, principal, 1, &["ellie.example"])];

    // The forward record names the principal, in the RFC's lowercase-hex form.
    let record = format!("passband-principal={}", principal.to_hex());
    assert_eq!(
        resolve_dns_txt([record.as_bytes()]),
        ForwardRecord::Resolved(principal)
    );

    let verified = verify_handle(&proof(
        &state,
        ForwardRecord::Resolved(principal),
        "ellie.example",
        &claims,
    ))
    .expect("both directions agree");

    assert_eq!(verified.canonical(), "ellie.example");
    assert_eq!(verified.principal(), principal);
    assert_eq!(verified.display_form(), "ellie.example");
}

// r[verify req-cry-09]
#[test]
fn a_hub_well_known_body_resolves_only_in_the_pinned_form() {
    let principal = PrincipalId([0x31; 32]);
    let exact = format!("passband-principal={}", principal.to_hex());

    assert_eq!(
        resolve_well_known(exact.as_bytes()),
        ForwardRecord::Resolved(principal)
    );
    // Exactly one optional trailing newline is allowed.
    let with_newline = format!("{exact}\n");
    assert_eq!(
        resolve_well_known(with_newline.as_bytes()),
        ForwardRecord::Resolved(principal)
    );

    for body in [
        format!("{exact}\n\n"),
        format!(
            "{exact}\npassband-principal={}",
            PrincipalId([0x32; 32]).to_hex()
        ),
        exact.to_uppercase(),
        format!("passband-principal={}", &principal.to_hex()[..62]),
        String::new(),
        "<html>redirect</html>".to_owned(),
    ] {
        assert_eq!(
            resolve_well_known(body.as_bytes()),
            ForwardRecord::Unresolved,
            "must not resolve: {body:?}"
        );
    }
}

// r[verify req-cry-09]
#[test]
fn conflicting_txt_records_leave_the_handle_unresolved() {
    let first = PrincipalId([0x41; 32]);
    let second = PrincipalId([0x42; 32]);
    let a = format!("passband-principal={}", first.to_hex());
    let b = format!("passband-principal={}", second.to_hex());

    // Unrelated TXT data is ignored, and a repeat of the same principal is fine.
    assert_eq!(
        resolve_dns_txt(["v=spf1 -all".as_bytes(), a.as_bytes(), a.as_bytes()]),
        ForwardRecord::Resolved(first)
    );
    // Two different principals contradict each other.
    assert_eq!(
        resolve_dns_txt([a.as_bytes(), b.as_bytes()]),
        ForwardRecord::Ambiguous
    );
    // A record split into several lines carries several claims.
    assert_eq!(
        resolve_dns_txt([format!("{a}\n{b}").as_bytes()]),
        ForwardRecord::Ambiguous
    );
}

// r[verify req-cry-09]
#[test]
fn a_mismatched_forward_record_is_refused() {
    let root = Root::new(0x23, 0x24);
    let state = identity(&root);
    let claims = [claim(&root, state.principal_id(), 1, &["ellie.example"])];

    // The signed claim belongs to this principal, but the name points elsewhere.
    let other = PrincipalId([0x45; 32]);
    assert_eq!(
        verify_handle(&proof(
            &state,
            ForwardRecord::Resolved(other),
            "ellie.example",
            &claims
        )),
        Err(CryptoError::HandleForwardMismatch {
            expected: state.principal_id(),
            found: other,
        }),
        "REQ-CRY-09: disagreeing directions are never verified"
    );

    // No record at all, and a self-contradicting record, are the same verdict.
    for forward in [ForwardRecord::Unresolved, ForwardRecord::Ambiguous] {
        assert_eq!(
            verify_handle(&proof(&state, forward, "ellie.example", &claims)),
            Err(CryptoError::HandleUnresolved)
        );
    }
}

// r[verify req-cry-09]
#[test]
fn a_handle_absent_from_the_signed_claim_is_refused() {
    let root = Root::new(0x25, 0x26);
    let state = identity(&root);
    let principal = state.principal_id();
    // The claim is valid, and its forward record resolves — but it lists a
    // different handle. A name nobody signed is never verified.
    let claims = [claim(&root, principal, 1, &["ellie.example"])];

    assert_eq!(
        verify_handle(&proof(
            &state,
            ForwardRecord::Resolved(principal),
            "mallory.example",
            &claims
        )),
        Err(CryptoError::HandleNotInClaim)
    );

    // A principal with no claim at all is the "claimed but absent" case too.
    assert_eq!(
        verify_handle(&proof(
            &state,
            ForwardRecord::Resolved(principal),
            "ellie.example",
            &[]
        )),
        Err(CryptoError::HandleClaimMissing)
    );
}

// r[verify req-cry-09]
#[test]
fn a_tampered_claim_signature_is_refused() {
    let root = Root::new(0x27, 0x28);
    let state = identity(&root);
    let principal = state.principal_id();
    let mut claims = [claim(&root, principal, 1, &["ellie.example"])];

    // Fliping one bit of the Ed25519 half is enough: both halves are load-bearing.
    let Signature::Hybrid { ed25519, .. } = &mut claims[0].signature else {
        panic!("fixture claims are hybrid");
    };
    ed25519[0] ^= 1;

    assert_eq!(
        verify_handle(&proof(
            &state,
            ForwardRecord::Resolved(principal),
            "ellie.example",
            &claims
        )),
        Err(CryptoError::HandleClaimSignatureInvalid { claim_seq: 1 })
    );
}

// r[verify req-cry-09]
#[test]
fn a_claim_repointed_at_another_principal_does_not_verify() {
    let root = Root::new(0x29, 0x2a);
    let state = identity(&root);
    let mut claims = [claim(&root, state.principal_id(), 1, &["ellie.example"])];

    // `principal` is inside the signed preimage, so moving the claim to the
    // attacker's id invalidates it — this is what stops a peer from borrowing a
    // handle by copying someone else's claim.
    claims[0].principal = PrincipalId([0x46; 32]);

    assert_eq!(
        verify_handle_claim(&claims[0], state.active_root()),
        Err(CryptoError::HandleClaimSignatureInvalid { claim_seq: 1 })
    );
}

// r[verify req-cry-09]
#[test]
fn an_ed25519_only_claim_is_refused() {
    let root = Root::new(0x2b, 0x2c);
    let state = identity(&root);
    let principal = state.principal_id();
    let mut claim = claim(&root, principal, 1, &["ellie.example"]);

    // A perfectly valid Ed25519 signature over the same digest: the refusal is
    // about the *scheme*, not the maths (RFC 002 §2.5.6 requires hybrid).
    let digest = claim.signing_digest();
    claim.signature = Signature::Ed25519(
        root.ed
            .sign(&signing_message(SignatureContext::HandleClaim, &digest))
            .to_bytes(),
    );

    assert_eq!(
        verify_handle_claim(&claim, state.active_root()),
        Err(CryptoError::HandleClaimNotHybrid)
    );
}

// r[verify req-cry-09]
#[test]
fn the_highest_claim_seq_replaces_earlier_handles() {
    let root = Root::new(0x2d, 0x2e);
    let state = identity(&root);
    let principal = state.principal_id();
    // Two valid claims, delivered out of order: the older one is replaced.
    let claims = [
        claim(&root, principal, 2, &["new.example"]),
        claim(&root, principal, 1, &["old.example"]),
    ];

    let current = current_handle_claim(&claims, principal, state.active_root())
        .expect("the higher claim_seq wins");
    assert_eq!(current.claim_seq, 2);
    assert_eq!(current.handles, vec!["new.example".to_owned()]);

    assert_eq!(
        verify_handle(&proof(
            &state,
            ForwardRecord::Resolved(principal),
            "old.example",
            &claims
        )),
        Err(CryptoError::HandleNotInClaim),
        "a replaced handle stops verifying"
    );
    verify_handle(&proof(
        &state,
        ForwardRecord::Resolved(principal),
        "new.example",
        &claims,
    ))
    .expect("the current handle verifies");
}

// r[verify req-cry-09]
#[test]
fn two_different_claims_at_one_seq_are_equivocation() {
    let root = Root::new(0x2f, 0x30);
    let state = identity(&root);
    let principal = state.principal_id();
    let claims = [
        claim(&root, principal, 3, &["alice.example"]),
        claim(&root, principal, 3, &["bob.example"]),
    ];

    assert_eq!(
        current_handle_claim(&claims, principal, state.active_root()),
        Err(CryptoError::HandleClaimEquivocation { claim_seq: 3 })
    );
    for handle in ["alice.example", "bob.example"] {
        assert_eq!(
            verify_handle(&proof(
                &state,
                ForwardRecord::Resolved(principal),
                handle,
                &claims
            )),
            Err(CryptoError::HandleClaimEquivocation { claim_seq: 3 }),
            "no handle of an equivocating principal verifies"
        );
    }

    // The same claim delivered twice is not equivocation.
    let repeated = [claims[0].clone(), claims[0].clone()];
    assert_eq!(
        current_handle_claim(&repeated, principal, state.active_root())
            .expect("re-delivery is fine")
            .claim_seq,
        3
    );
}

// r[verify req-cry-09]
#[test]
fn a_claim_signed_by_a_superseded_root_is_ignored() {
    let old_root = Root::new(0x31, 0x32);
    let new_root = Root::new(0x33, 0x34);
    let state = identity(&new_root);
    let principal = state.principal_id();
    // The old root's claim is authentic under the old root, and is not current.
    let claims = [claim(&old_root, principal, 1, &["ellie.example"])];

    assert_eq!(
        verify_handle_claim(&claims[0], &old_root.pubkeys()),
        Ok(()),
        "authentic under the root that signed it"
    );
    assert_eq!(
        current_handle_claim(&claims, principal, state.active_root()),
        Err(CryptoError::HandleClaimSignatureInvalid { claim_seq: 1 })
    );
}

// r[verify req-cry-09]
#[test]
fn normalization_follows_the_rfc_mapping() {
    // Strip one leading `@`, UTS #46 ToASCII on the domain, lowercase the name.
    let cases = [
        ("ellie.example", "ellie.example"),
        ("@ellie.example", "ellie.example"),
        ("@Ellie@hub.example", "ellie@hub.example"),
        ("ELLIE@HUB.EXAMPLE", "ellie@hub.example"),
        ("ellie@HUB.example", "ellie@hub.example"),
        // An internationalized label reaches the wire only as an A-label.
        ("BÜCHER.example", "xn--bcher-kva.example"),
        ("@Bücher.Example", "xn--bcher-kva.example"),
        ("ellie@BÜCHER.example", "ellie@xn--bcher-kva.example"),
        // Fullwidth compatibility characters map to their ASCII forms.
        ("ｅｘａｍｐｌｅ.com", "example.com"),
    ];
    for (input, expected) in cases {
        assert_eq!(
            normalize_handle(input),
            Ok(expected.to_owned()),
            "normalizing {input:?}"
        );
    }

    // The `name` half is only ASCII-lowercased, never IDNA-mapped: UTS #46
    // applies to the domain alone, so a non-ASCII name fails the grammar instead
    // of being turned into an A-label.
    assert_eq!(
        normalize_handle("Bücher@hub.example"),
        Err(CryptoError::HandleNotCanonical)
    );
}

// r[verify req-cry-09]
#[test]
fn input_that_does_not_map_onto_the_grammar_is_refused() {
    for input in [
        "",
        "@",
        "example",
        "ellie@@hub.example",
        "@@ellie.example",
        "ellie example.com",
        "-ellie.example",
        "ellie-.example",
        "ellie.exa_mple",
        "ellie@hub..example",
        // A trailing root dot is not part of the canonical form, and
        // `VerifyDNSLength` is what makes `idna` refuse it rather than return a
        // name whose last label is empty.
        "example.com.",
        // A forbidden code point / bidi violation is a UTS #46 error, not a
        // name that gets repaired.
        "exa\u{0000}mple.com",
        "\u{202E}example.com",
    ] {
        assert_eq!(
            normalize_handle(input),
            Err(CryptoError::HandleNotCanonical),
            "must refuse {input:?}"
        );
    }
}

// r[verify req-cry-09]
#[test]
fn a_mixed_script_lookalike_is_never_verified() {
    // `аpple` with a Cyrillic `а` is a different canonical domain
    // (xn--pple-43d), and homograph-unsafe: Cyrillic + Latin in one label.
    let lookalike = "xn--pple-43d.example";
    assert!(passband_proto::is_canonical_handle(lookalike));
    assert!(
        !is_homograph_safe(lookalike),
        "a Latin/Cyrillic label is not highly restrictive"
    );

    let root = Root::new(0x35, 0x36);
    let state = identity(&root);
    let principal = state.principal_id();
    // Even a fully signed claim cannot make a lookalike displayable as verified.
    let claims = [claim(&root, principal, 1, &[lookalike])];

    assert_eq!(
        verify_handle(&proof(
            &state,
            ForwardRecord::Resolved(principal),
            lookalike,
            &claims
        )),
        Err(CryptoError::HandleHomograph),
        "RFC 002 §2.5.6: a highly-restrictive failure is never shown as verified"
    );

    // Sanity: ordinary and single-script IDN labels are fine.
    for safe in [
        "ellie.example",
        "xn--bcher-kva.example",
        "ellie@hub.example",
    ] {
        assert!(is_homograph_safe(safe), "{safe} must pass");
    }
}

// r[verify req-cry-09]
#[test]
fn a_non_canonical_requested_handle_is_refused_before_any_lookup() {
    let root = Root::new(0x37, 0x38);
    let state = identity(&root);
    let claims = [claim(&root, state.principal_id(), 1, &["ellie.example"])];

    assert_eq!(
        verify_handle(&proof(
            &state,
            ForwardRecord::Resolved(state.principal_id()),
            "not a handle",
            &claims
        )),
        Err(CryptoError::HandleNotCanonical)
    );
}

// r[verify req-cry-09]
#[test]
fn a_claim_that_breaks_the_pinned_shape_is_refused() {
    let root = Root::new(0x39, 0x3a);
    let state = identity(&root);
    let principal = state.principal_id();

    // Unsorted handles: `b` before `a`.
    let mut unsorted = claim(&root, principal, 1, &["a.example"]);
    unsorted.handles = vec!["b.example".to_owned(), "a.example".to_owned()];
    unsorted.signature = root.sign(&unsorted);
    assert_eq!(
        verify_handle_claim(&unsorted, state.active_root()),
        Err(CryptoError::MalformedHandleClaim)
    );

    // A non-canonical handle: uppercase domain.
    let mut non_canonical = claim(&root, principal, 1, &["a.example"]);
    non_canonical.handles = vec!["Example.com".to_owned()];
    non_canonical.signature = root.sign(&non_canonical);
    assert_eq!(
        verify_handle_claim(&non_canonical, state.active_root()),
        Err(CryptoError::MalformedHandleClaim)
    );

    // The decode-time shape rule is what makes this safe: proto refuses such a
    // claim on the wire, and this crate refuses it again when a claim was built
    // in memory without going through the codec.
    let bytes = passband_proto::canonical_cbor(&unsorted);
    assert!(
        passband_proto::canonical_decode::<HandleClaim>(&bytes).is_err(),
        "proto also refuses the unsorted handle list"
    );
}
