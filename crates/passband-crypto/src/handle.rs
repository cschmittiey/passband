//! Human handle verification: the two directions that must agree before a
//! client may show a handle as verified (RFC 002 §2.1, §2.5.6, `REQ-CRY-09`).
//!
//! # What "verified" means, exactly
//!
//! A handle is a pointer, not an identity. `PrincipalId` never changes when a
//! handle does (RFC 002 §2.1), so a display name is only worth showing when two
//! independent directions agree:
//!
//! 1. **Forward.** The handle's own namespace resolves back to a `PrincipalId`:
//!    a DNS TXT RRset at `_passband.<domain>`, or a Hub well-known endpoint at
//!    `/.well-known/passband/handle/<name>`. [`resolve_dns_txt`] and
//!    [`resolve_well_known`] parse those responses into a [`ForwardRecord`].
//! 2. **Backward.** That principal's **current** `HandleClaim` — a root-signed
//!    record, not the genesis entry — lists that exact canonical handle. The
//!    claim wins by highest `claim_seq`; two different valid claims at the same
//!    `claim_seq` are equivocation, and then no handle of that principal
//!    verifies at all.
//!
//! [`verify_handle`] refuses unless both directions agree, and [`VerifiedHandle`]
//! is the only thing it can return.
//!
//! # What is authenticated, and what is merely advisory
//!
//! **Authenticated.** The claim's `Signature::Hybrid` over
//! `BLAKE3(canonical_cbor(unsigned(claim)))` under `passband:v1:handle-claim`,
//! made by the root keys active at the head of the principal's replayed key log.
//! Every byte of the claim — `principal`, `claim_seq`, the whole handle list,
//! `issued_at_ms` — is covered by that signature, so a peer cannot add a handle
//! to someone else's claim, re-point a claim at another principal, or roll a
//! claim backwards without failing verification. The canonical handle list is
//! therefore authoritative: a handle that verifies was published by the
//! principal's root key.
//!
//! **Advisory, never trusted on its own.**
//!
//! - **The forward record.** DNS and HTTPS answer over transports whose own
//!   authentication (DNSSEC, the Hub's TLS certificate) is outside this crate.
//!   A caller must not treat [`ForwardRecord::Resolved`] as proof of anything;
//!   it is one of the two directions being compared. Redirects, caching, and
//!   TTL re-verification are the caller's policy (RFC 002 §2.5.6).
//! - **Input normalization.** [`normalize_handle`] implements the RFC's UI
//!   mapping (strip a leading `@`, UTS #46 `ToASCII`, lowercase the name). It is
//!   for turning what a human typed into the canonical wire form; nothing it
//!   produces is authenticated, and equality is always compared on the canonical
//!   bytes.
//! - **The homograph rule.** [`is_homograph_safe`] applies UTS #39 §5.2
//!   *Highly Restrictive* to each label's U-label form. It stops a client from
//!   rendering a mixed-script lookalike as verified, but it is a display
//!   heuristic, not a cryptographic fact: passing it says nothing about who
//!   controls the name.
//!
//! A homograph-unsafe or unresolvable handle is not "unverified but still
//! authentic" — the caller shows the `PrincipalId` fingerprint instead
//! (RFC 002 §2.1).
//!
//! # Why a claim, not the genesis entry
//!
//! The genesis key-log entry commits the principal's root keys and kind; handles
//! live in a separate root-signed `HandleClaim` so they can change without
//! touching `PrincipalId` (RFC 002 §2.1, §2.5.6). Both are signed by the same
//! root key, under different contexts, so a claim can never be mistaken for a
//! key-log entry (`REQ-CRY-08`).

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use unicode_security::RestrictionLevel;

use passband_proto::{
    HandleClaim, PrincipalId, RootPubKeys, SignatureContext, SignedObject, is_canonical_handle,
};

use crate::CryptoError;
use crate::IdentityState;
use crate::signatures::verify_signature;

/// Prefix of the TXT character-string that names a principal
/// (RFC 002 §2.5.6: `passband-principal=<64 lowercase hex>`).
pub const TXT_PREFIX: &str = "passband-principal=";

/// Path a Hub handle resolves under (RFC 002 §2.1, §2.5.6).
pub const WELL_KNOWN_PREFIX: &str = "/.well-known/passband/handle/";

/// The single UTS #46 processor this module uses.
///
/// The pinned options are the RFC's: nontransitional processing (this crate
/// always is), `CheckBidi` and `CheckJoiners` (always on in `idna`),
/// `UseSTD3ASCIIRules` via [`AsciiDenyList::STD3`], and `VerifyDNSLength`.
const UTS46: Uts46 = Uts46::new();

/// What a handle's own namespace says (RFC 002 §2.5.6).
///
/// Only [`ForwardRecord::Resolved`] names a principal; every other outcome —
/// including two records that disagree — leaves the handle unresolved, and an
/// unresolved forward direction can never verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardRecord {
    /// Exactly one distinct `PrincipalId` was named.
    Resolved(PrincipalId),
    /// No record named a principal, or the body was not in the pinned form.
    Unresolved,
    /// Two or more distinct `PrincipalId`s were named, so the record contradicts
    /// itself. RFC 002 §2.5.6: the handle stays unresolved.
    Ambiguous,
}

/// Parses a DNS TXT RRset for `_passband.<domain>` (RFC 002 §2.5.6).
///
/// Each element of `records` is one TXT record's payload with its
/// character-strings already concatenated (DNS allows a record to be split into
/// 255-byte chunks; the RFC requires joining them with no separator, which is
/// what a DNS library hands back when it exposes a record's text). Records are
/// then scanned for `passband-principal=<64 lowercase hex>` lines; every other
/// record is ignored, so a domain can keep unrelated TXT data.
///
/// # Example
///
/// Two records naming the same principal resolve; two naming different ones are
/// [`ForwardRecord::Ambiguous`].
#[must_use]
pub fn resolve_dns_txt<I, R>(records: I) -> ForwardRecord
where
    I: IntoIterator<Item = R>,
    R: AsRef<[u8]>,
{
    let mut resolved: Option<PrincipalId> = None;
    let mut ambiguous = false;
    for record in records {
        // A record may legitimately carry several lines; each is one claim.
        for line in record.as_ref().split(|byte| *byte == b'\n') {
            if let Some(principal) = parse_principal_line(line) {
                match resolved {
                    Some(previous) if previous != principal => ambiguous = true,
                    Some(_) => {},
                    None => resolved = Some(principal),
                }
            }
        }
    }
    if ambiguous {
        ForwardRecord::Ambiguous
    } else {
        resolved.map_or(ForwardRecord::Unresolved, ForwardRecord::Resolved)
    }
}

/// Parses a Hub well-known response body (RFC 002 §2.5.6).
///
/// The body must be exactly one `passband-principal=<64 lowercase hex>` line,
/// with an optional single trailing `\n`. Anything else — a second line, a
/// redirect notice, HTML — leaves the handle [`ForwardRecord::Unresolved`].
#[must_use]
pub fn resolve_well_known(body: &[u8]) -> ForwardRecord {
    let body = body.strip_suffix(b"\n").unwrap_or(body);
    if body.contains(&b'\n') {
        return ForwardRecord::Unresolved;
    }
    parse_principal_line(body).map_or(ForwardRecord::Unresolved, ForwardRecord::Resolved)
}

/// Reads one `passband-principal=<64 lowercase hex>` line.
///
/// Case matters: the RFC pins lowercase hex, so an uppercase record is not a
/// match rather than being normalized into one.
fn parse_principal_line(line: &[u8]) -> Option<PrincipalId> {
    let hex = line.strip_prefix(TXT_PREFIX.as_bytes())?;
    if hex.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    // `hex.len() == 64` above, so `as_chunks` leaves no remainder.
    for (index, [high, low]) in hex.as_chunks::<2>().0.iter().enumerate() {
        bytes[index] = (nibble(*high)? << 4) | nibble(*low)?;
    }
    Some(PrincipalId::from_bytes(bytes))
}

/// Lowercase hex only: `0-9a-f`.
const fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Maps what a human typed to the canonical wire form (RFC 002 §2.5.6).
///
/// Steps, in the RFC's order: strip one leading `@`, apply UTS #46 `ToASCII`
/// (nontransitional, `CheckHyphens`, `CheckBidi`, `CheckJoiners`,
/// `UseSTD3ASCIIRules`) to the domain, and ASCII-lowercase the name. A result
/// that does not match the canonical grammar is refused rather than repaired.
///
/// This is **advisory** (see the module docs): it is an input helper, and the
/// canonical string it returns is only meaningful once a signed
/// [`HandleClaim`] lists it.
///
/// # Errors
///
/// [`CryptoError::HandleNotCanonical`] when the input does not map onto the
/// canonical grammar — including a domain that UTS #46 rejects (a forbidden code
/// point, a bidi or joiner violation, an over-long label) and a name with a
/// character outside `[a-z0-9._-]`.
///
/// # Examples
///
/// ```text
/// "@BÜCHER.example"        -> "xn--bcher-kva.example"
/// "@Ellie@hub.example"     -> "ellie@hub.example"
/// "ｅｘａｍｐｌｅ.com"      -> "example.com"   (fullwidth folds to ASCII)
/// ```
pub fn normalize_handle(input: &str) -> Result<String, CryptoError> {
    let trimmed = input.strip_prefix('@').unwrap_or(input);
    let (name, domain) = match trimmed.split_once('@') {
        Some((name, domain)) => (Some(name), domain),
        None => (None, trimmed),
    };

    let ascii_domain = UTS46
        .to_ascii(
            domain.as_bytes(),
            AsciiDenyList::STD3,
            Hyphens::Check,
            DnsLength::Verify,
        )
        .map_err(|_| CryptoError::HandleNotCanonical)?;

    let mut out = String::with_capacity(name.map_or(0, str::len) + 1 + ascii_domain.len());
    if let Some(name) = name {
        // "ASCII-lowercase the `name`" (RFC 002 §2.5.6): ASCII mapping only, so a
        // non-ASCII character survives unchanged and then fails the grammar
        // check below rather than being folded into something acceptable.
        out.push_str(&name.to_ascii_lowercase());
        out.push('@');
    }
    out.push_str(&ascii_domain);

    if is_canonical_handle(&out) {
        Ok(out)
    } else {
        Err(CryptoError::HandleNotCanonical)
    }
}

/// Returns `true` when every label's U-label form is at most *Highly
/// Restrictive* under UTS #39 §5.2 (RFC 002 §2.5.6).
///
/// `handle` must already be canonical. Only the domain is checked: the optional
/// `name` is restricted to ASCII `[a-z0-9._-]`, which can never be a
/// cross-script lookalike.
///
/// This is a **display heuristic**, not authentication: a handle that passes can
/// still be a misleading name that simply is not mixed-script.
#[must_use]
pub fn is_homograph_safe(handle: &str) -> bool {
    let domain = handle.rsplit_once('@').map_or(handle, |(_, domain)| domain);
    if !is_canonical_handle(handle) {
        return false;
    }
    let (unicode, errors) =
        UTS46.to_unicode(domain.as_bytes(), AsciiDenyList::STD3, Hyphens::Allow);
    if errors.is_err() {
        return false;
    }
    unicode
        .split('.')
        .all(|label| label.is_restriction_level_satisfied())
}

/// Checks the root signature over one `HandleClaim` (RFC 002 §2.5.6).
///
/// The claim is signed under `passband:v1:handle-claim` by the root keys active
/// at the head of its principal's key log, with `Signature::Hybrid` only. An
/// Ed25519-only claim is refused outright: the RFC reserves the record for the
/// hybrid root key, and accepting one half would silently drop the
/// post-quantum property.
///
/// # Errors
///
/// [`CryptoError::MalformedHandleClaim`] when the claim breaks the pinned shape
/// (a non-canonical or unsorted handle, more than
/// [`passband_proto::MAX_HANDLES`] entries);
/// [`CryptoError::HandleClaimNotHybrid`] for an Ed25519-only signature;
/// [`CryptoError::HandleClaimSignatureInvalid`] when the signature does not
/// verify (which covers a tampered claim, a claim re-pointed at another
/// principal, and a claim signed by a key that is not `roots`). The two
/// capability variants, [`CryptoError::MlDsaUnsupported`] and
/// [`CryptoError::MissingMlDsa65Key`], pass through unchanged: they say this
/// build or this signer *cannot* check the claim, which is not the same verdict
/// as "the claim is forged".
///
/// A claim signed by a *superseded* root fails here, because `roots` are the
/// active ones. That is not in tension with "ignored": this function answers "is
/// this claim authentic under these roots", while [`current_handle_claim`] drops
/// unverifiable claims and then takes the highest `claim_seq` that survives.
// r[impl req-cry-09]
pub fn verify_handle_claim(claim: &HandleClaim, roots: &RootPubKeys) -> Result<(), CryptoError> {
    if !claim.signature.is_hybrid() {
        return Err(CryptoError::HandleClaimNotHybrid);
    }
    claim
        .validate()
        .map_err(|_| CryptoError::MalformedHandleClaim)?;
    verify_signature(
        SignatureContext::HandleClaim,
        &claim.signing_digest(),
        roots.ed25519.as_ref(),
        Some(roots.ml_dsa_65.as_bytes()),
        &claim.signature,
    )
    .map_err(|error| match error {
        // Keep the two "cannot check" verdicts distinct from "does not verify".
        CryptoError::MlDsaUnsupported | CryptoError::MissingMlDsa65Key => error,
        _ => CryptoError::HandleClaimSignatureInvalid {
            claim_seq: claim.claim_seq,
        },
    })
}

/// Selects the claim that is current for `principal` (RFC 002 §2.5.6).
///
/// The RFC's rule, taken literally: among the claims for this principal that
/// verify under `roots`, the one with the highest `claim_seq` is current, and its
/// `handles` list replaces every earlier one. So a claim signed by a superseded
/// root is ignored — a rotating client republishes its claim with the new root —
/// and a claim naming a different principal is not considered at all.
///
/// Two *different* valid claims at the winning `claim_seq` are equivocation and
/// are refused, because picking one by arrival order would let a peer choose
/// which of two truths a client sees; the RFC says no handle of that principal
/// verifies until a higher `claim_seq` appears.
///
/// The verdict is relative to the claims held, which is the only thing a
/// verifier can see: a client holding only an older claim reports the handle that
/// older claim lists, which is why RFC 002 §2.5.6 has a rotating client
/// republish.
///
/// # Errors
///
/// [`CryptoError::HandleClaimMissing`] when nothing is held for this principal,
/// [`CryptoError::HandleClaimSignatureInvalid`] when nothing held verifies under
/// `roots`, and [`CryptoError::HandleClaimEquivocation`] on a contested
/// `claim_seq`.
pub fn current_handle_claim<'a>(
    claims: &'a [HandleClaim],
    principal: PrincipalId,
    roots: &RootPubKeys,
) -> Result<&'a HandleClaim, CryptoError> {
    let mut newest_held: Option<u64> = None;
    let mut winning_seq: Option<u64> = None;
    let mut winner: Option<&'a HandleClaim> = None;

    for claim in claims.iter().filter(|claim| claim.principal == principal) {
        newest_held = Some(newest_held.map_or(claim.claim_seq, |seq| seq.max(claim.claim_seq)));
        if verify_handle_claim(claim, roots).is_err() {
            continue;
        }
        match winning_seq {
            Some(seq) if claim.claim_seq < seq => {},
            Some(seq) if claim.claim_seq == seq => {
                // Same sequence: identical bytes are the same claim re-delivered.
                if winner.is_some_and(|current| current.unsigned_cbor() != claim.unsigned_cbor()) {
                    return Err(CryptoError::HandleClaimEquivocation { claim_seq: seq });
                }
            },
            _ => {
                winning_seq = Some(claim.claim_seq);
                winner = Some(claim);
            },
        }
    }

    match (winner, newest_held) {
        (Some(claim), _) => Ok(claim),
        (None, Some(claim_seq)) => Err(CryptoError::HandleClaimSignatureInvalid { claim_seq }),
        (None, None) => Err(CryptoError::HandleClaimMissing),
    }
}

/// A handle that both directions agree on, as returned by [`verify_handle`].
///
/// Holding this is the only state in which a client may render a handle as
/// verified; the `principal` it carries is the fingerprint to show otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHandle {
    canonical: String,
    principal: PrincipalId,
}

impl VerifiedHandle {
    /// The canonical wire form — the bytes equality is defined on
    /// (RFC 002 §2.5.6).
    #[must_use]
    pub fn canonical(&self) -> &str {
        &self.canonical
    }

    /// The principal both directions named.
    #[must_use]
    pub const fn principal(&self) -> PrincipalId {
        self.principal
    }

    /// The Unicode (U-label) form a UI renders, e.g. `bücher.example`.
    ///
    /// Falls back to the canonical form if `idna` rejects it, which cannot
    /// happen for a handle that reached here: [`is_homograph_safe`] already
    /// round-tripped it.
    #[must_use]
    pub fn display_form(&self) -> String {
        let domain = self
            .canonical
            .rsplit_once('@')
            .map_or(self.canonical.as_str(), |(_, domain)| domain);
        let (unicode, errors) =
            UTS46.to_unicode(domain.as_bytes(), AsciiDenyList::STD3, Hyphens::Allow);
        if errors.is_err() {
            return self.canonical.clone();
        }
        match self.canonical.rsplit_once('@') {
            Some((name, _)) => format!("{name}@{unicode}"),
            None => unicode.into_owned(),
        }
    }
}

/// Everything a client holds when it asks "is this handle verified?".
#[derive(Debug, Clone, Copy)]
pub struct HandleProof<'a> {
    /// What the handle's namespace resolved to (DNS TXT or Hub well-known).
    pub forward: ForwardRecord,
    /// The handle in any typed form; [`normalize_handle`] canonicalizes it.
    pub requested: &'a str,
    /// The `HandleClaim`s held for this principal, in any order.
    pub claims: &'a [HandleClaim],
    /// The principal's replayed key log, whose head root must have signed the
    /// current claim.
    pub identity: &'a IdentityState,
}

/// Decides whether a handle is verified, or refuses with the reason
/// (RFC 002 §2.5.6, `REQ-CRY-09`).
///
/// All four conditions must hold, and the first failure is reported:
///
/// 1. `requested` normalizes to a canonical handle.
/// 2. The forward record resolved to exactly this principal — a record that
///    resolved to nobody, to two principals, or to somebody else means the two
///    directions disagree.
/// 3. The principal's current root-signed claim lists exactly that canonical
///    handle. A handle absent from the signed data is never "assumed": this is
///    the failure that makes a forged display name impossible.
/// 4. The display form passes the UTS #39 homograph rule.
///
/// Nothing here reads a clock: `issued_at_ms` is informational
/// (RFC 002 §2.5.2), and "current" is decided by `claim_seq` alone, so every
/// verifier holding the same claims reaches the same verdict.
///
/// # Errors
///
/// [`CryptoError::HandleNotCanonical`], [`CryptoError::HandleUnresolved`],
/// [`CryptoError::HandleForwardMismatch`], [`CryptoError::HandleClaimMissing`],
/// [`CryptoError::HandleClaimSignatureInvalid`],
/// [`CryptoError::HandleClaimEquivocation`], [`CryptoError::HandleNotInClaim`],
/// or [`CryptoError::HandleHomograph`].
// r[impl req-cry-09]
pub fn verify_handle(proof: &HandleProof<'_>) -> Result<VerifiedHandle, CryptoError> {
    let canonical = normalize_handle(proof.requested)?;

    let forward = match proof.forward {
        ForwardRecord::Resolved(principal) => principal,
        ForwardRecord::Unresolved | ForwardRecord::Ambiguous => {
            return Err(CryptoError::HandleUnresolved);
        },
    };
    let principal = proof.identity.principal_id();
    if forward != principal {
        return Err(CryptoError::HandleForwardMismatch {
            expected: principal,
            found: forward,
        });
    }

    let claim = current_handle_claim(proof.claims, principal, proof.identity.active_root())?;
    if !claim.handles.iter().any(|handle| handle == &canonical) {
        return Err(CryptoError::HandleNotInClaim);
    }

    if !is_homograph_safe(&canonical) {
        return Err(CryptoError::HandleHomograph);
    }

    Ok(VerifiedHandle {
        canonical,
        principal,
    })
}

/// UTS #39 §5.2 *Highly Restrictive*, as a convenience on one label.
///
/// `unicode_security` exposes the check as a trait method; this keeps the call
/// site readable and names the exact level the RFC pins.
trait HighlyRestrictive {
    fn is_restriction_level_satisfied(&self) -> bool;
}

impl HighlyRestrictive for str {
    fn is_restriction_level_satisfied(&self) -> bool {
        use unicode_security::RestrictionLevelDetection as _;
        // `RestrictionLevel` is ordered strictest-first, so `<=` also accepts
        // ASCIIOnly and SingleScript labels, which is exactly what UTS #39
        // intends: "satisfies Highly Restrictive" is a ceiling, not an equality.
        self.detect_restriction_level() <= RestrictionLevel::HighlyRestrictive
    }
}
