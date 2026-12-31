import CryptoKit
import Foundation

/// A demo identity whose Ed25519 key is derived from its name.
///
/// The signatures are real (CryptoKit Ed25519 over the message core hands
/// in), but the key is public by construction: anyone can derive it, so it
/// protects nothing. It exists so the app can run with no Hub and no
/// onboarding. Passkey onboarding (RFC 002 §2.2) replaces it in M1-13f.
final class DemoSigner: FfiSigner {
    let name: String
    private let key: Curve25519.Signing.PrivateKey

    init(name: String) throws {
        self.name = name
        let seed = SHA256.hash(data: Data("passband.demo.identity.v1:\(name)".utf8))
        key = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(seed))
    }

    /// The demo principal id: the 32-byte public key. A real principal id is
    /// derived from the key log; nothing here claims to be one.
    var principal: Data { key.publicKey.rawRepresentation }

    func author() -> Data { principal }

    func deviceSeq() -> UInt32 { 1 }

    func sign(message: Data) throws -> Data {
        do {
            return try key.signature(for: message)
        } catch {
            throw FfiError.Core(message: "demo signer failed: \(error.localizedDescription)")
        }
    }
}

/// Display names for principals the app knows about, and what it can say about
/// them as agents.
///
/// Profiles do not exist on the wire yet, so names come from the demo cast. Two
/// rules live here rather than in views:
///
/// - An agent is shown with an operator **only** when something verified an
///   `OperatorAttestation` (`REQ-AGT-06`). Nothing in this build verifies one,
///   so `identity(of:)` reports `.withheld` and the badge still draws.
/// - Capabilities are the reader's own. No signed `CapabilityGrant` reaches this
///   device (`FfiEntry` carries none), so the directory claims none, and the
///   proposal gate answers "you can't decide here" instead of a dead button.
struct PeopleDirectory {
    private var names: [Data: String] = [:]
    /// Agent identities this device has been given, with their attestation
    /// already checked by whoever supplied them.
    private var agents: [Data: AgentIdentity] = [:]
    /// The capabilities the reader holds, by scope. Empty until a grant arrives.
    private var grants: [Data: Set<GovernanceCapability>] = [:]
    let me: Data

    init(me: Data, name: String, others: [(principal: Data, name: String)] = [], agents: [AgentIdentity] = []) {
        self.me = me
        names[me] = name
        for person in others {
            names[person.principal] = person.name
        }
        for agent in agents {
            self.agents[agent.principal] = agent
            names[agent.principal] = agent.badge.label
        }
    }

    init(me: DemoSigner, others: [DemoSigner], agents: [AgentIdentity] = []) {
        self.init(
            me: me.principal, name: me.name,
            others: others.map { ($0.principal, $0.name) }, agents: agents
        )
    }

    func name(of principal: Data) -> String {
        names[principal] ?? "Unknown \(principal.shortHex)"
    }

    /// Whether this device has a name for the principal at all, so a surface that
    /// must not print an id-shaped placeholder can say something honest instead.
    func hasName(for principal: Data) -> Bool { names[principal] != nil }

    /// Whether this principal is an agent this device knows.
    func isAgent(_ principal: Data) -> Bool { agents[principal] != nil }

    /// The agent identity, when this principal is one. The operator inside has
    /// already passed the `REQ-AGT-06` rule (`OperatorDisclosure` cannot hold a
    /// name otherwise), so a view can draw it without a second check.
    func identity(of principal: Data) -> AgentIdentity? { agents[principal] }

    /// What the reader may do in a room. `nil` when no grant is known, which is
    /// the honest answer — not "nothing may change", but "this device has not
    /// been told".
    func heldCapabilities(in space: Data) -> Set<GovernanceCapability>? {
        grants[space]
    }

    /// The authority a proposal card reports for the reader.
    ///
    /// With no grant known this is `.none`, so `REQ-AGT-08`'s pairing half is
    /// reported missing rather than assumed present. When a grant arrives this
    /// is the one place that decides, so no view can disagree with it.
    func authority(in space: Data, action: GovernanceCapability?) -> ProposalAuthority {
        guard let held = grants[space] else { return .none }
        guard let action else { return .deciding(held.contains(.decideProposals)) }
        return ProposalAuthority(
            canDecide: held.contains(.decideProposals),
            holdsAction: held.contains(action)
        )
    }

    /// Records a grant this device has verified. Not called in this build: the
    /// FFI carries no grant yet, and inventing one would be the thing
    /// `REQ-AGT-08` exists to prevent.
    mutating func recordGrant(_ capabilities: Set<GovernanceCapability>, in space: Data) {
        grants[space] = capabilities
    }
}

extension Data {
    /// Lowercase hex of every byte.
    var hex: String { map { String(format: "%02x", $0) }.joined() }

    /// First four bytes as hex, for compact display.
    var shortHex: String { prefix(4).hex }

    /// A stable 32-byte id for demo fixtures.
    static func demoID(_ label: String) -> Data {
        Data(SHA256.hash(data: Data(label.utf8)))
    }
}
