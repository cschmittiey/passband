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

/// Display names for principals the app knows about.
///
/// Profiles do not exist on the wire yet, so names come from the demo cast.
struct PeopleDirectory {
    private var names: [Data: String] = [:]
    let me: Data

    init(me: DemoSigner, others: [DemoSigner]) {
        self.me = me.principal
        names[me.principal] = me.name
        for person in others {
            names[person.principal] = person.name
        }
    }

    func name(of principal: Data) -> String {
        names[principal] ?? "Unknown \(principal.shortHex)"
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
