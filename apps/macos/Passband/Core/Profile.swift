import Foundation

/// A real-Hub profile: the identity, device key and Hub address kept in a
/// profile directory beside `profile.json`.
///
/// This is deliberately **not** the demo. A directory without `profile.json`
/// opens `DemoWorld` and the in-process `DemoHub`; one with it opens a real
/// `HubConnection` and a real founder-style identity, and never falls back to
/// the demo. Each macOS profile is its own data directory and its own identity.
struct LiveProfile: Decodable {
    struct Peer: Decodable {
        let principal: String
        let name: String
    }

    /// Hub origin, e.g. `https://hub.example`.
    let hub: String
    /// The Space's id, 32 bytes of hex.
    let space: String
    /// Rail label for the Space; default "hub".
    let room: String?
    /// Display name for this profile's principal; default "You".
    let me: String?
    /// Relative to the profile directory: the identity's `identity.cbor`.
    let identity: String
    /// Relative: the age-encrypted device key, `keys/device.age`.
    let deviceKey: String
    /// Relative: the file holding the device key's passphrase.
    let passphraseFile: String
    /// Relative: PEM roots for a private certificate authority, when the Hub
    /// does not use one the system trusts.
    let ca: String?
    /// Known display names for the other principals in this Space.
    let peers: [Peer]?

    static let fileName = "profile.json"

    /// Reads `profile.json` from `directory`, or `nil` when the directory is a
    /// demo profile.
    static func load(in directory: URL) throws -> LiveProfile? {
        let url = directory.appendingPathComponent(fileName)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        return try JSONDecoder().decode(LiveProfile.self, from: Data(contentsOf: url))
    }

    func resolved(_ relative: String, in directory: URL) -> URL {
        URL(fileURLWithPath: relative, relativeTo: directory).standardizedFileURL
    }

    var spaceID: Data? { Data(hex: space) }
}
