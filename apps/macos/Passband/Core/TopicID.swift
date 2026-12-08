import Foundation

/// A UUIDv7 topic id, minted on this device.
///
/// RFC 001 §3.6 requires the id a `CreateTopic` or `Name` carries to be UUIDv7,
/// and `passband-core` refuses anything else as an *input error* before it
/// writes — the engine signs the op itself, so a non-v7 id would be a durable
/// record its own read path then rejects.
///
/// Whose job is this? The actor's: the id travels inside the signed op and every
/// replayer derives the same `TopicId` from it, so `passband-dag` deliberately
/// never mints one (RFC 9562 §5.7 puts allocation on the party that names the
/// thing). Generating 16 bytes is not DAG logic, and the rule that they are v7
/// stays in core, which validates them.
enum TopicID {
    /// 16 bytes: a 48-bit millisecond timestamp, version 7 in byte 6's high
    /// nibble, variant `10` in byte 8's top bits, and the remaining 74 bits
    /// random so two ids made in the same millisecond still differ. Time first
    /// is what makes ids sort roughly in creation order, which is why the wire
    /// asks for v7 rather than v4.
    static func make(at date: Date = Date(), entropy: UInt64 = .random(in: .min ... .max)) -> Data {
        var bytes = [UInt8](repeating: 0, count: 16)
        let milliseconds = UInt64(max(0, date.timeIntervalSince1970 * 1000)) & 0x0000_FFFF_FFFF_FFFF
        for index in 0 ..< 6 {
            bytes[index] = UInt8((milliseconds >> (40 - 8 * index)) & 0xFF)
        }
        for index in 0 ..< 8 {
            bytes[8 + index] = UInt8((entropy >> (56 - 8 * index)) & 0xFF)
        }
        // Two clean-ups, both of which also cover `entropy` having set the bits:
        // the version nibble and the variant bits.
        bytes[6] = (bytes[6] & 0x0F) | 0x70
        bytes[8] = (bytes[8] & 0x3F) | 0x80
        return Data(bytes)
    }

    /// Whether `id` has the version and variant a topic id must have, so a view
    /// never has to guess before handing one back to core.
    static func isV7(_ id: Data) -> Bool {
        guard id.count == 16 else { return false }
        let bytes = [UInt8](id)
        return bytes[6] >> 4 == 7 && bytes[8] >> 6 == 0b10
    }
}
