import Foundation
@preconcurrency import CoreBluetooth

/// AIZO RING (**`H50_001`**, vendor app `com.eiot.be.ring`) wire protocol primitives — GATT
/// topology, the length/header/sequence frame, CRC, the 6-byte wall-clock encoding and the
/// authentication password derivation.
///
/// Ground truth is the `azio-ring` reverse-engineering repository: `docs/ble-protocol-sdk.md`
/// (frame, auth, command families), `docs/ble-protocol.md` (GATT, advertisement, the capability
/// byte table) and the 2026-11-16 hardware capture. Every offset in this file was re-checked
/// against those bytes; the fixed vectors live in `AzioProtocolTests`.
///
/// **Wire format** (all commands, both notification channels):
///
///     [len:2 BE][header:2 = 0x8340][seq:2 BE][payload:N][crc16:2 BE]
///
/// `len` counts **payload + CRC only**, so the whole frame is `6 + len` bytes. The payload's first
/// two bytes are the big-endian command code (`CC61`, `7878`, …); the CRC is
/// CRC-16/CCITT-FALSE over the payload (poly `0x1021`, init `0xFFFF`, no reflection) — the same
/// algorithm `YCBTFrame.crc16` implements, but this protocol puts the two bytes big-endian.
enum AzioUUIDs {
    /// Primary (and only) protocol service. The ring does **not** advertise it.
    static let service = "FE02"
    /// Command write target for every routine command.
    static let write = "0101"
    /// Alternate write target the vendor uses for bulk/history transfers. Unused in the first
    /// version: every P0/P1 frame fits a normal write.
    static let writeAlternate = "010B"
    /// Primary command-reply channel.
    static let notifyA = "010A"
    /// Second reply channel. Subscribed when present; never required (see `AzioDriver`).
    static let notifyB = "013A"
    /// ECG write channel. Reserved for a later phase.
    static let ecgWrite = "0131"

    /// The custom service the ring *does* advertise (`DF31`). A positive identification signal
    /// alongside the manufacturer data.
    static let advertisedService = "DF31"
    /// Little-endian manufacturer company id: `0xFEC5` on the wire appears as `C5 FE`.
    static let manufacturerCompanyID: [UInt8] = [0xC5, 0xFE]
}

/// One complete, CRC-validated inbound frame.
struct AzioPacket: Equatable {
    let sequence: UInt16
    /// The two-byte big-endian command code (`0xCC62`, `0x7878`, …).
    let command: UInt16
    /// Everything after the command code — the command's own body.
    let body: [UInt8]
    /// The raw frame as received, kept so `.unknown` events stay diagnosable.
    let raw: [UInt8]
}

/// Frame build / parse / CRC.
enum AzioFrame {
    /// The constant 16-bit header between the length and the sequence.
    static let header: UInt16 = 0x8340
    /// Sequence wrap point. The vendor resets to 0 after this value (`0xC7C7`, 51143).
    static let sequenceWrap: UInt16 = 0xC7C7
    /// Sanity ceiling for a declared body length. Nothing legitimate approaches it; a larger value
    /// means we joined the stream in the middle of a packet and should resynchronise instead.
    static let maxBodyLength = 4096

    /// Total frame length implied by the two length bytes at the start of `bytes`, or nil when the
    /// prefix cannot be a length.
    static func declaredTotalLength(_ bytes: [UInt8]) -> Int? {
        guard bytes.count >= 2 else { return nil }
        let declared = Int(bytes[0]) << 8 | Int(bytes[1])
        // `len` covers payload + CRC, and the payload always carries at least the command code.
        guard declared >= 4, declared <= maxBodyLength else { return nil }
        return 6 + declared
    }

    /// Wrap a logical command (`[cmd hi, cmd lo, body…]`) into a full frame for `sequence`.
    static func build(_ payload: [UInt8], sequence: UInt16) -> Data {
        let declared = payload.count + 2   // payload + CRC
        var out: [UInt8] = [
            UInt8((declared >> 8) & 0xFF), UInt8(declared & 0xFF),
            UInt8((header >> 8) & 0xFF), UInt8(header & 0xFF),
            UInt8((sequence >> 8) & 0xFF), UInt8(sequence & 0xFF),
        ]
        out.append(contentsOf: payload)
        let crc = crc16(payload)
        out.append(UInt8((crc >> 8) & 0xFF))
        out.append(UInt8(crc & 0xFF))
        return Data(out)
    }

    /// Parse and CRC-validate one complete frame. Returns nil on a short frame, a bad header, a
    /// length mismatch or a CRC failure.
    static func parse(_ bytes: [UInt8]) -> AzioPacket? {
        guard bytes.count >= 8, declaredTotalLength(bytes) == bytes.count else { return nil }
        guard (UInt16(bytes[2]) << 8 | UInt16(bytes[3])) == header else { return nil }
        let payload = Array(bytes[6..<(bytes.count - 2)])
        let given = (UInt16(bytes[bytes.count - 2]) << 8) | UInt16(bytes[bytes.count - 1])
        guard crc16(payload) == given else { return nil }
        let sequence = (UInt16(bytes[4]) << 8) | UInt16(bytes[5])
        let command = (UInt16(payload[0]) << 8) | UInt16(payload[1])
        return AzioPacket(sequence: sequence, command: command,
                          body: Array(payload[2...]), raw: bytes)
    }

    /// CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, no reflection, no final xor).
    static func crc16<S: Sequence>(_ bytes: S) -> UInt16 where S.Element == UInt8 {
        var crc: UInt16 = 0xFFFF
        for b in bytes {
            crc ^= UInt16(b) << 8
            for _ in 0..<8 {
                crc = (crc & 0x8000) != 0 ? (crc << 1) ^ 0x1021 : (crc << 1)
            }
        }
        return crc
    }
}

/// Reassembles BLE notifications into whole frames.
///
/// A `CC62` page is 146 bytes and a `CC72` page 150, so a single logical frame can arrive split
/// across notifications, and several small replies (`79 01`, `CC64`) can share one. The length
/// field makes the boundary explicit; never assume one notification is one frame.
final class AzioFrameAssembler {
    private var buffer: [UInt8] = []
    /// A frame that never completes must not grow the buffer forever.
    private static let maxBuffer = 16 * 1024

    /// Append one notification's bytes and return every frame that is now complete.
    func append(_ data: Data) -> [[UInt8]] {
        buffer.append(contentsOf: data)
        var frames: [[UInt8]] = []
        while true {
            guard buffer.count >= 2 else { break }
            guard let total = AzioFrame.declaredTotalLength(buffer) else {
                // Not a plausible length prefix: drop one byte and look for the next boundary.
                buffer.removeFirst()
                continue
            }
            guard total <= Self.maxBuffer else {
                buffer.removeAll()
                break
            }
            guard buffer.count >= total else { break }
            frames.append(Array(buffer[0..<total]))
            buffer.removeFirst(total)
        }
        if buffer.count > Self.maxBuffer { buffer.removeAll() }
        return frames
    }

    func reset() {
        buffer.removeAll()
    }
}

/// AIZO's 6-byte wall-clock: `year % 100, month, day, hour, minute, second`, all local time.
/// The ring has no timezone concept — records are stamped from the clock the app pushed at auth.
enum AzioTime {
    static func encode(_ date: Date, calendar: Calendar = .current) -> [UInt8] {
        let parts = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
        return [
            UInt8(clamping: (parts.year ?? 2000) - 2000),
            UInt8(clamping: parts.month ?? 1),
            UInt8(clamping: parts.day ?? 1),
            UInt8(clamping: parts.hour ?? 0),
            UInt8(clamping: parts.minute ?? 0),
            UInt8(clamping: parts.second ?? 0),
        ]
    }

    /// Decode a 6-byte timestamp at `offset` inside `bytes`, rejecting impossible fields so a run of
    /// `FF` padding can never become a `2155-15-31` record.
    static func date(_ bytes: [UInt8], offset: Int = 0, calendar: Calendar = .current) -> Date? {
        guard bytes.count >= offset + 6 else { return nil }
        return date(
            year: 2000 + Int(bytes[offset]),
            month: Int(bytes[offset + 1]),
            day: Int(bytes[offset + 2]),
            hour: Int(bytes[offset + 3]),
            minute: Int(bytes[offset + 4]),
            second: Int(bytes[offset + 5]),
            calendar: calendar
        )
    }

    static func date(
        year: Int, month: Int, day: Int,
        hour: Int = 0, minute: Int = 0, second: Int = 0,
        calendar: Calendar = .current
    ) -> Date? {
        guard (2000...2099).contains(year), (1...12).contains(month), (1...31).contains(day),
              (0...23).contains(hour), (0...59).contains(minute), (0...59).contains(second)
        else { return nil }
        var parts = DateComponents()
        parts.year = year
        parts.month = month
        parts.day = day
        parts.hour = hour
        parts.minute = minute
        parts.second = second
        return calendar.date(from: parts)
    }
}

/// MSB-first bit-field reads over a byte array — the packing AIZO uses for `CC62` timestamps and
/// steps, and for `CC72`'s date/minute/mode fields.
enum AzioBits {
    /// `width` bits starting at `start`, where bit 0 is the most-significant bit of `bytes[0]`.
    static func value(_ bytes: [UInt8], _ start: Int, _ width: Int) -> Int? {
        guard width > 0, width <= 32, start >= 0, start + width <= bytes.count * 8 else { return nil }
        var value = 0
        for index in start..<(start + width) {
            let bit = (bytes[index / 8] >> UInt8(7 - index % 8)) & 1
            value = (value << 1) | Int(bit)
        }
        return value
    }

    /// Big-endian 16-bit read with a bounds check.
    static func u16(_ bytes: [UInt8], _ offset: Int) -> Int? {
        guard bytes.count >= offset + 2 else { return nil }
        return Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
    }
}

/// Authentication password derivation (`AizoComUtil.encodeTime`).
///
/// The ring sends its password inside the `70 70` challenge (`<mac>;<password>;<deviceType>`) and the
/// app derives the same six bytes from the `time6` it sent in `30 30`, then confirms with `70 71 01`.
/// The capture's password (`AE6C38B976D1`) reproduces byte-for-byte from the captured timestamp, which
/// is what `AzioProtocolTests` pins.
enum AzioAuth {
    /// 32-byte app signature. The firmware does not validate the content; this is the value the
    /// vendor app sends.
    static let appID = "0000000037dedd9a00000000663efb13"
    /// Project/company id the vendor app hard-codes (`compId`).
    static let companyID = "A1013D00CN1218HE"
    /// The tail of the `30 30` payload: `;sdkVersion;compId;`.
    static let protocolSuffix = ";3.1.5;A1013D00CN1218HE;"

    static func password(time6: [UInt8]) -> String {
        guard time6.count == 6 else { return "" }
        let mixed: [UInt8] = [
            time6[1] &+ 163,
            time6[2] &+ 92,
            time6[0] &+ 30,
            time6[5] &+ 159,
            time6[3] &+ 109,
            time6[4] &+ 183,
        ]
        return mixed.map { String(format: "%02X", $0) }.joined()
    }
}
