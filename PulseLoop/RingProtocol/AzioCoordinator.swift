import Foundation
@preconcurrency import CoreBluetooth

/// Coordinator for the **AIZO RING** (`H50_001`, vendor app `com.eiot.be.ring`), the first eight
/// wearable family and the first whose advertisement carries **no local name**.
///
/// ## Identification
///
/// The captured advertisement is:
///
/// | field | value |
/// |---|---|
/// | local name | *(none — `AIZO RING` only appears after connect)* |
/// | services | `1812` (HID) + `DF31` |
/// | manufacturer data | company id `0xFEC5` (wire bytes `C5 FE`) + device MAC |
///
/// It does **not** advertise `FE02`, so the protocol service cannot be used as a scan signal. Both
/// positive markers are family-exclusive; no other coordinator matches either.
///
/// ## Capabilities
///
/// The baseline is everything `CC 62` / `CC 72` carry unconditionally: HR, HRV, SpO₂, body
/// temperature, steps, the deep/light/REM sleep timeline and the in-band battery. The fields are
/// fixed members of every record, so a zero there means "not measured", not "not supported" — and
/// `WearableCoordinator.refinedCapabilities` is additive-only anyway.
///
/// `78 78 04` can additionally grant `.stress`; the captured unit reports `pressureMonitoring = 0`,
/// so it stays a per-unit claim rather than a promise. The bitmap cannot take a baseline away.
///
/// `supportLevel` is `.limited`: the protocol is reconstructed and hardware-checked against a
/// capture, but no iOS session has yet validated bonding / the HID advertisement conflict (see
/// `tasks/azio-protocol.md`).
@MainActor
final class AzioCoordinator: WearableCoordinator {
    nonisolated deinit {}   // skip the main-actor isolated-deinit hop (crashes on older sim runtimes)

    static let deviceType: RingDeviceType = .azio

    static func matches(name: String?, advertisement: AdvertisementInfo) -> Bool {
        if let manufacturer = advertisement.manufacturerData,
           manufacturer.count >= AzioUUIDs.manufacturerCompanyID.count {
            let prefix = Array(manufacturer.prefix(AzioUUIDs.manufacturerCompanyID.count))
            if prefix == AzioUUIDs.manufacturerCompanyID { return true }
        }
        return advertisement.serviceUUIDs.contains {
            $0.uuidString.uppercased().contains(AzioUUIDs.advertisedService)
        }
    }

    let capabilities: Set<WearableCapability> = [
        .heartRate, .hrv, .spo2, .temperature,
        .steps, .sleep, .remSleep, .battery,
    ]

    /// Only the stress sensor is genuinely optional: its capability byte is the one the captured
    /// unit reports as zero and whose data is correspondingly absent. Everything else in the
    /// baseline rides record fields the ring always sends.
    let bitmapGatedCapabilities: Set<WearableCapability> = [.stress]

    let iconSystemName = "circle.circle.fill"

    func makeDriver(writer: RingCommandWriter) -> WearableDriver {
        AzioDriver(writer: writer)
    }
}
