import Foundation

/// Builds the logical (unframed) AIZO commands. `AzioDriver.frame(_:)` adds the length/header/
/// sequence/CRC shell, so every method here returns `[cmd hi, cmd lo, body…]` only.
///
/// The sequence of requests mirrors the vendor app's own handshake as captured on hardware:
///
///     auth 30 30 → 70 70 → 70 71 01
///     38 38 04 (capabilities) → 39 01 (battery) → 38 38 03 (device info)
///     CC 61 day → CC 62… / CC 63 01 → CC 64 → CC 65
///     CC 81 day → CC 82 / CC 83 00 → CC 84 → CC 85
///     CC 71 day → CC 72… / CC 73 01 → CC 74 → CC 75
///
/// `CC 71` must come **after** the first two passes: the firmware only serves the sleep detail once
/// its summary handshake has completed. `AzioSyncSession` owns that ordering.
struct AzioEncoder {
    let calendar: Calendar

    init(calendar: Calendar = .current) {
        self.calendar = calendar
    }

    // MARK: - Authentication

    /// `30 30 {needEnc}{time6}{tz}{lang}{brand}{appID}{…;version;compId;}`.
    ///
    /// - `needEnc` is **1**: the project `compId` ends in `E`, which is exactly the condition the
    ///   vendor app uses. The captured request carries `01` and the flow still runs plaintext — the
    ///   only "encryption" is the timestamp password below, not a session cipher.
    /// - `timeZoneOffsetMinutes` is the phone's offset; the wire carries it in 15-minute steps.
    /// - `lang` 0 = traditional Chinese, 1 = English/other, 2 = Russian. The vendor app sends 0 on
    ///   the captured unit; language only affects the ring's own UI.
    func auth(
        date: Date,
        timeZoneOffsetMinutes: Int,
        needEnc: UInt8 = 1,
        language: UInt8 = 0,
        brand: UInt8 = 0
    ) -> [UInt8] {
        let time = AzioTime.encode(date, calendar: calendar)
        let quarterHours = UInt8(bitPattern: Int8(clamping: timeZoneOffsetMinutes / 15))
        var out: [UInt8] = [0x30, 0x30, needEnc]
        out.append(contentsOf: time)
        out.append(quarterHours)
        out.append(language)
        out.append(brand)
        out.append(contentsOf: Array(AzioAuth.appID.utf8))
        out.append(contentsOf: Array(AzioAuth.protocolSuffix.utf8))
        return out
    }

    /// `70 71 01` — the confirmation that closes the challenge.
    func authConfirm() -> [UInt8] {
        [0x70, 0x71, 0x01]
    }

    // MARK: - Device status

    /// `39 01` — in-band battery (`79 01` reply).
    func batteryRequest() -> [UInt8] {
        [0x39, 0x01]
    }

    /// `38 38 {sub} {time6}`. `sub` 3 = firmware/hardware/model, 4 = capability bytes.
    func deviceInfo(sub: UInt8, date: Date) -> [UInt8] {
        var out: [UInt8] = [0x38, 0x38, sub]
        out.append(contentsOf: AzioTime.encode(date, calendar: calendar))
        return out
    }

    // MARK: - Daily health (`CC 61` family)

    /// `CC 61 {date6}` — request one day's 5-minute daily-health log.
    func dailyHealth(day: Date) -> [UInt8] {
        dayRequest(0xCC, 0x61, day: day)
    }

    /// `CC 63 01` — one page received, send the next (`01` = continue, not "success").
    func ackDailyHealth() -> [UInt8] {
        [0xCC, 0x63, 0x01]
    }

    /// `CC 65` — acknowledge the `CC 64` end-of-log marker.
    func finishDailyHealth() -> [UInt8] {
        [0xCC, 0x65]
    }

    // MARK: - Sleep summary (`CC 81` family)

    /// `CC 81 {date6}` — request the night's summary (`CC 82`).
    func sleepSummary(day: Date) -> [UInt8] {
        dayRequest(0xCC, 0x81, day: day)
    }

    /// `CC 83 00` — summary received; `00` is what the vendor sends (not `01`).
    func ackSleepSummary() -> [UInt8] {
        [0xCC, 0x83, 0x00]
    }

    /// `CC 85` — acknowledge the `CC 84` end-of-summary marker.
    func finishSleepSummary() -> [UInt8] {
        [0xCC, 0x85]
    }

    // MARK: - Sleep detail (`CC 71` family)

    /// `CC 71 {date6}` — request the staged sleep log (`CC 72` pages).
    func sleepDetail(day: Date) -> [UInt8] {
        dayRequest(0xCC, 0x71, day: day)
    }

    /// `CC 73 01` — one page received; request the next.
    func ackSleepDetail() -> [UInt8] {
        [0xCC, 0x73, 0x01]
    }

    /// `CC 75` — acknowledge the `CC 74` end-of-detail marker.
    func finishSleepDetail() -> [UInt8] {
        [0xCC, 0x75]
    }

    // MARK: - Helper

    /// `{group}{cmd}{year,month,day,0,0,0}` — every `CC` history request stamps midnight of the
    /// requested day, not the current time.
    private func dayRequest(_ group: UInt8, _ command: UInt8, day: Date) -> [UInt8] {
        var midnight = calendar.dateComponents([.year, .month, .day], from: day)
        midnight.hour = 0
        midnight.minute = 0
        midnight.second = 0
        let date = calendar.date(from: midnight) ?? day
        var out: [UInt8] = [group, command]
        out.append(contentsOf: AzioTime.encode(date, calendar: calendar))
        return out
    }
}
