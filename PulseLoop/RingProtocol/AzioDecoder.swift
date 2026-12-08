import Foundation

/// Decodes AIZO inbound commands into the shared `RingDecodedEvent` vocabulary. Nothing here touches
/// BLE: `AzioDriver` owns the frame assembly and the request/ACK state machine, and hands each
/// validated packet in.
///
/// Two packet families carry state across several notifications, and both live here:
///
/// - **`CC 62` daily health** is page-at-a-time and stateless (each page's 16-byte records become
///   measurements immediately).
/// - **`CC 72` sleep detail** is a *staged* stream: pages of 8-byte change points, terminated by
///   `CC 74`. A night spans pages and crosses midnight, so the records are accumulated and expanded
///   into a per-minute `.sleepTimeline` only when the terminal marker arrives (or the link drops —
///   `reset()`).
///
/// Ground truth: `azio-ring/docs/payload-health.md` (`CC62`, hardware-checked against 351 records),
/// `docs/sleep-protocol.md` (§6, two captured nights) and `docs/ble-protocol.md` §4.5/§10.4 (the
/// capability bytes). No `FF` filler byte is ever allowed to become data: an all-`FF` `CC62` record
/// would otherwise decode as 262143 steps and 204.7 °C.
@MainActor
final class AzioDecoder {
    nonisolated deinit {}   // skip the main-actor isolated-deinit hop (crashes on older sim runtimes)

    private struct SleepRecord {
        let timestamp: Date
        var mode: UInt8
    }

    private let calendar: Calendar

    /// One flat stream of change points in arrival order. Each `CC 72` record carries its own full
    /// date, so no page prefix or midnight bookkeeping is needed — only the session boundary has to
    /// be recovered when a single response contains more than one night.
    private var sleepRecords: [SleepRecord] = []
    /// `CC 82`'s start/end, used only to close the final sleep segment at the real wake time.
    private var sleepSummary: (start: Date, end: Date)?

    init(calendar: Calendar = .current) {
        self.calendar = calendar
    }

    /// Drop everything accumulated from a previous GATT link.
    func reset() {
        sleepRecords.removeAll()
        sleepSummary = nil
    }

    func decode(_ packet: AzioPacket) -> [RingDecodedEvent] {
        switch packet.command {
        case 0xCC62:
            return dailyHealth(packet.body)
        case 0xCC72:
            accumulateSleep(packet.body)
            return []
        case 0xCC74:
            return flushSleep()
        case 0xCC82:
            captureSleepSummary(packet.body)
            return []
        case 0x7878:
            return deviceInfo(packet.body)
        case 0x7901:
            return battery(packet.body)
        // Handshake / terminal markers: the session consumes them; they are not data.
        case 0x7070, 0xCC64, 0xCC84:
            return []
        default:
            return [.unknown(commandId: UInt8(packet.command & 0xFF), raw: Data(packet.raw))]
        }
    }

    // MARK: - Daily health (CC 62)

    /// `CC 62` body: `N × 16B`, five-minute cadence. Each record is
    /// `time4 | hr | hrv | spo2 | stress | tail8`:
    /// - `time4` — bit-packed year/month/day/hour/minute/second.
    /// - `tail8` — `step[23:41]`, `envTemp[41:52]÷10`, `bodyTemp[52:63]÷10`, `sos[63]`.
    ///
    /// Zero in a vital byte means "not measured", not a reading of zero; whole-`FF` records are page
    /// padding. Steps are the **cumulative** total for that day, which is exactly the semantics of
    /// `.activityUpdate` (`RWfitActivityPersistence` ratchets the day with `max`).
    private func dailyHealth(_ body: [UInt8]) -> [RingDecodedEvent] {
        var events: [RingDecodedEvent] = []
        var offset = 0
        while offset + 16 <= body.count {
            let record = Array(body[offset..<(offset + 16)])
            offset += 16
            guard !record.allSatisfy({ $0 == 0xFF }) else { continue }
            guard let timestamp = timestamp(record) else { continue }

            let hr = Int(record[4])
            let hrv = Int(record[5])
            let spo2 = Int(record[6])
            let stress = Int(record[7])
            if hr > 0 { events.append(.historyMeasurement(kind: .heartRate, value: Double(hr), timestamp: timestamp)) }
            if hrv > 0 { events.append(.historyMeasurement(kind: .hrv, value: Double(hrv), timestamp: timestamp)) }
            if spo2 > 0 { events.append(.historyMeasurement(kind: .spo2, value: Double(spo2), timestamp: timestamp)) }
            if stress > 0 { events.append(.historyMeasurement(kind: .stress, value: Double(stress), timestamp: timestamp)) }

            let tail = Array(record[8..<16])
            if let raw = AzioBits.value(tail, 52, 11), raw > 0, raw != 0x7FF {
                events.append(.historyMeasurement(kind: .temperature, value: Double(raw) / 10, timestamp: timestamp))
            }
            if let steps = AzioBits.value(tail, 23, 18), steps > 0 {
                // The ring reports no distance/calories. Estimate them from steps at the conventional
                // 0.7 m stride and a flat 0.04 kcal/step; the bridge's daily ceilings still apply.
                events.append(.activityUpdate(
                    timestamp: timestamp,
                    steps: steps,
                    distanceMeters: Double(steps) * 0.7,
                    calories: Double(steps) * 0.04
                ))
            }
        }
        return events
    }

    /// The 32-bit packed timestamp at the head of a `CC 62` record.
    private func timestamp(_ record: [UInt8]) -> Date? {
        let time = Array(record[0..<4])
        guard let year = AzioBits.value(time, 0, 6),
              let month = AzioBits.value(time, 6, 4),
              let day = AzioBits.value(time, 10, 5),
              let hour = AzioBits.value(time, 15, 5),
              let minute = AzioBits.value(time, 20, 6),
              let second = AzioBits.value(time, 26, 6)
        else { return nil }
        return AzioTime.date(year: 2000 + year, month: month, day: day,
                             hour: hour, minute: minute, second: second, calendar: calendar)
    }

    // MARK: - Sleep detail (CC 72 → CC 74)

    /// `CC 72` body: `sleepID4 | N × 8B`. Each 8-byte record is
    /// `date4 (year at bit 1) | minuteOfDay u16 | flag@27 | mode@28-31`.
    ///
    /// The leading 4 bytes are the vendor's sleep id, **not** a date in the record layout — every
    /// record repeats its own full date, which is what makes a night crossing midnight unambiguous.
    /// Mode `15` is page padding and `7` the power-off marker; neither is a stage. A repeated
    /// timestamp keeps the *last* mode, matching the vendor app's "later overwrites earlier" rule.
    private func accumulateSleep(_ body: [UInt8]) {
        var offset = 4
        while offset + 8 <= body.count {
            let record = Array(body[offset..<(offset + 8)])
            offset += 8
            guard !record.allSatisfy({ $0 == 0xFF }) else { continue }
            guard let year = AzioBits.value(record, 1, 6),
                  let month = AzioBits.value(record, 7, 4),
                  let day = AzioBits.value(record, 11, 5),
                  let minute = AzioBits.value(record, 32, 16), (0...1439).contains(minute),
                  let mode = AzioBits.value(record, 60, 4), mode != 15,
                  sleepStage(UInt8(mode)) != nil,
                  let midnight = AzioTime.date(year: 2000 + year, month: month, day: day, calendar: calendar),
                  let timestamp = calendar.date(byAdding: .minute, value: minute, to: midnight)
            else { continue }

            if let index = sleepRecords.firstIndex(where: { $0.timestamp == timestamp }) {
                sleepRecords[index].mode = UInt8(mode)
            } else {
                sleepRecords.append(SleepRecord(timestamp: timestamp, mode: UInt8(mode)))
            }
        }
    }

    /// `CC 82` body: summary counters, then `start time6` at **body offset 12** and `end time6` at
    /// **body offset 18**. (The vendor table indexes the whole frame *including* the two command
    /// bytes, so its `[14:20]`/`[20:26]` are 12/18 once the command is stripped.) Only the times are
    /// used: they close the last staged segment at the true wake-up minute instead of inventing one.
    /// The counters are left to the decoded stages.
    private func captureSleepSummary(_ body: [UInt8]) {
        guard body.count >= 24,
              let start = AzioTime.date(body, offset: 12, calendar: calendar),
              let end = AzioTime.date(body, offset: 18, calendar: calendar),
              end > start
        else { return }
        sleepSummary = (start, end)
    }

    /// Turn the accumulated change points into per-night `.sleepTimeline`s.
    ///
    /// `CC 72` records are change points, not one-per-minute samples: a segment holds its mode until
    /// the next change point, and the final segment holds until `CC 82`'s wake time. A single
    /// response can carry more than one night; a jump of more than six hours — forwards or
    /// backwards — is the session boundary (the largest gap seen inside a captured night is 37 min).
    private func flushSleep() -> [RingDecodedEvent] {
        let records = sleepRecords.sorted { $0.timestamp < $1.timestamp }
        let summary = sleepSummary
        sleepRecords.removeAll()
        sleepSummary = nil
        guard !records.isEmpty else { return [] }

        var sessions: [[SleepRecord]] = []
        var current: [SleepRecord] = []
        for record in records {
            if let last = current.last,
               abs(record.timestamp.timeIntervalSince(last.timestamp)) > 6 * 3600 {
                sessions.append(current)
                current = []
            }
            current.append(record)
        }
        if !current.isEmpty { sessions.append(current) }

        return sessions.compactMap { session in
            guard let annotation = expand(session, summary: summary) else { return nil }
            return .sleepTimeline(timestamp: annotation.start, stages: annotation.stages)
        }
    }

    private func expand(
        _ records: [SleepRecord],
        summary: (start: Date, end: Date)?
    ) -> (start: Date, stages: [SleepStage])? {
        guard let start = records.first?.timestamp else { return nil }
        // `CC 82` closes the final segment at the real wake-up time. Without it the last change
        // point has no knowable duration, so it gets a single minute rather than an invented hour.
        let summaryEnd: Date? = summary.flatMap {
            abs($0.start.timeIntervalSince(start)) < 60 ? $0.end : nil
        }

        var stages: [SleepStage] = []
        let ceiling = 24 * 60
        for index in records.indices {
            guard stages.count < ceiling, let stage = sleepStage(records[index].mode) else { continue }
            let hasKnownEnd = index + 1 < records.count || summaryEnd != nil
            let end: Date
            if index + 1 < records.count {
                end = records[index + 1].timestamp
            } else if let summaryEnd {
                end = summaryEnd
            } else {
                end = records[index].timestamp.addingTimeInterval(60)
            }
            // A change point that lands exactly on the wake minute (the common case: the last
            // record is "awake" at 05:09 = `CC 82`'s end) describes no time at all.
            let minutes = Int((end.timeIntervalSince(records[index].timestamp) / 60).rounded())
            let duration = hasKnownEnd ? max(0, minutes) : 1
            guard duration > 0 else { continue }
            stages.append(contentsOf: repeatElement(stage, count: min(duration, ceiling - stages.count)))
        }
        return stages.isEmpty ? nil : (start, stages)
    }

    private func sleepStage(_ mode: UInt8) -> SleepStage? {
        switch mode {
        case 1: return .light
        case 2: return .deep
        case 3: return .awake
        case 4: return .unknown   // off-finger / out of bed
        case 5: return .rem
        case 6: return .unknown   // nap: PulseLoop has no separate bucket
        default: return nil       // 15 = padding, 7 = power-off
        }
    }

    // MARK: - Device status

    /// `78 78 03` and `78 78 04` share a command; the first body byte says which reply it is.
    private func deviceInfo(_ body: [UInt8]) -> [RingDecodedEvent] {
        guard let sub = body.first else { return [] }
        switch sub {
        case 0x03: return softwareInfo(body)
        case 0x04: return capabilities(body)
        default:   return [.unknown(commandId: 0x78, raw: Data(body))]
        }
    }

    /// `78 78 03` — 15 bytes of counters, then a `;`-separated ASCII block:
    /// `market;platform;screen;firmware;hardware;model;…`. Field 3 is the firmware version.
    private func softwareInfo(_ body: [UInt8]) -> [RingDecodedEvent] {
        guard body.count > 16 else { return [] }
        let text = String(decoding: body[16...], as: UTF8.self)
        let fields = text.split(separator: ";", omittingEmptySubsequences: false)
        guard fields.count > 3 else { return [] }
        let version = String(fields[3]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !version.isEmpty else { return [] }
        return [.firmware(version: version)]
    }

    /// `78 78 04` — a **byte-per-feature** table, not a bitmask. Field indices are the vendor SDK's
    /// (`heartRateMonitoring` = 34, …); the body starts two bytes later because it includes the `04`
    /// subcommand. Fields past the end of the reply are simply absent and read as "not claimed".
    ///
    /// Only capabilities PulseLoop can actually decode are mapped. Blood pressure is deliberately
    /// absent even though index 39 exists: the first version has no BP decoder, and a granted
    /// capability would render a card that could never fill.
    private func capabilities(_ body: [UInt8]) -> [RingDecodedEvent] {
        guard body.first == 0x04, body.count > 40 else { return [] }

        func field(_ index: Int) -> UInt8? {
            let position = index - 2
            guard position >= 0, position < body.count else { return nil }
            return body[position]
        }

        var derived: Set<WearableCapability> = []
        if (field(34) ?? 0) != 0 { derived.insert(.heartRate) }
        if (field(35) ?? 0) != 0 {
            derived.insert(.sleep)
            derived.insert(.remSleep)
        }
        if (field(36) ?? 0) != 0 { derived.insert(.stress) }
        if (field(37) ?? 0) != 0 { derived.insert(.spo2) }
        if (field(40) ?? 0) != 0 { derived.insert(.temperature) }
        if (field(67) ?? 0) != 0 { derived.insert(.hrv) }
        return [.supportFunctions(derived)]
    }

    /// `79 01` — `status | percent`.
    private func battery(_ body: [UInt8]) -> [RingDecodedEvent] {
        guard let percent = body.last else { return [] }
        return [.battery(percent: Int(percent))]
    }
}
