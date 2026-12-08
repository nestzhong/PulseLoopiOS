import XCTest
@testable import PulseLoop

/// Decoding of the two data families that matter for P0/P1: `CC 62` daily health and `CC 72` sleep
/// staging, plus the status replies (`78 78 03/04`, `79 01`).
///
/// The fixtures are the real hardware records exported in the `azio-ring` repository
/// (`data/health-2026-11-13_16.csv`, `data/sleep-2026-11-14_16.json`), inlined in small representative
/// batches. Every expectation below is what that export says, not what the decoder happens to produce.
@MainActor
final class AzioDecoderTests: XCTestCase {
    private var calendar: Calendar = {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 8 * 3600)!
        return calendar
    }()

    private func makeDecoder() -> AzioDecoder {
        AzioDecoder(calendar: calendar)
    }

    private func packet(_ command: UInt16, _ hex: String) -> AzioPacket {
        let clean = hex.filter { !$0.isWhitespace }
        return AzioPacket(sequence: 0, command: command, body: [UInt8](try! Data(hexString: clean)), raw: [])
    }

    private func date(_ year: Int, _ month: Int, _ day: Int, _ hour: Int, _ minute: Int, _ second: Int = 0) -> Date {
        calendar.date(from: DateComponents(year: year, month: month, day: day,
                                           hour: hour, minute: minute, second: second))!
    }

    // MARK: - CC 62

    /// The first captured page: nine records from 2026-11-16 00:01, all with `step = 0`.
    private let firstDailyPage = [
        "6ae000513a42000000000000000002d6",
        "6ae001913a46000000000000000002d6",
        "6ae002d13944000000000000000002d6",
        "6ae004113d43000000000000000002d6",
        "6ae005513c32000000000000000002d6",
        "6ae006914035000000000000000002d6",
        "6ae007d13d34000000000000000002d6",
        "6ae009114435000000000000000002d6",
        "6ae00a51433f000000000000000002d6",
    ]

    func testDailyHealthDecodesEveryField() {
        let decoder = makeDecoder()
        let events = decoder.decode(packet(0xCC62, firstDailyPage.joined()))

        let heartRates = events.compactMap { event -> (Int, Date)? in
            guard case let .historyMeasurement(kind, value, timestamp) = event, kind == .heartRate else { return nil }
            return (Int(value), timestamp)
        }
        XCTAssertEqual(heartRates.map(\.0), [58, 58, 57, 61, 60, 64, 61, 68, 67])
        XCTAssertEqual(heartRates.first?.1, date(2026, 11, 16, 0, 1, 17))
        XCTAssertEqual(heartRates.last?.1, date(2026, 11, 16, 0, 41, 17))

        let hrvs = events.compactMap { event -> Int? in
            guard case let .historyMeasurement(kind, value, _) = event, kind == .hrv else { return nil }
            return Int(value)
        }
        XCTAssertEqual(hrvs, [66, 70, 68, 67, 50, 53, 52, 53, 63])

        let temperatures = events.compactMap { event -> Double? in
            guard case let .historyMeasurement(kind, value, _) = event, kind == .temperature else { return nil }
            return value
        }
        XCTAssertEqual(temperatures, Array(repeating: 36.3, count: 9))

        // No SpO2, stress or steps in this page: zero means "not measured", so none is emitted.
        XCTAssertFalse(events.contains { event -> Bool in
            if case .historyMeasurement(kind: .spo2, _, _) = event { return true }
            return false
        })
        XCTAssertFalse(events.contains { event -> Bool in
            if case .activityUpdate = event { return true }
            return false
        })
    }

    /// A page that is entirely `FF` is padding, not nine records of 262143 steps / 204.7 °C.
    func testDailyHealthDropsPaddingRecords() {
        let decoder = makeDecoder()
        let body = String(repeating: "ff", count: 16 * 9)
        XCTAssertTrue(decoder.decode(packet(0xCC62, body)).isEmpty)
    }

    /// Cumulative steps arrive as `.activityUpdate` (the day row ratchets with `max`), never as
    /// buckets. The captured afternoon page carries a real total.
    func testDailyHealthEmitsCumulativeActivity() {
        let decoder = makeDecoder()
        // 2026-11-13 18:45:04, hr 106, step 1212, temp 36.1 — from the exported CSV.
        let events = decoder.decode(packet(0xCC62, "6adb2b446a000000020076025e0002d2"))
        guard let activity = events.first(where: { event -> Bool in
            if case .activityUpdate = event { return true }
            return false
        }),
              case let .activityUpdate(timestamp, steps, distance, calories) = activity
        else { return XCTFail("expected an activity update, got \(events)") }

        XCTAssertEqual(steps, 1212)
        XCTAssertEqual(distance, Double(steps) * 0.7, accuracy: 0.001)
        XCTAssertEqual(calories, Double(steps) * 0.04, accuracy: 0.001)
        XCTAssertEqual(timestamp, date(2026, 11, 13, 18, 45, 4))
    }

    // MARK: - CC 72

    private let nightOnePage0 = """
    356f00400541d201 356f004005600002 356f003e05685d01 356f003e056f5f02 356f0041057a5d01
    356f0041057f2105 356f003c05904901 356f003a059c2105 3570003a00034901 35700039000a4b02
    3570003d00132105 35700040001a4901 3570004300292105 3570003a00314901 3570003a0041be04
    3570003e00464901 3570003e004c4b02 3570004600555d01
    """

    private let nightOnePage1 = """
    3570003d005b2105 3570003d00644901 3570003a006e2105 3570003900754901 357000390077be04
    3570003c007c2105 3570003d00844901 3570003e008b4b02 3570004000992105 3570004400a31f03
    3570003900b84901 3570005400c92105 3570004000de4901 3570004000e1be04 3570003c00fd4901
    3570003a010b2105 3570003e011d4901 357000410135be04
    """

    /// The captured `CC 82` summary body for the same night.
    private let nightOneSummary = "ff003300b6003b04007001591a0b0f1619001a0b10050900"

    /// Page fixtures above are multi-line for readability; the wire carries one flat hex string.
    private func hex(_ chunk: String) -> String {
        chunk.filter { !$0.isWhitespace }
    }

    func testSleepTimelineMatchesCapturedNight() {
        let decoder = makeDecoder()
        // The page prefix is the vendor's sleep id and deliberately ignored; the records carry dates.
        _ = decoder.decode(packet(0xCC72, "6adf6640" + hex(nightOnePage0)))
        _ = decoder.decode(packet(0xCC72, "6adf6640" + hex(nightOnePage1)))
        _ = decoder.decode(packet(0xCC82, nightOneSummary))
        let events = decoder.decode(packet(0xCC74, "1a0b10000000"))

        guard case let .sleepTimeline(timestamp, stages)? = events.first else {
            return XCTFail("expected one sleep timeline, got \(events)")
        }
        XCTAssertEqual(timestamp, date(2026, 11, 15, 22, 25))
        XCTAssertEqual(stages.count, 404)

        let counts = stages.reduce(into: [SleepStage: Int]()) { $0[$1, default: 0] += 1 }
        XCTAssertEqual(counts[.light], 182)
        XCTAssertEqual(counts[.deep], 51)
        XCTAssertEqual(counts[.awake], 21)
        XCTAssertEqual(counts[.rem], 112)
        XCTAssertEqual(counts[.unknown], 38)
    }

    func testSleepDetailDropsPaddingAndPowerOffModes() {
        let decoder = makeDecoder()
        // One valid record, one all-FF record and one mode-15 record.
        let body = "6adf6640" + "356f00400541d201" + "ffffffffffffffff" + "356f0040054b515f"
        _ = decoder.decode(packet(0xCC72, body))
        let events = decoder.decode(packet(0xCC74, "1a0b10000000"))
        guard case let .sleepTimeline(_, stages)? = events.first else {
            return XCTFail("expected a single-record timeline, got \(events)")
        }
        XCTAssertEqual(stages, [.light])
    }

    func testSleepSessionsSplitWhenResponseCarriesTwoNights() {
        let decoder = makeDecoder()
        // Night 2026-11-14 21:50, then night 2026-11-15 22:25 — a ~16 h gap between them.
        _ = decoder.decode(packet(0xCC72, "6adf6640" + "356e0041051ed201"))
        _ = decoder.decode(packet(0xCC72, "6adf6640" + "356f00400541d201"))
        let events = decoder.decode(packet(0xCC74, "1a0b10000000"))
        XCTAssertEqual(events.count, 2)
    }

    // MARK: - Status

    func testFirmwareFromSoftwareInfo() {
        let decoder = makeDecoder()
        let body = "03020100040001000000000000000000" +
            "6368696e613b6e524635346c31353b6f6c656440333630583336303b312e30312e32323b48572d56303b4835305f3030313b"
        let events = decoder.decode(packet(0x7878, body))
        guard case let .firmware(version)? = events.first else {
            return XCTFail("expected firmware, got \(events)")
        }
        XCTAssertEqual(version, "1.01.22")
    }

    func testCapabilitiesMapMeasuredBytes() {
        let decoder = makeDecoder()
        let body = "0400000000000100000100000001000000010000000000000000000000030101030100030000030001000101000103000101000000000200000100000100"
        let events = decoder.decode(packet(0x7878, body))
        guard case let .supportFunctions(derived)? = events.first else {
            return XCTFail("expected capabilities, got \(events)")
        }
        XCTAssertTrue(derived.contains(.heartRate))
        XCTAssertTrue(derived.contains(.sleep))
        XCTAssertTrue(derived.contains(.spo2))
        XCTAssertTrue(derived.contains(.temperature))
        // The captured unit reports pressureMonitoring = 0 and never emits stress data.
        XCTAssertFalse(derived.contains(.stress))
    }

    func testBatteryFromInBandReply() {
        let decoder = makeDecoder()
        let events = decoder.decode(packet(0x7901, "0048"))
        guard case let .battery(percent)? = events.first else {
            return XCTFail("expected battery, got \(events)")
        }
        XCTAssertEqual(percent, 72)
    }
}
