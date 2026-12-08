import XCTest
@testable import PulseLoop

/// The request/ACK state machine: authentication first, the status chain, and the three history
/// passes in their required order. These tests drive `AzioSyncSession` directly with the frames the
/// hardware capture shows, so an ordering regression fails without a ring.
@MainActor
final class AzioSyncEngineTests: XCTestCase {
    private final class FakeWriter: RingCommandWriter {
        nonisolated deinit {}
        var sent: [Data] = []
        var emitted: [RingDecodedEvent] = []
        func enqueue(_ command: Data) { sent.append(command) }
        func emit(_ event: RingDecodedEvent) { emitted.append(event) }
    }

    private let captureTime = Date(timeIntervalSince1970: 1_794_792_386)   // 2026-11-16 01:26:26 UTC

    private func makeSession(_ writer: FakeWriter, historyDays: Int = 1) -> AzioSyncSession {
        let session = AzioSyncSession(writer: writer)
        session.now = { [captureTime] in captureTime }
        session.historyDays = historyDays
        return session
    }

    private func packet(_ command: UInt16, _ body: [UInt8] = []) -> AzioPacket {
        AzioPacket(sequence: 0, command: command, body: body, raw: [])
    }

    private func code(_ data: Data) -> UInt16 {
        (UInt16(data[0]) << 8) | UInt16(data[1])
    }

    private func challenge() -> AzioPacket {
        let text = "d0:9f:d9:dd:4c:88;AE6C38B976D1;1"
        return packet(0x7070, [1] + Array(text.utf8))
    }

    /// Drive auth + the three status replies, leaving the session at the first `CC 61`.
    private func reachHistory(_ session: AzioSyncSession, _ writer: FakeWriter) {
        session.start()
        _ = session.handle(challenge())
        _ = session.handle(packet(0x7878, [4]))
        _ = session.handle(packet(0x7901, [0, 72]))
        _ = session.handle(packet(0x7878, [3]))
    }

    // MARK: - Authentication

    func testAuthIsTheOnlyCommandSentFirst() {
        let writer = FakeWriter()
        let session = makeSession(writer)
        session.start()

        XCTAssertEqual(writer.sent.count, 1)
        XCTAssertEqual(code(writer.sent[0]), 0x3030)

        // Nothing is answered before the challenge — an unsolicited history frame earns no ACK.
        _ = session.handle(packet(0xCC62, Array(repeating: 0, count: 16)))
        XCTAssertEqual(writer.sent.count, 1)
    }

    func testChallengeIsConfirmedAndUnlocksStatusChain() {
        let writer = FakeWriter()
        let session = makeSession(writer)
        session.start()

        _ = session.handle(challenge())
        XCTAssertEqual(code(writer.sent.last!), 0x7071, "70 70 must be confirmed with 70 71 01")
        XCTAssertEqual([UInt8](writer.sent.last!), [0x70, 0x71, 0x01])

        _ = session.handle(packet(0x7878, [4]))
        XCTAssertEqual(code(writer.sent.last!), 0x3901, "capabilities reply advances to battery")

        _ = session.handle(packet(0x7901, [0, 72]))
        XCTAssertEqual(code(writer.sent.last!), 0x3838)
        XCTAssertEqual(Array([UInt8](writer.sent.last!).prefix(3)), [0x38, 0x38, 0x03])

        _ = session.handle(packet(0x7878, [3]))
        XCTAssertEqual(code(writer.sent.last!), 0xCC61, "device info reply starts the history walk")
    }

    // MARK: - History ordering

    func testHistoryHandshakeAcksEachPhaseInOrder() {
        let writer = FakeWriter()
        let session = makeSession(writer)
        reachHistory(session, writer)

        _ = session.handle(packet(0xCC62, Array(repeating: 0, count: 16)))
        XCTAssertEqual([UInt8](writer.sent.last!), [0xCC, 0x63, 0x01])

        _ = session.handle(packet(0xCC64, [0x1A, 0x0B, 0x10, 0, 0, 0]))
        XCTAssertEqual(Array(writer.sent.suffix(2)).map { code($0) }, [0xCC65, 0xCC81])

        _ = session.handle(packet(0xCC82, [0x00]))
        XCTAssertEqual([UInt8](writer.sent.last!), [0xCC, 0x83, 0x00],
                       "the vendor sends 00 here, not 01")

        // `CC 71` must not be requested before the summary handshake has ended.
        XCTAssertFalse(writer.sent.contains { code($0) == 0xCC71 })

        _ = session.handle(packet(0xCC84, [0x1A, 0x0B, 0x10, 0, 0, 0]))
        XCTAssertEqual(Array(writer.sent.suffix(2)).map { code($0) }, [0xCC85, 0xCC71])

        _ = session.handle(packet(0xCC72, [0x6A, 0xDF, 0x66, 0x40]))
        XCTAssertEqual([UInt8](writer.sent.last!), [0xCC, 0x73, 0x01])

        let events = session.handle(packet(0xCC74, [0x1A, 0x0B, 0x10, 0, 0, 0]))
        XCTAssertEqual([UInt8](writer.sent.last!), [0xCC, 0x75])
        XCTAssertTrue(events.contains { event -> Bool in
            if case .historySyncFinished = event { return true }
            return false
        })
    }

    func testTwoDayWalkRunsTheWholeSequenceTwice() {
        let writer = FakeWriter()
        let session = makeSession(writer, historyDays: 2)
        reachHistory(session, writer)

        func finishOneDay() -> [RingDecodedEvent] {
            _ = session.handle(packet(0xCC64, [0x1A, 0x0B, 0x10, 0, 0, 0]))
            _ = session.handle(packet(0xCC82, [0x00]))
            _ = session.handle(packet(0xCC84, [0x1A, 0x0B, 0x10, 0, 0, 0]))
            _ = session.handle(packet(0xCC72, [0x6A, 0xDF, 0x66, 0x40]))
            return session.handle(packet(0xCC74, [0x1A, 0x0B, 0x10, 0, 0, 0]))
        }

        let first = finishOneDay()
        XCTAssertTrue(first.isEmpty, "day one ends at another CC 61, not at sync-complete")
        XCTAssertEqual(code(writer.sent.last!), 0xCC61)

        let second = finishOneDay()
        XCTAssertTrue(second.contains { event -> Bool in
            if case .historySyncFinished = event { return true }
            return false
        })
        XCTAssertEqual(code(writer.sent.last!), 0xCC75)
    }

    // MARK: - Timeouts

    func testTimeoutSkipsAnUnansweredSleepPass() async throws {
        let writer = FakeWriter()
        let session = makeSession(writer)
        session.timeoutSeconds = 0.01
        reachHistory(session, writer)

        // Daily health is never answered: the walk must move on to the summary request.
        try await Task.sleep(nanoseconds: 80_000_000)
        XCTAssertEqual(code(writer.sent.last!), 0xCC81)

        // The summary is never answered either: the only legal move is to end the day.
        try await Task.sleep(nanoseconds: 80_000_000)
        XCTAssertTrue(writer.emitted.contains { event -> Bool in
            if case .historySyncFinished = event { return true }
            return false
        })
    }

    func testRestartHistoryIsANoOpMidPass() {
        let writer = FakeWriter()
        let session = makeSession(writer, historyDays: 2)
        reachHistory(session, writer)
        _ = session.handle(packet(0xCC62, []))

        let before = writer.sent.count
        session.restartHistory()
        XCTAssertEqual(writer.sent.count, before, "a periodic pass must not cut a walk short")
    }

    func testRestartHistoryStartsAWalkAfterTheHandshake() {
        let writer = FakeWriter()
        let session = makeSession(writer, historyDays: 1)
        reachHistory(session, writer)
        _ = session.handle(packet(0xCC64, [0x1A, 0x0B, 0x10, 0, 0, 0]))
        _ = session.handle(packet(0xCC82, [0x00]))
        _ = session.handle(packet(0xCC84, [0x1A, 0x0B, 0x10, 0, 0, 0]))
        _ = session.handle(packet(0xCC74, [0x1A, 0x0B, 0x10, 0, 0, 0]))

        let before = writer.sent.count
        session.restartHistory()
        XCTAssertEqual(writer.sent.count, before + 1)
        XCTAssertEqual(code(writer.sent.last!), 0xCC61)
    }
}
