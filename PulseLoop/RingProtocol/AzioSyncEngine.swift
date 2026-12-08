import Foundation

/// The AIZO request/ACK state machine.
///
/// It lives beside the engine (and is handed to it) for the same reason YCBT's history transfer
/// lives in its driver: only the driver sees raw frames, and every step of this protocol is "send a
/// command, wait for its reply". The ordering is **not** optional:
///
/// ```
/// 30 30            → 70 70 → 70 71 01        authentication (nothing else is answered before it)
/// 38 38 04         → 78 78 04                capability bytes
/// 39 01            → 79 01                   battery
/// 38 38 03         → 78 78 03                firmware / model
/// CC 61 day        → CC 62 ×N (ACK CC 63 01) → CC 64 (reply CC 65)
/// CC 81 day        → CC 82 (reply CC 83 00)  → CC 84 (reply CC 85)
/// CC 71 day        → CC 72 ×N (ACK CC 73 01) → CC 74 (reply CC 75)
/// ```
///
/// `CC 71` is only served after the `CC 61` and `CC 81` passes have finished, so the detail pass is
/// reached through the terminal markers rather than issued up front. Every wait has a timeout: a
/// firmware that never answers one step must cost that step, not the whole sync.
@MainActor
final class AzioSyncSession {
    nonisolated deinit {}   // skip the main-actor isolated-deinit hop (crashes on older sim runtimes)

    private enum Step: Equatable {
        case idle
        case awaitingAuth
        case awaitingCapabilities
        case awaitingBattery
        case awaitingDeviceInfo
        case awaitingDailyHealth
        case awaitingSleepSummary
        case awaitingSleepSummaryDone
        case awaitingSleepDetail
    }

    private weak var writer: RingCommandWriter?
    private let encoder = AzioEncoder()

    /// How long one unanswered request may hold the machine. The vendor app's own request timeout is
    /// 3500 ms; nothing in this protocol is slower than a history page.
    var timeoutSeconds: TimeInterval = 3.5
    /// Day offsets walked per history pass: 0 = today, 1 = yesterday. Both `CC 62` and the sleep
    /// handshake only return the day that was asked for.
    var historyDays = 2
    /// Injected for deterministic tests; production uses the wall clock.
    var now: () -> Date = Date.init

    private var step: Step = .idle
    private var dayOffset = 0
    private var authAttempts = 0
    private(set) var isAuthenticated = false
    private var timeout: Task<Void, Never>?

    init(writer: RingCommandWriter?) {
        self.writer = writer
    }

    // MARK: - Lifecycle

    /// Connect-time entry point: reset the link state and start at authentication.
    func start() {
        reset()
        beginAuth()
    }

    func connectionDidStart() { reset() }
    func connectionDidEnd() { reset() }

    /// Periodic top-up: re-run the history walk without repeating the handshake. Only runs from a
    /// settled connection — while a walk (or the connect handshake) is in flight it is a no-op, so the
    /// 30-minute timer can never cut a transfer short.
    func restartHistory() {
        guard isAuthenticated else { start(); return }
        guard step == .idle else { return }
        timeout?.cancel()
        dayOffset = 0
        beginDailyHealth()
    }

    private func reset() {
        timeout?.cancel()
        timeout = nil
        step = .idle
        dayOffset = 0
        authAttempts = 0
        isAuthenticated = false
    }

    // MARK: - Inbound

    /// Consume one validated packet, queueing whatever reply/next request it calls for.
    func handle(_ packet: AzioPacket) -> [RingDecodedEvent] {
        switch packet.command {
        case 0x7070:
            return handleAuthResult(packet.body)
        case 0x7878:
            return handleDeviceInfoReply(packet.body)
        case 0x7901:
            return handleBatteryReply()
        case 0xCC62:
            return handleDailyHealthPage()
        case 0xCC64:
            return handleDailyHealthEnd()
        case 0xCC82:
            return handleSleepSummary()
        case 0xCC84:
            return handleSleepSummaryEnd()
        case 0xCC72:
            return handleSleepDetailPage()
        case 0xCC74:
            return handleSleepDetailEnd()
        default:
            return []
        }
    }

    // MARK: - Authentication

    private func beginAuth() {
        let date = now()
        let offset = TimeZone.current.secondsFromGMT(for: date) / 60
        writer?.enqueue(Data(encoder.auth(date: date, timeZoneOffsetMinutes: offset)))
        step = .awaitingAuth
        armTimeout()
    }

    private func handleAuthResult(_ body: [UInt8]) -> [RingDecodedEvent] {
        guard step == .awaitingAuth else { return [] }
        // The challenge is `status | "<mac>;<password>;<deviceType>"`; status 1 = accepted.
        guard body.first == 1 else {
            timeout?.cancel()
            if authAttempts < 1 {
                authAttempts += 1
                beginAuth()
            } else {
                step = .idle
            }
            return []
        }
        timeout?.cancel()
        writer?.enqueue(Data(encoder.authConfirm()))
        isAuthenticated = true
        beginCapabilities()
        return []
    }

    // MARK: - Device status

    private func beginCapabilities() {
        writer?.enqueue(Data(encoder.deviceInfo(sub: 4, date: now())))
        step = .awaitingCapabilities
        armTimeout()
    }

    private func beginBattery() {
        writer?.enqueue(Data(encoder.batteryRequest()))
        step = .awaitingBattery
        armTimeout()
    }

    private func beginDeviceInfo() {
        writer?.enqueue(Data(encoder.deviceInfo(sub: 3, date: now())))
        step = .awaitingDeviceInfo
        armTimeout()
    }

    private func handleDeviceInfoReply(_ body: [UInt8]) -> [RingDecodedEvent] {
        guard let sub = body.first else { return [] }
        if sub == 4, step == .awaitingCapabilities {
            beginBattery()
        } else if sub == 3, step == .awaitingDeviceInfo {
            beginHistory()
        }
        return []
    }

    private func handleBatteryReply() -> [RingDecodedEvent] {
        guard step == .awaitingBattery else { return [] }
        beginDeviceInfo()
        return []
    }

    // MARK: - History walk

    private func beginHistory() {
        dayOffset = 0
        beginDailyHealth()
    }

    private func beginDailyHealth() {
        let day = Calendar.current.date(byAdding: .day, value: -dayOffset, to: now()) ?? now()
        writer?.enqueue(Data(encoder.dailyHealth(day: day)))
        step = .awaitingDailyHealth
        armTimeout()
    }

    private func handleDailyHealthPage() -> [RingDecodedEvent] {
        guard step == .awaitingDailyHealth else { return [] }
        writer?.enqueue(Data(encoder.ackDailyHealth()))
        armTimeout()
        return []
    }

    private func handleDailyHealthEnd() -> [RingDecodedEvent] {
        guard step == .awaitingDailyHealth else { return [] }
        timeout?.cancel()
        writer?.enqueue(Data(encoder.finishDailyHealth()))
        beginSleepSummary()
        return []
    }

    private func beginSleepSummary() {
        let day = Calendar.current.date(byAdding: .day, value: -dayOffset, to: now()) ?? now()
        writer?.enqueue(Data(encoder.sleepSummary(day: day)))
        step = .awaitingSleepSummary
        armTimeout()
    }

    private func handleSleepSummary() -> [RingDecodedEvent] {
        guard step == .awaitingSleepSummary else { return [] }
        writer?.enqueue(Data(encoder.ackSleepSummary()))
        step = .awaitingSleepSummaryDone
        armTimeout()
        return []
    }

    private func handleSleepSummaryEnd() -> [RingDecodedEvent] {
        guard step == .awaitingSleepSummaryDone else { return [] }
        timeout?.cancel()
        writer?.enqueue(Data(encoder.finishSleepSummary()))
        beginSleepDetail()
        return []
    }

    private func beginSleepDetail() {
        let day = Calendar.current.date(byAdding: .day, value: -dayOffset, to: now()) ?? now()
        writer?.enqueue(Data(encoder.sleepDetail(day: day)))
        step = .awaitingSleepDetail
        armTimeout()
    }

    private func handleSleepDetailPage() -> [RingDecodedEvent] {
        guard step == .awaitingSleepDetail else { return [] }
        writer?.enqueue(Data(encoder.ackSleepDetail()))
        armTimeout()
        return []
    }

    private func handleSleepDetailEnd() -> [RingDecodedEvent] {
        guard step == .awaitingSleepDetail else { return [] }
        timeout?.cancel()
        writer?.enqueue(Data(encoder.finishSleepDetail()))
        return finishDay()
    }

    /// Advance to the next day, or close the pass.
    @discardableResult
    private func finishDay() -> [RingDecodedEvent] {
        timeout?.cancel()
        timeout = nil
        dayOffset += 1
        guard dayOffset < historyDays else {
            dayOffset = 0
            step = .idle
            return [.historySyncFinished]
        }
        beginDailyHealth()
        return []
    }

    // MARK: - Timeouts

    private func armTimeout() {
        timeout?.cancel()
        let expected = step
        let delay = timeoutSeconds
        timeout = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
            guard !Task.isCancelled, let self, self.step == expected else { return }
            self.timedOut(expected)
        }
    }

    private func timedOut(_ step: Step) {
        switch step {
        case .awaitingAuth:
            if authAttempts < 1 {
                authAttempts += 1
                beginAuth()
            } else {
                self.step = .idle
            }
        case .awaitingCapabilities:
            beginBattery()
        case .awaitingBattery:
            beginDeviceInfo()
        case .awaitingDeviceInfo:
            beginHistory()
        case .awaitingDailyHealth:
            // No daily log at all: still ask for the night's summary.
            beginSleepSummary()
        case .awaitingSleepSummary, .awaitingSleepSummaryDone:
            // The summary handshake didn't complete, so the detail pass cannot be requested.
            emit(finishDay())
        case .awaitingSleepDetail:
            // Close the detail pass ourselves rather than leave the ring mid-stream.
            writer?.enqueue(Data(encoder.finishSleepDetail()))
            emit(finishDay())
        case .idle:
            break
        }
    }

    /// A completion that happens off the `handle` return path (a timeout) still has to reach the
    /// coordinator, which is what updates "last synced".
    private func emit(_ events: [RingDecodedEvent]) {
        for event in events { writer?.emit(event) }
    }
}

/// AIZO sync engine. The whole connect-time sequence (auth → capabilities → battery → firmware →
/// two-day history walk) belongs to `AzioSyncSession`; this type is the façade `RingSyncEngine`
/// expects, plus the handful of app-facing actions the protocol has today.
///
/// Live HR/steps, spot measurements and the interval/profile settings are phase P2 and deliberately
/// absent: leaving the protocol defaults means the app never offers a screen the ring can't serve.
@MainActor
final class AzioSyncEngine: RingSyncEngine {
    nonisolated deinit {}   // skip the main-actor isolated-deinit hop (crashes on older sim runtimes)

    private weak var writer: RingCommandWriter?
    private let session: AzioSyncSession
    private let encoder = AzioEncoder()

    init(writer: RingCommandWriter?, session: AzioSyncSession) {
        self.writer = writer
        self.session = session
    }

    func runStartup() {
        session.start()
    }

    /// Every step is request-driven inside the session; no decoded event changes the state machine.
    func handle(_ event: RingDecodedEvent) {}

    func connectionDidStart() { session.connectionDidStart() }
    func connectionDidEnd() { session.connectionDidEnd() }

    func syncHistory() {
        session.restartHistory()
    }

    /// Battery is in-band: `39 01` → `79 01`. The generic GATT read finds nothing (no battery
    /// service), so this is the only refresh path.
    func requestBattery() {
        writer?.enqueue(Data(encoder.batteryRequest()))
    }

    // MARK: - Actions not yet in scope (P2)
    //
    // Live HR/steps (`71 72` / `73 73`), spot measurement (`31 51`), Find Device and the step goal
    // are phase P2. The coordinator does not advertise `.realtimeHeartRate`, `.manualHeartRate`,
    // `.manualSpo2`, `.findDevice` or any measurement capability, so no UI offers these — but the
    // protocol requires the methods, and leaving them empty is what keeps that promise honest.

    func startHeartRate() {}
    func stopHeartRate() {}
    func startSpO2() {}
    func stopSpO2() {}
    func findDevice() {}
    func setGoal(steps: Int) {}
}
