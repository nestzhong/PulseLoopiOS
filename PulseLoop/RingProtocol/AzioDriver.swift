import Foundation
@preconcurrency import CoreBluetooth

/// AIZO RING (`H50_001`) driver — GATT topology, outbound framing and inbound reassembly.
///
/// The ring exposes one proprietary service, `FE02`, with a command-write characteristic `0101` and
/// two reply channels (`010A`, `013A`). It **does not advertise** `FE02`; identification happens on
/// the manufacturer data (`0xC5FE`) or the advertised `DF31` service (see `AzioCoordinator`).
///
/// Only `010A` is required before the connection counts as up. The vendor documentation lists
/// `013A` as a second channel, but the hardware capture shows every reply on `010A` and the GATT
/// dump never proves `013A` exists — requiring it would hang the connection forever on a unit that
/// omits it. It is subscribed opportunistically when present.
///
/// Framing is applied here, in `frame(_:)`, because `RingBLEClient` calls it on the way into the
/// serialized write queue: that is also where the sequence counter is advanced, matching the vendor
/// app's one-increment-per-command behaviour.
@MainActor
final class AzioDriver: WearableDriver {
    nonisolated deinit {}   // skip the main-actor isolated-deinit hop (crashes on older sim runtimes)

    private weak var writer: RingCommandWriter?
    private let decoder = AzioDecoder()
    private let assembler = AzioFrameAssembler()
    private let session: AzioSyncSession
    private var sequence: UInt16 = 0

    init(writer: RingCommandWriter?) {
        self.writer = writer
        self.session = AzioSyncSession(writer: writer)
    }

    // MARK: BLE topology

    let serviceUUIDs: [CBUUID] = [CBUUID(string: AzioUUIDs.service)]
    let writeUUID = CBUUID(string: AzioUUIDs.write)
    let notifyUUIDs: [CBUUID] = [
        CBUUID(string: AzioUUIDs.notifyA),
        CBUUID(string: AzioUUIDs.notifyB),
    ]
    let requiredSubscriptionsBeforeConnected: [CBUUID] = [CBUUID(string: AzioUUIDs.notifyA)]
    let batteryServiceUUID: CBUUID? = nil   // in-band: 39 01 → 79 01
    let batteryCharUUID: CBUUID? = nil

    // MARK: Framing

    func frame(_ command: Data) -> Data {
        let current = sequence
        sequence = current >= AzioFrame.sequenceWrap ? 0 : current + 1
        return AzioFrame.build([UInt8](command), sequence: current)
    }

    // MARK: Lifecycle

    func connectionDidStart() {
        sequence = 0
        assembler.reset()
        decoder.reset()
        session.connectionDidStart()
    }

    func connectionDidEnd() {
        assembler.reset()
        decoder.reset()
        session.connectionDidEnd()
    }

    // MARK: Inbound

    func ingest(_ data: Data, from characteristic: CBUUID) -> [RingDecodedEvent] {
        var events: [RingDecodedEvent] = []
        for bytes in assembler.append(data) {
            guard let packet = AzioFrame.parse(bytes) else {
                let command = bytes.count > 6 ? bytes[6] : 0
                events.append(.unknown(commandId: command, raw: Data(bytes)))
                continue
            }
            // Decode before advancing the state machine: the terminal markers (`CC 74`) flush the
            // accumulated sleep timeline, and it must land ahead of the pass-complete event.
            let decoded = decoder.decode(packet)
            let control = session.handle(packet)
            events.append(contentsOf: decoded)
            events.append(contentsOf: control)
        }
        return events
    }

    func makeSyncEngine() -> RingSyncEngine {
        AzioSyncEngine(writer: writer, session: session)
    }
}
