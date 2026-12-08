import XCTest
import CoreBluetooth
@testable import PulseLoop

/// Framing, CRC, reassembly, time encoding and the authentication password — every fixed vector here
/// was taken from the 2026-11-16 hardware capture, so a regression in the byte layout fails loudly.
@MainActor
final class AzioProtocolTests: XCTestCase {
    private final class FakeWriter: RingCommandWriter {
        nonisolated deinit {}
        var sent: [Data] = []
        func enqueue(_ command: Data) { sent.append(command) }
    }

    // MARK: - Frame

    func testCRCAndFrameVectorFromHardware() {
        let payload: [UInt8] = [0xCC, 0x61, 0x1A, 0x0B, 0x10, 0x00, 0x00, 0x00]
        XCTAssertEqual(AzioFrame.crc16(payload), 0x4B7D)
        // The captured "CC 61 <2026-11-16>" request, sequence 0x000F.
        XCTAssertEqual(
            AzioFrame.build(payload, sequence: 0x000F).hexString,
            "000a8340000fcc611a0b100000004b7d"
        )
    }

    func testParseRoundTrip() {
        let payload: [UInt8] = [0x39, 0x01]
        let frame = AzioFrame.build(payload, sequence: 0x0004)
        let packet = AzioFrame.parse([UInt8](frame))
        XCTAssertEqual(packet?.sequence, 0x0004)
        XCTAssertEqual(packet?.command, 0x3901)
        XCTAssertEqual(packet?.body, [])
    }

    func testParseRejectsCorruptedCRC() {
        var bytes = [UInt8](AzioFrame.build([0xCC, 0x61, 0x1A, 0x0B, 0x10, 0x00, 0x00, 0x00], sequence: 0))
        bytes[bytes.count - 1] ^= 0xFF
        XCTAssertNil(AzioFrame.parse(bytes))
    }

    func testParseRejectsWrongHeader() {
        var bytes = [UInt8](AzioFrame.build([0x39, 0x01], sequence: 0))
        bytes[3] = 0x00
        XCTAssertNil(AzioFrame.parse(bytes))
    }

    // MARK: - Reassembly

    func testAssemblerRejoinsSplitFrame() {
        let frame = [UInt8](AzioFrame.build([0x39, 0x01], sequence: 0))
        let assembler = AzioFrameAssembler()
        XCTAssertTrue(assembler.append(Data(frame[0..<3])).isEmpty)
        let complete = assembler.append(Data(frame[3...]))
        XCTAssertEqual(complete, [frame])
    }

    func testAssemblerSplitsConcatenatedFrames() {
        let first = [UInt8](AzioFrame.build([0x39, 0x01], sequence: 0))
        let second = [UInt8](AzioFrame.build([0xCC, 0x84, 0x1A, 0x0B, 0x10, 0x00, 0x00, 0x00], sequence: 1))
        let assembler = AzioFrameAssembler()
        let complete = assembler.append(Data(first + second))
        XCTAssertEqual(complete, [first, second])
    }

    func testAssemblerResynchronisesOnGarbagePrefix() {
        // Commands are always two bytes, so the smallest legitimate `len` is 2 + 2 (CRC) = 4.
        let frame = [UInt8](AzioFrame.build([0x79, 0x01], sequence: 0))
        let assembler = AzioFrameAssembler()
        // A stray byte before a valid frame must be dropped, not wedge the buffer.
        XCTAssertEqual(assembler.append(Data([0xAA] + frame)), [frame])
    }

    // MARK: - Time

    func testTimeEncodeAndDecode() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 8 * 3600)!
        let date = calendar.date(from: DateComponents(year: 2026, month: 11, day: 16,
                                                      hour: 9, minute: 26, second: 26))!
        let bytes = AzioTime.encode(date, calendar: calendar)
        XCTAssertEqual(bytes, [26, 11, 16, 9, 26, 26])
        XCTAssertEqual(AzioTime.date(bytes, calendar: calendar), date)
    }

    func testTimeDecodeRejectsImpossibleFields() {
        XCTAssertNil(AzioTime.date([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]))
    }

    // MARK: - Authentication

    /// The captured `time6` and the password the ring sent for it.
    func testPasswordVectorMatchesCapture() {
        let time6: [UInt8] = [0x1A, 0x0B, 0x10, 0x09, 0x1A, 0x1A]
        XCTAssertEqual(AzioAuth.password(time6: time6), "AE6C38B976D1")
    }

    func testAuthFrameShape() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 8 * 3600)!
        let date = calendar.date(from: DateComponents(year: 2026, month: 11, day: 16,
                                                      hour: 9, minute: 26, second: 26))!
        let encoder = AzioEncoder(calendar: calendar)
        let command = encoder.auth(date: date, timeZoneOffsetMinutes: 480)

        XCTAssertEqual(Array(command.prefix(12)), [0x30, 0x30, 1, 26, 11, 16, 9, 26, 26, 32, 0, 0])
        XCTAssertEqual(command.count, 68)
        XCTAssertEqual(String(decoding: command[12..<44], as: UTF8.self), AzioAuth.appID)
        XCTAssertEqual(String(decoding: command[44...], as: UTF8.self), AzioAuth.protocolSuffix)

        // The whole captured `30 30` request, byte for byte (including the CRC).
        XCTAssertEqual(
            AzioFrame.build(command, sequence: 0).hexString,
            "0046834000003030011a0b10091a1a20000030303030303030303337646564643961303030303030303036363365666231333b332e312e353b4131303133443030434e3132313848453bf4fe"
        )
    }

    // MARK: - Identification

    /// The captured advertisement: no local name, company id `0xFEC5` (wire `C5 FE`), and `DF31`.
    func testCoordinatorMatchesManufacturerAndService() {
        let manufacturer = AdvertisementInfo(serviceUUIDs: [], manufacturerData: Data([0xC5, 0xFE, 1, 2, 3, 4, 5, 6]))
        XCTAssertTrue(AzioCoordinator.matches(name: nil, advertisement: manufacturer))

        let service = AdvertisementInfo(serviceUUIDs: [CBUUID(string: "DF31")], manufacturerData: nil)
        XCTAssertTrue(AzioCoordinator.matches(name: nil, advertisement: service))

        let unrelated = AdvertisementInfo(serviceUUIDs: [], manufacturerData: Data([0x78, 0x10, 0xFF]))
        XCTAssertFalse(AzioCoordinator.matches(name: "SMART_RING", advertisement: unrelated))
        XCTAssertFalse(AzioCoordinator.matches(name: nil, advertisement: AdvertisementInfo(serviceUUIDs: [], manufacturerData: nil)))
    }

    /// An unnamed AIZO advertisement must be claimed by the registry even though it has no name.
    func testRegistryClaimsUnnamedAzioAdvertisement() {
        let advertisement = AdvertisementInfo(
            serviceUUIDs: [CBUUID(string: "DF31")],
            manufacturerData: Data([0xC5, 0xFE, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        )
        XCTAssertEqual(RingBLEClient.matchDeviceType(name: nil, advertisement: advertisement), .azio)
    }

    // MARK: - Driver frame sequence

    func testDriverSequenceStartsAtZeroAndWraps() {
        let driver = AzioDriver(writer: FakeWriter())
        let first = AzioFrame.parse([UInt8](driver.frame(Data([0x39, 0x01]))))
        let second = AzioFrame.parse([UInt8](driver.frame(Data([0x39, 0x01]))))
        XCTAssertEqual(first?.sequence, 0)
        XCTAssertEqual(second?.sequence, 1)

        // Walk the counter to the vendor's wrap point and confirm the next frame restarts at 0.
        var last: UInt16 = second?.sequence ?? 1
        for _ in 2...Int(AzioFrame.sequenceWrap) {
            last = AzioFrame.parse([UInt8](driver.frame(Data([0x39, 0x01]))) )?.sequence ?? 0
        }
        XCTAssertEqual(last, AzioFrame.sequenceWrap)
        XCTAssertEqual(AzioFrame.parse([UInt8](driver.frame(Data([0x39, 0x01]))))?.sequence, 0)
    }
}
