import 'dart:typed_data';
import 'package:flutter_test/flutter_test.dart';
import 'package:mastercoin_wallet/utils/l1_anchor_verifier.dart';

String _toHex(Uint8List bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

void _writeBigUintBE(Uint8List buf, int offset, int len, BigInt value) {
  var v = value;
  for (var i = len - 1; i >= 0; i--) {
    buf[offset + i] = (v & BigInt.from(0xff)).toInt();
    v >>= 8;
  }
}

Uint8List _buildMcpp1({
  int version = 1,
  BigInt? epoch,
  int stateRootByte = 0xaa,
  BigInt? markPrice,
  BigInt? vaultReserves,
  BigInt? insuranceFund,
  int accountCount = 128,
  int protocolFeeBps = 0,
}) {
  final buf = Uint8List(76);
  buf.setAll(0, [0x4d, 0x43, 0x50, 0x50, 0x31]); // MCPP1
  buf[5] = version;
  _writeBigUintBE(buf, 6, 8, epoch ?? BigInt.from(42));
  buf.fillRange(14, 46, stateRootByte);
  _writeBigUintBE(buf, 46, 8, markPrice ?? BigInt.from(95000000000));
  _writeBigUintBE(buf, 54, 8, vaultReserves ?? BigInt.from(500000000));
  _writeBigUintBE(buf, 62, 8, insuranceFund ?? BigInt.from(25000000));
  _writeBigUintBE(buf, 70, 4, BigInt.from(accountCount));
  _writeBigUintBE(buf, 74, 2, BigInt.from(protocolFeeBps));
  return buf;
}

Uint8List _buildMcpr1({
  int version = 1,
  int propertyId = 31,
  BigInt? epoch,
  BigInt? l1Circulating,
  BigInt? offchainReserves,
  BigInt? expiryUnix,
  int digestByte = 0xbb,
}) {
  final buf = Uint8List(72);
  buf.setAll(0, [0x4d, 0x43, 0x50, 0x52, 0x31]); // MCPR1
  buf[5] = version;
  _writeBigUintBE(buf, 6, 4, BigInt.from(propertyId));
  _writeBigUintBE(buf, 10, 8, epoch ?? BigInt.from(7));
  _writeBigUintBE(buf, 18, 8, l1Circulating ?? BigInt.from(1000000000));
  _writeBigUintBE(buf, 26, 8, offchainReserves ?? BigInt.from(1050000000));
  _writeBigUintBE(buf, 34, 6, expiryUnix ?? BigInt.from(1800000000));
  buf.fillRange(40, 72, digestByte);
  return buf;
}

Uint8List _buildDcan({
  int version = 1,
  BigInt? epochSeq,
  int entryCount = 1024,
  int rootByte = 0xcc,
  int profileByte = 0xdd,
}) {
  final buf = Uint8List(65);
  buf.setAll(0, [0x44, 0x43, 0x41, 0x4e]); // DCAN
  buf[4] = version;
  _writeBigUintBE(buf, 5, 8, epochSeq ?? BigInt.from(9));
  _writeBigUintBE(buf, 13, 4, BigInt.from(entryCount));
  buf.fillRange(17, 49, rootByte);
  buf.fillRange(49, 65, profileByte);
  return buf;
}

Uint8List _wrapClassCAnydata(Uint8List body) {
  final pushed = Uint8List(8 + body.length);
  pushed.setAll(0, [0x6f, 0x6d, 0x6e, 0x69, 0x00, 0x00, 0x00, 0xc8]);
  pushed.setAll(8, body);
  final header = pushed.length <= 75
      ? [0x6a, pushed.length]
      : [0x6a, 0x4c, pushed.length];
  final script = Uint8List(header.length + pushed.length);
  script.setAll(0, header);
  script.setAll(header.length, pushed);
  return script;
}

void main() {
  group('verifyL1AnchorHex', () {
    test('decodes valid MCPP1 including full u64 upper-bit values', () {
      final highBitEpoch = (BigInt.one << 63) + BigInt.from(7);
      final raw = _buildMcpp1(epoch: highBitEpoch);
      final res = verifyL1AnchorHex('0x${_toHex(raw)}');
      expect(res.kind, L1AnchorKind.mcpp1);
      expect(res.version, 1);
      expect(res.unwrappedClassC, isFalse);
      expect(res.epoch, highBitEpoch);
      expect(res.protocolFeeBps, 0);
      expect(res.accountCount, 128);
    });

    test('unwraps exact 83-byte MCPR1 Class C OP_RETURN and enforces expiry/solvency', () {
      final script = _wrapClassCAnydata(_buildMcpr1());
      expect(script.length, 83);
      final res = verifyL1AnchorHex(
        _toHex(script),
        requireClassC: true,
        nowUnix: BigInt.from(1799999999),
      );
      expect(res.kind, L1AnchorKind.mcpr1);
      expect(res.unwrappedClassC, isTrue);
      expect(res.propertyId, 31);
      expect(res.reserveSurplusAtomic, BigInt.from(50000000));

      expect(
        () => verifyL1AnchorHex(
          _toHex(_buildMcpr1()),
          nowUnix: BigInt.from(1800000001),
        ),
        throwsA(isA<L1AnchorException>()),
      );
      expect(
        () => verifyL1AnchorHex(
          _toHex(_buildMcpr1(
            l1Circulating: BigInt.from(500),
            offchainReserves: BigInt.from(499),
          )),
        ),
        throwsA(isA<L1AnchorException>()),
      );
    });

    test('unwraps 75-byte DCAN Class C OP_RETURN and enforces bounds', () {
      final script = _wrapClassCAnydata(_buildDcan());
      expect(script.length, 75);
      final res = verifyL1AnchorHex(_toHex(script));
      expect(res.kind, L1AnchorKind.dcan);
      expect(res.unwrappedClassC, isTrue);
      expect(res.entryCount, 1024);

      expect(
        () => verifyL1AnchorHex(_toHex(_buildDcan(entryCount: 50001))),
        throwsA(isA<L1AnchorException>()),
      );
      expect(
        () => verifyL1AnchorHex(_toHex(_buildDcan(profileByte: 0))),
        throwsA(isA<L1AnchorException>()),
      );
    });

    test('fails closed on zero-tollman violation, non-minimal push, NUL byte, and unknown magic', () {
      expect(
        () => verifyL1AnchorHex(_toHex(_buildMcpp1(protocolFeeBps: 1))),
        throwsA(isA<L1AnchorException>()),
      );
      expect(
        () => verifyL1AnchorHex(_toHex(_buildMcpp1(
          vaultReserves: BigInt.from(100),
          insuranceFund: BigInt.from(101),
        ))),
        throwsA(isA<L1AnchorException>()),
      );
      final nonMin = Uint8List.fromList([
        0x6a, 0x4c, 73, 0x6f, 0x6d, 0x6e, 0x69, 0, 0, 0, 0xc8,
        ..._buildDcan(),
      ]);
      expect(
        () => verifyL1AnchorHex(_toHex(nonMin), requireClassC: true),
        throwsA(isA<L1AnchorException>()),
      );
      expect(
        () => verifyL1AnchorHex('${_toHex(_buildDcan())}\x00'),
        throwsA(isA<L1AnchorException>()),
      );
      expect(
        () => verifyL1AnchorHex('deadbeef'),
        throwsA(isA<L1AnchorException>()),
      );
      // Malformed hex with +/- signs or internal whitespace must fail closed
      final dcanHex = _toHex(_buildDcan());
      for (final bad in [
        '-1${dcanHex.substring(2)}',
        '+1${dcanHex.substring(2)}',
        ' 1${dcanHex.substring(2)}',
        '${dcanHex.substring(0, 10)}-1${dcanHex.substring(12)}',
      ]) {
        expect(
          () => verifyL1AnchorHex(bad),
          throwsA(isA<L1AnchorException>()),
        );
      }
      // Negative nowUnix on MCPR1 must fail closed
      expect(
        () => verifyL1AnchorHex(_toHex(_buildMcpr1()), nowUnix: BigInt.from(-1)),
        throwsA(isA<L1AnchorException>()),
      );
    });
  });

  group('evaluatePerpsHaltStatus', () {
    test('detects 144-block stall and operator equivocation', () {
      final ok = evaluatePerpsHaltStatus(
        lastCheckpointHeight: 900000,
        currentTipHeight: 900143,
      );
      expect(ok.forceExitOpen, isFalse);
      expect(ok.blocksSinceCheckpoint, 143);

      final stalled = evaluatePerpsHaltStatus(
        lastCheckpointHeight: 900000,
        currentTipHeight: 900144,
      );
      expect(stalled.forceExitOpen, isTrue);
      expect(stalled.reasons, contains('checkpoint_stalled_144_blocks'));

      final equiv = evaluatePerpsHaltStatus(
        lastCheckpointHeight: 900000,
        currentTipHeight: 900001,
        equivocationDetected: true,
      );
      expect(equiv.forceExitOpen, isTrue);
      expect(equiv.reasons, contains('operator_equivocation'));
    });
  });
}
