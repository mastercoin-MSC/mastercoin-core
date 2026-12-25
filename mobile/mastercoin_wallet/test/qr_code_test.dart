import 'package:flutter_test/flutter_test.dart';
import 'package:mastercoin_wallet/utils/qr_code.dart';

void main() {
  test('QrEncoder encodes compact Bitcoin addresses in Alphanumeric V3-M', () {
    final qr = QrEncoder.encode('tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx');
    expect(qr, isNotNull);
    expect(qr!.modeLabel, 'Alphanumeric');
    expect(qr.eccLabel, 'M');
    expect(qr.version, lessThanOrEqualTo(4));
    expect(qr.size, qr.version * 4 + 17);
  });

  test('QrEncoder encodes full 2,050-char Hybrid-PQ msc1 address in Alphanumeric mode', () {
    final fakePq = 'msc1${'q' * 2046}';
    final qr = QrEncoder.encode(fakePq);
    expect(qr, isNotNull);
    expect(qr!.modeLabel, 'Alphanumeric');
    expect(qr.eccLabel, 'L');
    expect(qr.version, inInclusiveRange(25, 32));
    expect(qr.modules.length, qr.size);
    expect(qr.modules.first.length, qr.size);

    final frames = QrEncoder.buildAnimatedFrames(fakePq);
    expect(frames.length, greaterThanOrEqualTo(6));
    for (final f in frames) {
      final fqr = QrEncoder.encode(f);
      expect(fqr, isNotNull);
      expect(fqr!.version, lessThanOrEqualTo(14));
    }
  });
}
