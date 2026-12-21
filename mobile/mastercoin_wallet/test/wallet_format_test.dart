import 'package:flutter_test/flutter_test.dart';

import 'package:mastercoin_wallet/utils/wallet_format.dart';

void main() {
  group('detectAddressRail', () {
    test('msc-family prefixes route to Private PQ', () {
      expect(detectAddressRail('msc1qqqqqqqqqq'), AddressRail.privatePq);
      expect(detectAddressRail('tmsc1qqqqqqqqqq'), AddressRail.privatePq);
      expect(detectAddressRail('rmsc1qqqqqqqqqq'), AddressRail.privatePq);
      expect(detectAddressRail('msc1qqqqqqqqqq').railId, 'shielded_pq');
      expect(detectAddressRail('msc1qqqqqqqqqq').label, 'Private PQ');
    });

    test('qsb prefixes route to QSB', () {
      expect(detectAddressRail('qs1qqqqqqqqqq'), AddressRail.qsb);
      expect(detectAddressRail('qst1qqqqqqqqqq'), AddressRail.qsb);
      expect(detectAddressRail('qsbt1qqqqqqqqqq'), AddressRail.qsb);
      expect(detectAddressRail('qsbt1qqqqqqqqqq').railId, 'qsb_l1');
    });

    test('bech32 L1 prefixes route to L1', () {
      expect(detectAddressRail('bc1qqqqqqqqqq'), AddressRail.l1);
      expect(detectAddressRail('tb1qqqqqqqqqq'), AddressRail.l1);
      expect(detectAddressRail('bc1qqqqqqqqqq').railId, 'public_l1');
    });

    test('trims whitespace and is case-insensitive', () {
      expect(detectAddressRail('  MSC1QQQQ  '), AddressRail.privatePq);
      expect(detectAddressRail(' BC1QQQQ '), AddressRail.l1);
      expect(detectAddressRail('\tqst1qqqq\n'), AddressRail.qsb);
    });

    test('empty and unrecognised input is unknown', () {
      expect(detectAddressRail(''), AddressRail.unknown);
      expect(detectAddressRail('   '), AddressRail.unknown);
      expect(detectAddressRail('not-an-address'), AddressRail.unknown);
      expect(detectAddressRail('msc2qqqq'), AddressRail.unknown);
      expect(detectAddressRail('').isKnown, isFalse);
      expect(detectAddressRail('').railId, '');
    });
  });

  group('tryParseDecimalToAtomic / parseDecimalToAtomic', () {
    test('exact conversions', () {
      expect(tryParseDecimalToAtomic('0'), 0);
      expect(tryParseDecimalToAtomic('0.00000001'), 1);
      expect(tryParseDecimalToAtomic('1.25'), 125000000);
      expect(tryParseDecimalToAtomic('1'), 100000000);
      expect(tryParseDecimalToAtomic('0.5'), 50000000);
      expect(tryParseDecimalToAtomic('.5'), 50000000);
      expect(tryParseDecimalToAtomic(' 2.00000000 '), 200000000);
      expect(tryParseDecimalToAtomic('123.45678901'), 12345678901);
      expect(parseDecimalToAtomic('1.25'), 125000000);
    });

    test('rejects more than 8 decimal places', () {
      expect(tryParseDecimalToAtomic('0.000000001'), isNull);
      expect(tryParseDecimalToAtomic('1.123456789'), isNull);
    });

    test('rejects negative, signed, and malformed input', () {
      expect(tryParseDecimalToAtomic('-1'), isNull);
      expect(tryParseDecimalToAtomic('-0.5'), isNull);
      expect(tryParseDecimalToAtomic('+1'), isNull);
      expect(tryParseDecimalToAtomic(''), isNull);
      expect(tryParseDecimalToAtomic('   '), isNull);
      expect(tryParseDecimalToAtomic('abc'), isNull);
      expect(tryParseDecimalToAtomic('1.2.3'), isNull);
      expect(tryParseDecimalToAtomic('.'), isNull);
      expect(tryParseDecimalToAtomic('1,000'), isNull);
      expect(tryParseDecimalToAtomic('1e3'), isNull);
      expect(tryParseDecimalToAtomic('1 0'), isNull);
      expect(() => parseDecimalToAtomic('-1'),
          throwsA(isA<FormatException>()));
    });

    test('rejects overflow', () {
      expect(tryParseDecimalToAtomic('9223372036854775807'), isNull);
      expect(tryParseDecimalToAtomic('18446744073709551615'), isNull);
      expect(tryParseDecimalToAtomic('999999999999999999999999'), isNull);
      // Largest whole amount whose atomic value still fits int64.
      expect(tryParseDecimalToAtomic('92233720368.54775807'),
          9223372036854775807);
      expect(tryParseDecimalToAtomic('92233720368.54775808'), isNull);
    });
  });

  group('formatAtomicHuman / formatBalance', () {
    test('clean human formatting', () {
      expect(formatAtomicHuman(0), '0');
      expect(formatAtomicHuman(1), '0.00000001');
      expect(formatAtomicHuman(125000000), '1.25');
      expect(formatAtomicHuman(100000000), '1');
      expect(formatAtomicHuman(50000000), '0.5');
      expect(formatAtomicHuman(12345678901), '123.45678901');
      expect(formatBalance(125000000, 'MSC'), '1.25 MSC');
      expect(formatBalance(0, 'USDT'), '0 USDT');
    });

    test('round-trips through the parser', () {
      for (final v in [0, 1, 50000000, 125000000, 123456789, 9223372036854775807]) {
        expect(parseDecimalToAtomic(formatAtomicHuman(v)), v);
      }
    });
  });
}
