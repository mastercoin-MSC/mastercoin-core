import 'package:flutter_test/flutter_test.dart';
import 'package:mastercoin_wallet/utils/msc_uri_parser.dart';

void main() {
  group('parseMastercoinUri', () {
    test('parses valid mainnet mastercoin URI with exact BigInt willets', () {
      const uri =
          'mastercoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?property=31&amount=123.45678901&label=Alice%20Shop&message=Invoice%2042';
      final parsed = parseMastercoinUri(
        uri,
        expectedNetwork: MastercoinUriNetwork.mainnet,
      );
      expect(parsed.scheme, 'mastercoin');
      expect(parsed.address, 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
      expect(parsed.inferredNetwork, 'mainnet');
      expect(parsed.propertyId, 31);
      expect(parsed.amountAtomic, BigInt.from(12345678901));
      expect(parsed.label, 'Alice Shop');
      expect(parsed.message, 'Invoice 42');
    });

    test('rejects duplicate query parameters (parameter pollution)', () {
      const uri =
          'mastercoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=1.0&amount=999.0';
      expect(() => parseMastercoinUri(uri), throwsFormatException);
    });

    test('rejects unknown req-* critical BIP-21 parameters', () {
      const uri =
          'bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.5&req-future=1';
      expect(() => parseMastercoinUri(uri), throwsFormatException);
    });

    test('rejects Exodus addresses on mainnet and testnet', () {
      expect(
        () => parseMastercoinUri('mastercoin:$kMainnetExodusAddress?property=1&amount=1'),
        throwsFormatException,
      );
      expect(
        () => parseMastercoinUri('mastercoin:$kTestnetExodusAddress?property=1&amount=1'),
        throwsFormatException,
      );
    });

    test('rejects cross-network mismatch, authority prefix, control chars, and bad decimals', () {
      // Mainnet wallet given testnet address
      expect(
        () => parseMastercoinUri(
          'mastercoin:tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx?property=1&amount=1',
          expectedNetwork: MastercoinUriNetwork.mainnet,
        ),
        throwsFormatException,
      );
      // Authority //
      expect(
        () => parseMastercoinUri('mastercoin://bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'),
        throwsFormatException,
      );
      // Control character
      expect(
        () => parseMastercoinUri('mastercoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?label=bad%0Aline'),
        throwsFormatException,
      );
      // > 8 decimal places
      expect(() => parseExactWillets('1.000000001'), throwsFormatException);
      // Scientific notation
      expect(() => parseExactWillets('1e5'), throwsFormatException);
      // Zero
      expect(() => parseExactWillets('0.00000000'), throwsFormatException);
    });
  });
}
