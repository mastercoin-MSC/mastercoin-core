import 'package:flutter_test/flutter_test.dart';
import 'package:mastercoin_wallet/ffi/mastercoin_ffi.dart';

void main() {
  late MastercoinFfi ffi;

  setUpAll(() {
    ffi = MastercoinFfi.open();
  });

  test('MCPM2 2-byte view-tag envelope seal, scan, Janus reject, and TxViewKey verify via FFI', () {
    // RFC 7748 Section 6.1 canonical X25519 keypairs for Bob and Carol
    const bobVsk =
        '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a';
    const bobVpk =
        '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a';
    const carolVsk =
        '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb';
    const carolVpk =
        'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f';

    // Canonical BabyBear 8x u32 little-endian digests (each limb < 2^31 - 2^27 + 1)
    const bobPkHashHex =
        '0b00000016000000210000002c00000037000000420000004d00000058000000';
    const saltHex =
        '0100000002000000030000000400000005000000060000000700000008000000';
    const wrongPkHashHex =
        '0900000009000000090000000900000009000000090000000900000009000000';

    final sealed = ffi.mcpm2Seal(
      recipientVpkHex: bobVpk,
      recipientPkHashHex: bobPkHashHex,
      asset: 1,
      amount: 42000000,
      saltHex: saltHex,
      network: 'signet',
    );
    expect(sealed['format'], 'MCPM2');
    expect(sealed['envelope_bytes'], 121);
    final envHex = sealed['envelope_hex'] as String;
    final cmHex = sealed['commitment_hex'] as String;
    final tvkHex = sealed['tvk_hex'] as String;
    expect(envHex.length, 242);
    expect(tvkHex.length, 192);

    // Bob scans -> matches view tag + Janus MAC
    final bobScan = ffi.mcpm2Scan(
      viewSkHex: bobVsk,
      recipientVpkHex: bobVpk,
      recipientPkHashHex: bobPkHashHex,
      commitmentHex: cmHex,
      envelopeHex: envHex,
    );
    expect(bobScan['matched'], isTrue);
    expect((bobScan['payment'] as Map<String, dynamic>)['amount'], 42000000);

    // Carol rejected at 2-byte view tag
    final carolScan = ffi.mcpm2Scan(
      viewSkHex: carolVsk,
      recipientVpkHex: carolVpk,
      recipientPkHashHex: bobPkHashHex,
      commitmentHex: cmHex,
      envelopeHex: envHex,
    );
    expect(carolScan['matched'], isFalse);

    // Janus replay (Bob's view_sk with Carol's vpk) rejected
    final janusScan = ffi.mcpm2Scan(
      viewSkHex: bobVsk,
      recipientVpkHex: carolVpk,
      recipientPkHashHex: bobPkHashHex,
      commitmentHex: cmHex,
      envelopeHex: envHex,
    );
    expect(janusScan['matched'], isFalse);

    // Wrong recipient pk_hash must not credit the envelope: the plaintext
    // does not open the commitment under a different pk_hash.
    final wrongPkHashScan = ffi.mcpm2Scan(
      viewSkHex: bobVsk,
      recipientVpkHex: bobVpk,
      recipientPkHashHex: wrongPkHashHex,
      commitmentHex: cmHex,
      envelopeHex: envHex,
    );
    expect(wrongPkHashScan['matched'], isFalse);

    // Auditor verifies per-tx TxViewKey without Bob's account view key
    final verified = ffi.mcpm2VerifyTvk(
      envelopeHex: envHex,
      tvkHex: tvkHex,
      commitmentHex: cmHex,
      recipientPkHashHex: bobPkHashHex,
    );
    expect(verified['verified'], isTrue);
    expect((verified['payment'] as Map<String, dynamic>)['amount'], 42000000);

    // Wrong recipient pk_hash fails commitment opening check
    expect(
      () => ffi.mcpm2VerifyTvk(
        envelopeHex: envHex,
        tvkHex: tvkHex,
        commitmentHex: cmHex,
        recipientPkHashHex: wrongPkHashHex,
      ),
      throwsA(isA<MastercoinFfiException>()),
    );
  });

  test('Batcher auto-split planner and .onion Tor fail-closed guard via FFI', () {
    final plan = ffi.batcherAutoSplitPlan(
      noteAmounts: const [100000000],
      targetReadyNotes: 3,
      minNoteAmount: 1000000,
    );
    expect(plan['should_split'], isTrue);
    expect(plan['user_fee_sats'], 0);
    expect(plan['split_outputs'], [50000000, 50000000]);

    // .onion without socks5_proxy must fail closed
    expect(
      () => ffi.batcherStatus(
        batcherAddr: 'mastercoinbatcher123456.onion:18900',
      ),
      throwsA(isA<MastercoinFfiException>()),
    );
  });
}
