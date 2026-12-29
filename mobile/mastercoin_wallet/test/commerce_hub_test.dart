import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mastercoin_wallet/screens/checkout_screen.dart';
import 'package:mastercoin_wallet/screens/commerce_hub_screen.dart';
import 'package:mastercoin_wallet/screens/merchant_pos_screen.dart';
import 'package:mastercoin_wallet/screens/order_hub_screen.dart';
import 'package:mastercoin_wallet/utils/commerce_checkout.dart';
import 'package:mastercoin_wallet/utils/msc_uri_parser.dart';

// ---------------------------------------------------------------------------
// Test-only RFC 6979 deterministic secp256k1 ECDSA signer matching
// `rust/crates/mastercoin-tx/src/crypto.rs` (`SecretKey::sign_ecdsa_der`)
// byte-for-byte so tests verify genuine `CommercePaymentLink::to_uri()` vectors.
// ---------------------------------------------------------------------------

BigInt _tMod(BigInt a, BigInt m) {
  final r = a % m;
  return r.isNegative ? r + m : r;
}

({BigInt x, BigInt y})? _tPtDouble(({BigInt x, BigInt y})? pt) {
  if (pt == null || pt.y == BigInt.zero) return null;
  final p = kSecp256k1P;
  final lam =
      _tMod(BigInt.from(3) * pt.x * pt.x * (BigInt.two * pt.y).modInverse(p), p);
  final x3 = _tMod(lam * lam - BigInt.two * pt.x, p);
  final y3 = _tMod(lam * (pt.x - x3) - pt.y, p);
  return (x: x3, y: y3);
}

({BigInt x, BigInt y})? _tPtAdd(
  ({BigInt x, BigInt y})? a,
  ({BigInt x, BigInt y})? b,
) {
  if (a == null) return b;
  if (b == null) return a;
  final p = kSecp256k1P;
  if (a.x == b.x) return a.y == b.y ? _tPtDouble(a) : null;
  final lam = _tMod((b.y - a.y) * _tMod(b.x - a.x, p).modInverse(p), p);
  final x3 = _tMod(lam * lam - a.x - b.x, p);
  final y3 = _tMod(lam * (a.x - x3) - a.y, p);
  return (x: x3, y: y3);
}

({BigInt x, BigInt y}) _tPtMulG(BigInt k) {
  ({BigInt x, BigInt y})? acc;
  ({BigInt x, BigInt y})? cur = (x: kSecp256k1Gx, y: kSecp256k1Gy);
  var s = k;
  while (s > BigInt.zero) {
    if (s.isOdd) acc = _tPtAdd(acc, cur);
    cur = _tPtDouble(cur);
    s >>= 1;
  }
  return acc!;
}

Uint8List _tBigIntToBytes32(BigInt v) {
  final out = Uint8List(32);
  var cur = v;
  for (var i = 31; i >= 0; i--) {
    out[i] = (cur & BigInt.from(0xff)).toInt();
    cur >>= 8;
  }
  return out;
}

BigInt _tBytesToBigInt(List<int> bytes) {
  var acc = BigInt.zero;
  for (final b in bytes) {
    acc = (acc << 8) | BigInt.from(b & 0xff);
  }
  return acc;
}

Uint8List _tHmacSha256(Uint8List key, List<int> data) {
  const blockSize = 64;
  final k0 = Uint8List(blockSize);
  final effectiveKey = key.length > blockSize ? sha256Bytes(key) : key;
  k0.setRange(0, effectiveKey.length, effectiveKey);
  final ipad = Uint8List(blockSize);
  final opad = Uint8List(blockSize);
  for (var i = 0; i < blockSize; i++) {
    ipad[i] = k0[i] ^ 0x36;
    opad[i] = k0[i] ^ 0x5c;
  }
  final inner = sha256Bytes(<int>[...ipad, ...data]);
  return sha256Bytes(<int>[...opad, ...inner]);
}

Uint8List _tEncodeDerInt(Uint8List be32) {
  var start = 0;
  while (start < 31 && be32[start] == 0) {
    start++;
  }
  final slice = be32.sublist(start);
  final pad = (slice[0] & 0x80) != 0 ? 1 : 0;
  final out = Uint8List(2 + slice.length + pad);
  out[0] = 0x02;
  out[1] = slice.length + pad;
  if (pad == 1) out[2] = 0x00;
  out.setRange(2 + pad, out.length, slice);
  return out;
}

String _tEncodeDerSigHex(BigInt r, BigInt s) {
  final dr = _tEncodeDerInt(_tBigIntToBytes32(r));
  final ds = _tEncodeDerInt(_tBigIntToBytes32(s));
  final out = Uint8List(2 + dr.length + ds.length);
  out[0] = 0x30;
  out[1] = dr.length + ds.length;
  out.setRange(2, 2 + dr.length, dr);
  out.setRange(2 + dr.length, out.length, ds);
  return bytesToHex(out);
}

String pubkeyHexFromSecretKeyForTest(Uint8List skBytes) {
  final pt = _tPtMulG(_tBytesToBigInt(skBytes));
  final out = Uint8List(33);
  out[0] = pt.y.isOdd ? 0x03 : 0x02;
  out.setRange(1, 33, _tBigIntToBytes32(pt.x));
  return bytesToHex(out);
}

String signSecp256k1DerForTest(
  Uint8List skBytes,
  Uint8List msgHash32, {
  bool forceHighS = false,
}) {
  final d = _tBytesToBigInt(skBytes);
  final z = _tBytesToBigInt(msgHash32) % kSecp256k1N;
  final h1 = _tBigIntToBytes32(z);
  var v = Uint8List(32)..fillRange(0, 32, 0x01);
  var kMac = Uint8List(32);

  kMac = _tHmacSha256(kMac, <int>[...v, 0x00, ...skBytes, ...h1]);
  v = _tHmacSha256(kMac, v);
  kMac = _tHmacSha256(kMac, <int>[...v, 0x01, ...skBytes, ...h1]);
  v = _tHmacSha256(kMac, v);

  while (true) {
    v = _tHmacSha256(kMac, v);
    final k = _tBytesToBigInt(v);
    if (k > BigInt.zero && k < kSecp256k1N) {
      final rPt = _tPtMulG(k);
      final r = rPt.x % kSecp256k1N;
      if (r != BigInt.zero) {
        var s = _tMod(k.modInverse(kSecp256k1N) * (z + r * d), kSecp256k1N);
        if (s != BigInt.zero) {
          if (forceHighS) {
            if (s <= kSecp256k1HalfN) s = kSecp256k1N - s;
          } else if (s > kSecp256k1HalfN) {
            s = kSecp256k1N - s;
          }
          return _tEncodeDerSigHex(r, s);
        }
      }
    }
    kMac = _tHmacSha256(kMac, <int>[...v, 0x00]);
    v = _tHmacSha256(kMac, v);
  }
}

// Keys matching `rust/crates/mastercoin-escrow/tests/commerce_link_e2e.rs`.
final Uint8List _sellerSk = sha256Bytes(utf8.encode('merchant-seller-sk'));
final Uint8List _arbiterSk = sha256Bytes(utf8.encode('wot-trusted-arbiter-sk'));
final Uint8List _otherSk = sha256Bytes(utf8.encode('other-merchant-sk'));
final String _sellerPk = pubkeyHexFromSecretKeyForTest(_sellerSk);
final String _arbiterPk = pubkeyHexFromSecretKeyForTest(_arbiterSk);
final String _otherPk = pubkeyHexFromSecretKeyForTest(_otherSk);

// Structurally valid BIP-66 low-S DER signature (r=1, s=1) that is NOT a valid
// ECDSA signature for any of our commerce links — used for forgery tests.
const _structurallyValidBogusDerSig = '3006020101020101';

// Exact golden URIs emitted by `CommercePaymentLink::to_uri()` in
// `rust/crates/mastercoin-escrow/tests/commerce_link_e2e.rs` (also pinned in
// `web/mastercoin-extension/test/freebay_checkout_test.mjs`).
const _rustGoldenPayUri =
    'mastercoin://pay?pk=032a05b8843a73607bb3000d298d7195c582a0b3def8c24b0375d9826c0a15e62f'
    '&asset=sUSDT&amt=250000000&net=mainnet&rails=btc-ln,arb-usdc,xmr'
    '&exp=1800000000'
    '&onion=mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm.onion:18900'
    '&memo=58ddaeffdb26c68d265e47dd07e2b6e34d2d208c813d05f152a796e772387252'
    '&sig=304402203cf773e637051ad1a430297282b8d00fe0f3b0130826a954060447badf582afa02201475e4c443fe51fe84f23d77b2836252469c4b41bc60ba7d295f2a95d2670113'
    '&cs=aa1bf34a';

const _rustGoldenEscrowUri =
    'mastercoin://escrow?pk=032a05b8843a73607bb3000d298d7195c582a0b3def8c24b0375d9826c0a15e62f'
    '&asset=MSC&amt=1000000000&net=mainnet&rails=btc-ln,xmr,msc-shielded'
    '&exp=1800000000'
    '&onion=mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm.onion:18900'
    '&arb=0312e36d0f2edf32ea59031ebe1ce683d88116dfc0523ec21420fd1dc2a7c3a2bc'
    '&to=144&fee=100'
    '&sig=30440220671184d351c1d0a456ef6e2eecb6447bfabc1d29847771bd3f9be1e2be5ab2d302204564c71538a20c1fcd8884bfb4d9bfeea22f9c0f64ec8bb552d980910c664a56'
    '&cs=f94c323d';

// Valid Bech32 / Base58 payout addresses for POS & split payout tests.
const _addrMain1 = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const _addrMain2 = 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq';
const _addrMain3 = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa';
const _addrMain4 = '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy';
const _addrSignet = 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx';

final _onion = '${'m' * 56}.onion:18900';
final _memoHash = sha256Hex(utf8.encode('order-#42-hardware-wallet'));

const int _nowUnix = 1799000000;
const int _expUnix = 1800000000;

CommerceLink _signLink(CommerceLink unsigned, Uint8List sk) {
  final digest = commerceLinkSigningDigest(unsigned);
  final sigHex = signSecp256k1DerForTest(sk, digest);
  return CommerceLink(
    kind: unsigned.kind,
    sellerPubkeyHex: unsigned.sellerPubkeyHex,
    asset: unsigned.asset,
    amountAtomic: unsigned.amountAtomic,
    network: unsigned.network,
    acceptedRails: unsigned.acceptedRails,
    expiresAtUnix: unsigned.expiresAtUnix,
    privateOnion: unsigned.privateOnion,
    memoHashHex: unsigned.memoHashHex,
    escrowTerms: unsigned.escrowTerms,
    signatureHex: sigHex,
  );
}

CommerceLink _payLink({
  PayAsset asset = PayAsset.susdt,
  BigInt? amount,
  CommerceNetwork network = CommerceNetwork.mainnet,
  List<String> rails = const ['btc-ln', 'msc-shielded'],
  int exp = _expUnix,
  String? onion,
  String? memoHashHex,
}) {
  final unsigned = CommerceLink(
    kind: CommerceLinkKind.pay,
    sellerPubkeyHex: _sellerPk,
    asset: asset,
    amountAtomic: amount ?? BigInt.from(250000000),
    network: network,
    acceptedRails: rails,
    expiresAtUnix: exp,
    privateOnion: onion,
    memoHashHex: memoHashHex,
    signatureHex: '',
  );
  return _signLink(unsigned, _sellerSk);
}

CommerceLink _escrowLink({
  PayAsset asset = PayAsset.susdt,
  BigInt? amount,
  List<String> rails = const ['btc-ln', 'msc-shielded'],
  int feeBps = 250,
  int timeoutBlocks = 1008,
  int exp = _expUnix,
  String? onion,
  String? memoHashHex,
}) {
  final unsigned = CommerceLink(
    kind: CommerceLinkKind.escrow,
    sellerPubkeyHex: _sellerPk,
    asset: asset,
    amountAtomic: amount ?? BigInt.from(250000000),
    network: CommerceNetwork.mainnet,
    acceptedRails: rails,
    expiresAtUnix: exp,
    privateOnion: onion,
    memoHashHex: memoHashHex,
    escrowTerms: AdvertisedEscrowTerms(
      arbiterPubkeyHex: _arbiterPk,
      timeoutBlocks: timeoutBlocks,
      arbiterFeeBps: feeBps,
    ),
    signatureHex: '',
  );
  return _signLink(unsigned, _sellerSk);
}

String _withValidCs(String bodyWithoutCs) =>
    '$bodyWithoutCs&cs=${commerceLinkChecksumHex(bodyWithoutCs)}';

void main() {
  group('pure-Dart SHA-256 & commerce link checksum', () {
    test('matches NIST FIPS 180-4 SHA-256 test vectors', () {
      expect(
        sha256Hex(const []),
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      );
      expect(
        sha256Hex(utf8.encode('abc')),
        'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
      );
      expect(
        sha256Hex(
          utf8.encode(
              'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
        ),
        '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
      );
    });

    test('commerceLinkChecksumHex matches domain-separated SHA256[0..4]', () {
      final sample = 'mastercoin://pay?pk=$_sellerPk&asset=sUSDT&amt=1';
      final expected = sha256Hex(
        utf8.encode('Mastercoin:CommerceLinkCS:v1\x00$sample'),
      ).substring(0, 8);
      expect(commerceLinkChecksumHex(sample), expected);
    });
  });

  group('pure-Dart secp256k1 ECDSA verification & Rust golden URI parity', () {
    test('verifies exact Rust-signed golden pay & escrow URIs by default', () {
      // 1. Verify Dart test signer reproduces exact Rust golden URIs byte-for-byte
      final localPay = _payLink(
        asset: PayAsset.susdt,
        amount: BigInt.from(250000000),
        rails: const ['btc-ln', 'arb-usdc', 'xmr'],
        onion: _onion,
        memoHashHex: _memoHash,
      );
      expect(buildCommerceLink(localPay), _rustGoldenPayUri);

      final localEscrow = _escrowLink(
        asset: PayAsset.msc,
        amount: BigInt.from(1000000000),
        rails: const ['btc-ln', 'xmr', 'msc-shielded'],
        onion: _onion,
        timeoutBlocks: 144,
        feeBps: 100,
      );
      expect(buildCommerceLink(localEscrow), _rustGoldenEscrowUri);

      // 2. parseCommerceLink verifies real secp256k1 ECDSA by default (no callback)
      final parsedPay = parseCommerceLink(_rustGoldenPayUri, nowUnix: _nowUnix);
      expect(parsedPay.kind, CommerceLinkKind.pay);
      expect(parsedPay.sellerPubkeyHex, _sellerPk);
      expect(parsedPay.asset, PayAsset.susdt);
      expect(parsedPay.amountAtomic, BigInt.from(250000000));
      expect(parsedPay.network, CommerceNetwork.mainnet);
      expect(parsedPay.acceptedRails, const ['btc-ln', 'arb-usdc', 'xmr']);
      expect(parsedPay.privateOnion, _onion);
      expect(parsedPay.memoHashHex, _memoHash);
      expect(buildCommerceLink(parsedPay), _rustGoldenPayUri);

      final parsedEscrow =
          parseCommerceLink(_rustGoldenEscrowUri, nowUnix: _nowUnix);
      expect(parsedEscrow.kind, CommerceLinkKind.escrow);
      expect(parsedEscrow.sellerPubkeyHex, _sellerPk);
      expect(parsedEscrow.asset, PayAsset.msc);
      expect(parsedEscrow.amountAtomic, BigInt.from(1000000000));
      expect(parsedEscrow.escrowTerms?.arbiterPubkeyHex, _arbiterPk);
      expect(parsedEscrow.escrowTerms?.timeoutBlocks, 144);
      expect(parsedEscrow.escrowTerms?.arbiterFeeBps, 100);
      expect(buildCommerceLink(parsedEscrow), _rustGoldenEscrowUri);
    });

    test('verifySecp256k1DerSignature validates 02/03 keys and rejects invalid/high-S/wrong-key sigs',
        () {
      // Test both 02 (even y) and 03 (odd y) compressed public keys.
      final skEven = Uint8List(32)..[31] = 1; // G has 02 prefix
      final pkEven = pubkeyHexFromSecretKeyForTest(skEven);
      expect(pkEven.startsWith('02'), isTrue);
      expect(_sellerPk.startsWith('03'), isTrue);

      final digest = sha256Bytes(utf8.encode('Mastercoin:TestDigest:v1'));
      final sigEven = signSecp256k1DerForTest(skEven, digest);
      final sigOdd = signSecp256k1DerForTest(_sellerSk, digest);
      final sigHighS =
          signSecp256k1DerForTest(_sellerSk, digest, forceHighS: true);

      expect(verifySecp256k1DerSignature(pkEven, digest, sigEven), isTrue);
      expect(verifySecp256k1DerSignature(_sellerPk, digest, sigOdd), isTrue);

      // Wrong key, wrong digest, high-S, bogus DER, off-curve key, wrong digest len -> false
      expect(verifySecp256k1DerSignature(_otherPk, digest, sigOdd), isFalse);
      final alteredDigest = Uint8List.fromList(digest)..[0] ^= 0x01;
      expect(
          verifySecp256k1DerSignature(_sellerPk, alteredDigest, sigOdd), isFalse);
      expect(verifySecp256k1DerSignature(_sellerPk, digest, sigHighS), isFalse);
      expect(
        verifySecp256k1DerSignature(
            _sellerPk, digest, _structurallyValidBogusDerSig),
        isFalse,
      );
      expect(
          verifySecp256k1DerSignature('02${'0' * 64}', digest, sigOdd), isFalse);
      expect(
          verifySecp256k1DerSignature(_sellerPk, Uint8List(31), sigOdd), isFalse);
    });

    test('Grok attack regression: rejects forged amt/pk/escrow terms with valid DER sig and recomputed valid cs',
        () {
      // Attack 1: Alter amt on a real signed pay link, attach structurally valid
      // BIP-66 low-S DER sig, and recompute valid 4-byte &cs=.
      final forgedAmtWithBogusDer = _withValidCs(
        'mastercoin://pay?pk=$_sellerPk&asset=sUSDT&amt=999000000'
        '&net=mainnet&rails=btc-ln,msc-shielded&exp=$_expUnix'
        '&sig=$_structurallyValidBogusDerSig',
      );
      expect(
        () => parseCommerceLink(forgedAmtWithBogusDer, nowUnix: _nowUnix),
        throwsA(
          isA<FormatException>().having(
            (e) => e.message.toLowerCase(),
            'message',
            contains('signature'),
          ),
        ),
      );

      // Attack 2: Reuse a real seller signature from 250_000_000 on an altered
      // amt=999_000_000 link with freshly recomputed valid cs.
      final genuinePay = _payLink(amount: BigInt.from(250000000));
      final forgedAmtReusedSig = buildCommerceLink(CommerceLink(
        kind: genuinePay.kind,
        sellerPubkeyHex: genuinePay.sellerPubkeyHex,
        asset: genuinePay.asset,
        amountAtomic: BigInt.from(999000000),
        network: genuinePay.network,
        acceptedRails: genuinePay.acceptedRails,
        expiresAtUnix: genuinePay.expiresAtUnix,
        signatureHex: genuinePay.signatureHex,
      ));
      expect(
        () => parseCommerceLink(forgedAmtReusedSig, nowUnix: _nowUnix),
        throwsA(
          isA<FormatException>().having(
            (e) => e.message.toLowerCase(),
            'message',
            contains('signature'),
          ),
        ),
      );

      // Attack 3: Swap pk to another valid pubkey while keeping sig and recomputing cs.
      final forgedPk = buildCommerceLink(CommerceLink(
        kind: genuinePay.kind,
        sellerPubkeyHex: _otherPk,
        asset: genuinePay.asset,
        amountAtomic: genuinePay.amountAtomic,
        network: genuinePay.network,
        acceptedRails: genuinePay.acceptedRails,
        expiresAtUnix: genuinePay.expiresAtUnix,
        signatureHex: genuinePay.signatureHex,
      ));
      expect(
        () => parseCommerceLink(forgedPk, nowUnix: _nowUnix),
        throwsA(
          isA<FormatException>().having(
            (e) => e.message.toLowerCase(),
            'message',
            contains('signature'),
          ),
        ),
      );

      // Attack 4: Alter escrow terms (fee/timeout) with valid DER sig & recomputed cs.
      final genuineEscrow = _escrowLink(feeBps: 100, timeoutBlocks: 144);
      final forgedEscrowFee = buildCommerceLink(CommerceLink(
        kind: genuineEscrow.kind,
        sellerPubkeyHex: genuineEscrow.sellerPubkeyHex,
        asset: genuineEscrow.asset,
        amountAtomic: genuineEscrow.amountAtomic,
        network: genuineEscrow.network,
        acceptedRails: genuineEscrow.acceptedRails,
        expiresAtUnix: genuineEscrow.expiresAtUnix,
        escrowTerms: AdvertisedEscrowTerms(
          arbiterPubkeyHex: _arbiterPk,
          timeoutBlocks: 144,
          arbiterFeeBps: 1000, // tampered from 100 -> 1000 bps
        ),
        signatureHex: genuineEscrow.signatureHex,
      ));
      expect(
        () => parseCommerceLink(forgedEscrowFee, nowUnix: _nowUnix),
        throwsA(
          isA<FormatException>().having(
            (e) => e.message.toLowerCase(),
            'message',
            contains('signature'),
          ),
        ),
      );
    });
  });

  group('canonical commerce_link.rs wire-format parity (B3)', () {
    test('builds canonical pay link in exact Rust param order and round-trips',
        () {
      final link = _payLink(onion: _onion, memoHashHex: _memoHash);
      final uri = buildCommerceLink(link);
      final expectedBody =
          'mastercoin://pay?pk=$_sellerPk&asset=sUSDT&amt=250000000'
          '&net=mainnet&rails=btc-ln,msc-shielded&exp=$_expUnix'
          '&onion=$_onion&memo=$_memoHash&sig=${link.signatureHex}';
      expect(uri, _withValidCs(expectedBody));

      final parsed = parseCommerceLink(uri, nowUnix: _nowUnix);
      expect(parsed, link);
      expect(buildCommerceLink(parsed), uri);
    });

    test('builds canonical escrow link with arb, to, fee and round-trips', () {
      final link = _escrowLink(asset: PayAsset.msc, feeBps: 100, timeoutBlocks: 144);
      final uri = buildCommerceLink(link);
      final expectedBody =
          'mastercoin://escrow?pk=$_sellerPk&asset=MSC&amt=250000000'
          '&net=mainnet&rails=btc-ln,msc-shielded&exp=$_expUnix'
          '&arb=$_arbiterPk&to=144&fee=100&sig=${link.signatureHex}';
      expect(uri, _withValidCs(expectedBody));

      final parsed = parseCommerceLink(uri, nowUnix: _nowUnix);
      expect(parsed, link);
      expect(parsed.escrowTerms?.arbiterFeeBps, 100);
      expect(parsed.escrowTerms?.timeoutBlocks, 144);
    });

    test('signing digest is deterministic and domain-separated by kind', () {
      final dPay = commerceLinkSigningDigest(_payLink());
      final dEscrow = commerceLinkSigningDigest(_escrowLink());
      expect(dPay.length, 32);
      expect(dEscrow.length, 32);
      expect(bytesToHex(dPay), isNot(equals(bytesToHex(dEscrow))));
      expect(bytesToHex(dPay), bytesToHex(commerceLinkSigningDigest(_payLink())));
    });

    test('verifySignature override hook still enforces fail-closed verification',
        () {
      final link = _payLink();
      final uri = buildCommerceLink(link);
      expect(
        parseCommerceLink(
          uri,
          nowUnix: _nowUnix,
          verifySignature: (pk, digest, sig) =>
              verifySecp256k1DerSignature(pk, digest, sig),
        ),
        link,
      );
      expect(
        () => parseCommerceLink(
          uri,
          nowUnix: _nowUnix,
          verifySignature: (_, __, ___) => false,
        ),
        throwsFormatException,
      );
    });

    test('rejects expired links when nowUnix > exp (accepts nowUnix == exp)', () {
      final link = _payLink(exp: _expUnix);
      final uri = buildCommerceLink(link);
      expect(parseCommerceLink(uri, nowUnix: _expUnix), link);
      expect(
        () => parseCommerceLink(uri, nowUnix: _expUnix + 1),
        throwsFormatException,
      );
      expect(tryParseCommerceLink(uri, nowUnix: _expUnix + 1), isNull);
    });

    test('rejects tampered checksum and non-canonical / adversarial URIs', () {
      final validUri = buildCommerceLink(_payLink());
      // Flip one char in amt without updating cs
      expect(
        () => parseCommerceLink(
          validUri.replaceFirst('amt=250000000', 'amt=250000001'),
          nowUnix: _nowUnix,
        ),
        throwsFormatException,
      );

      final sampleSig = _payLink().signatureHex;
      final badBodies = <String, String>{
        'empty': '',
        'uppercase scheme':
            'Mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&sig=$sampleSig',
        'wrong scheme':
            'bitcoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&sig=$sampleSig',
        'unknown host':
            'mastercoin://shop?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&sig=$sampleSig',
        'wrong asset case SUSDT':
            'mastercoin://pay?pk=$_sellerPk&asset=SUSDT&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&sig=$sampleSig',
        'lowercase asset btc':
            'mastercoin://pay?pk=$_sellerPk&asset=btc&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&sig=$sampleSig',
        'duplicate param':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&amt=6&net=mainnet&rails=btc-ln&exp=$_expUnix&sig=$sampleSig',
        'out-of-order params':
            'mastercoin://pay?asset=BTC&pk=$_sellerPk&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&sig=$sampleSig',
        'unknown param':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&extra=1&sig=$sampleSig',
        'empty memo=':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&memo=&sig=$sampleSig',
        'short memo':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&memo=deadbeef&sig=$sampleSig',
        'leading-zero amt':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=007&net=mainnet&rails=btc-ln&exp=$_expUnix&sig=$sampleSig',
        'zero amt':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=0&net=mainnet&rails=btc-ln&exp=$_expUnix&sig=$sampleSig',
        'i64 overflow amt':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=9223372036854775808&net=mainnet&rails=btc-ln&exp=$_expUnix&sig=$sampleSig',
        'bad network':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=testnet3&rails=btc-ln&exp=$_expUnix&sig=$sampleSig',
        'exp above 2100 cap':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=4102444801&sig=$sampleSig',
        'zero exp':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=0&sig=$sampleSig',
        'empty rail segment':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln,&exp=$_expUnix&sig=$sampleSig',
        'duplicate rails':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln,btc-ln&exp=$_expUnix&sig=$sampleSig',
        'clearnet onion':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&onion=93.184.216.34:18900&sig=$sampleSig',
        'onion port 0':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&onion=${'a' * 56}.onion:0&sig=$sampleSig',
        'onion port 65536':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&onion=${'a' * 56}.onion:65536&sig=$sampleSig',
        'pay with escrow params':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&arb=$_arbiterPk&to=144&fee=50&sig=$sampleSig',
        'escrow missing fee (no silent default)':
            'mastercoin://escrow?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&arb=$_arbiterPk&to=144&sig=$sampleSig',
        'escrow self-arbitration':
            'mastercoin://escrow?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&arb=$_sellerPk&to=144&fee=50&sig=$sampleSig',
        'escrow timeout too short':
            'mastercoin://escrow?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&arb=$_arbiterPk&to=5&fee=50&sig=$sampleSig',
        'escrow timeout too long':
            'mastercoin://escrow?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&arb=$_arbiterPk&to=100801&fee=50&sig=$sampleSig',
        'escrow fee > 1000 bps (10% cap)':
            'mastercoin://escrow?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&arb=$_arbiterPk&to=144&fee=1001&sig=$sampleSig',
        'invalid pubkey prefix 04':
            'mastercoin://pay?pk=04${'1' * 64}&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&sig=$sampleSig',
        'off-curve compressed pubkey':
            'mastercoin://pay?pk=02${'0' * 64}&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&sig=$sampleSig',
        'non-DER sig':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&sig=deadbeefcafe1234',
        'high-S DER sig':
            'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&sig=3027020101022200fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140',
      };

      badBodies.forEach((name, body) {
        final uri = body.isEmpty ? '' : _withValidCs(body);
        expect(
          () => parseCommerceLink(uri, nowUnix: _nowUnix),
          throwsFormatException,
          reason: 'Expected $name to be rejected',
        );
      });

      // Missing trailing &cs=
      expect(
        () => parseCommerceLink(
          'mastercoin://pay?pk=$_sellerPk&asset=BTC&amt=5&net=mainnet&rails=btc-ln&exp=$_expUnix&sig=$sampleSig',
          nowUnix: _nowUnix,
        ),
        throwsFormatException,
      );
      // Whitespace
      expect(
        () => parseCommerceLink(' $validUri', nowUnix: _nowUnix),
        throwsFormatException,
      );
    });

    test('validateRecipientAddress enforces Bech32/Base58, network & Exodus', () {
      expect(
        validateRecipientAddress(_addrMain1, network: CommerceNetwork.mainnet),
        _addrMain1,
      );
      expect(
        validateRecipientAddress(_addrMain3, network: CommerceNetwork.mainnet),
        _addrMain3,
      );
      expect(
        validateRecipientAddress(_addrSignet, network: CommerceNetwork.signet),
        _addrSignet,
      );
      // Reject mainnet & testnet Exodus addresses
      expect(
        () => validateRecipientAddress(kMainnetExodusAddress),
        throwsFormatException,
      );
      expect(
        () => validateRecipientAddress(kTestnetExodusAddress),
        throwsFormatException,
      );
      // Reject network mismatch
      expect(
        () => validateRecipientAddress(_addrSignet,
            network: CommerceNetwork.mainnet),
        throwsFormatException,
      );
      // Reject mixed case Bech32 & garbage
      expect(
        () => validateRecipientAddress(
            'Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'),
        throwsFormatException,
      );
      expect(
        () => validateRecipientAddress('not-a-bitcoin-address'),
        throwsFormatException,
      );
    });
  });

  group('fee caps, overflow, protection semantics & cross-asset quotes (B4, B5)',
      () {
    test('asset-aware high-ticket threshold never treats 100 BTC as low-ticket',
        () {
      const established =
          MerchantTrustInput(wotVouches: 10, verifiedReceipts: 100);

      // 100 BTC = 10_000_000_000 sats -> MUST be high-ticket
      final hundredBtc = evaluateTrustStrip(
        established,
        amountAtomic: BigInt.from(100) * BigInt.from(100000000),
        asset: PayAsset.btc,
      );
      expect(hundredBtc.isHighTicket, isTrue);
      expect(hundredBtc.buyerProtectionRecommended, isTrue);

      // Exact boundary 0.01 BTC (1_000_000 sats) -> high-ticket; 999_999 sats -> low-ticket
      expect(
        evaluateTrustStrip(established,
                amountAtomic: BigInt.from(1000000), asset: PayAsset.btc)
            .isHighTicket,
        isTrue,
      );
      expect(
        evaluateTrustStrip(established,
                amountAtomic: BigInt.from(999999), asset: PayAsset.btc)
            .isHighTicket,
        isFalse,
      );

      // MSC threshold: 100 MSC
      expect(
        evaluateTrustStrip(established,
                amountAtomic: BigInt.from(100) * BigInt.from(100000000),
                asset: PayAsset.msc)
            .isHighTicket,
        isTrue,
      );
      expect(
        evaluateTrustStrip(established,
                amountAtomic: BigInt.from(99) * BigInt.from(100000000),
                asset: PayAsset.msc)
            .isHighTicket,
        isFalse,
      );

      // sUSDT threshold: 1000 sUSDT
      expect(
        evaluateTrustStrip(established,
                amountAtomic: BigInt.from(1000) * BigInt.from(100000000),
                asset: PayAsset.susdt)
            .isHighTicket,
        isTrue,
      );
      expect(
        evaluateTrustStrip(established,
                amountAtomic: BigInt.from(999) * BigInt.from(100000000),
                asset: PayAsset.susdt)
            .isHighTicket,
        isFalse,
      );
    });

    test('enforces 10% (1000 bps) fee cap and rejects i64::MAX overflow', () {
      expect(
        () => buyerProtectionFeeAtomic(BigInt.from(1000), feeBps: 1001),
        throwsArgumentError,
      );
      expect(
        buyerProtectionFeeAtomic(BigInt.from(250000000), feeBps: 250),
        BigInt.from(6250000),
      );
      expect(formatBpsPercent(50), '0.5%');
      expect(formatBpsPercent(250), '2.5%');
      expect(formatBpsPercent(1000), '10%');
      expect(formatBpsPercent(125), '1.25%');

      // Overflow when amount + fee > i64::MAX
      final nearMaxEscrow = _escrowLink(amount: kMaxI64, feeBps: 100);
      expect(
        () => quoteCheckout(CheckoutDraft(
          link: nearMaxEscrow,
          payWith: PayAsset.susdt,
          buyerProtection: true,
        )),
        throwsRangeError,
      );
    });

    test('enforces strict direct-pay vs escrow protection semantics', () {
      // Direct-pay link cannot turn buyerProtection ON
      expect(
        () => quoteCheckout(CheckoutDraft(
          link: _payLink(),
          payWith: PayAsset.susdt,
          buyerProtection: true,
        )),
        throwsArgumentError,
      );
      // Escrow link cannot strip buyerProtection OFF
      expect(
        () => quoteCheckout(CheckoutDraft(
          link: _escrowLink(feeBps: 250),
          payWith: PayAsset.susdt,
          buyerProtection: false,
        )),
        throwsArgumentError,
      );
      // Escrow link with protection ON uses exact advertised feeBps
      final q = quoteCheckout(CheckoutDraft(
        link: _escrowLink(feeBps: 250),
        payWith: PayAsset.susdt,
        buyerProtection: true,
      ));
      expect(q.protectionFeeBps, 250);
      expect(q.protectionFeeAtomic, BigInt.from(6250000));
      expect(q.totalAtomic, BigInt.from(256250000));
    });

    test('cross-asset payment requires explicit SwapRateQuote (no 1:1 conflation)',
        () {
      // Paying a 2.5 sUSDT invoice in BTC WITHOUT SwapRateQuote MUST throw
      expect(
        () => quoteCheckout(CheckoutDraft(
          link: _payLink(asset: PayAsset.susdt),
          payWith: PayAsset.btc,
        )),
        throwsArgumentError,
      );

      // With explicit SwapRateQuote: 100,000 sUSDT / BTC -> 2.5 sUSDT = 2,500 sats
      final quote = quoteCheckout(CheckoutDraft(
        link: _payLink(asset: PayAsset.susdt, amount: BigInt.from(250000000)),
        payWith: PayAsset.btc,
        swapQuote: SwapRateQuote(
          settlementAsset: PayAsset.susdt,
          payAsset: PayAsset.btc,
          numerator: BigInt.one,
          denominator: BigInt.from(100000),
        ),
      ));
      expect(quote.settlementTotalAtomic, BigInt.from(250000000));
      expect(quote.payTotalAtomic, BigInt.from(2500));
      expect(formatAtomicAmount(quote.payTotalAtomic, quote.payWith),
          '0.000025 BTC');
      expect(quote.gasBtcAtomic, BigInt.zero);
    });
  });

  group('Undo Window hold (B1 UndoHoldDirection)', () {
    final t0 = DateTime.utc(2026, 1, 1, 12);

    test('held funds are labelled pending and never spendable early', () {
      final hold = startUndoHold(
        direction: UndoHoldDirection.incoming,
        amountAtomic: BigInt.from(500),
        now: t0,
      );
      expect(hold.statusLabelAt(t0), 'Pending · Final in 45 min');
      expect(hold.isSpendableAt(t0), isFalse);
      expect(hold.isSpendableAt(t0.add(const Duration(minutes: 44))), isFalse);
    });

    test('hold finalizes at 45 minutes and refuses late undo', () {
      final hold = startUndoHold(
        direction: UndoHoldDirection.outgoing,
        amountAtomic: BigInt.from(500),
        now: t0,
      );
      final undone = hold.undo(t0.add(const Duration(minutes: 44)));
      expect(undone.state, UndoHoldState.undone);
      expect(
        () => hold.undo(t0.add(const Duration(minutes: 45))),
        throwsStateError,
      );
      final fin = hold.advance(t0.add(const Duration(minutes: 45)));
      expect(fin.state, UndoHoldState.finalized);
      expect(fin.isSpendableAt(t0.add(const Duration(minutes: 45))), isTrue);
    });

    test('PreviewUndoHoldTracker only acknowledges cancellation of queued non-expired holds',
        () {
      final tracker = PreviewUndoHoldTracker();
      final hold = startUndoHold(
        direction: UndoHoldDirection.outgoing,
        amountAtomic: BigInt.from(250000000),
        now: t0,
      );

      // Unqueued hold must NOT be acknowledged as undone.
      expect(tracker.cancelHold(hold, now: t0), isFalse);

      // Direct confirm without undoWindow does not enqueue a hold.
      tracker.recordDraft(
        CheckoutDraft(link: _payLink(), payWith: PayAsset.susdt),
        now: t0,
      );
      expect(tracker.pendingCount, 0);
      expect(tracker.cancelHold(hold, now: t0), isFalse);

      // Queued undo-window draft tracks & removes cleanly once.
      tracker.recordDraft(
        CheckoutDraft(
          link: _payLink(),
          payWith: PayAsset.susdt,
          undoWindow: true,
        ),
        now: t0,
      );
      expect(tracker.pendingCount, 1);

      // Mismatched amount is rejected.
      final wrongAmtHold = startUndoHold(
        direction: UndoHoldDirection.outgoing,
        amountAtomic: BigInt.from(999),
        now: t0,
      );
      expect(tracker.cancelHold(wrongAmtHold, now: t0), isFalse);
      expect(tracker.pendingCount, 1);

      // Matching hold within 45 min cancels once, then cannot be cancelled twice.
      expect(
        tracker.cancelHold(hold, now: t0.add(const Duration(minutes: 10))),
        isTrue,
      );
      expect(tracker.pendingCount, 0);
      expect(
        tracker.cancelHold(hold, now: t0.add(const Duration(minutes: 11))),
        isFalse,
      );

      // Expired hold (>= 45 min) is pruned and cannot be cancelled.
      tracker.recordDraft(
        CheckoutDraft(
          link: _payLink(),
          payWith: PayAsset.susdt,
          undoWindow: true,
        ),
        now: t0,
      );
      expect(
        tracker.cancelHold(hold, now: t0.add(const Duration(minutes: 45))),
        isFalse,
      );
      expect(tracker.pendingCount, 0);
    });
  });

  group('split payout conservation & hardening', () {
    test('dust never goes to a 0-bps leg and always sums to exact input', () {
      final payouts = splitPayout(
        BigInt.from(100),
        const [
          SplitLeg(recipient: _addrMain1, bps: 0),
          SplitLeg(recipient: _addrMain2, bps: 3333),
          SplitLeg(recipient: _addrMain3, bps: 3333),
          SplitLeg(recipient: _addrMain4, bps: 3334),
        ],
        network: CommerceNetwork.mainnet,
      );
      expect(payouts[0].amountAtomic, BigInt.zero); // 0-bps leg gets 0 dust!
      expect(payouts[1].amountAtomic, BigInt.from(34)); // first >0-bps leg gets dust
      expect(payouts[2].amountAtomic, BigInt.from(33));
      expect(payouts[3].amountAtomic, BigInt.from(33));
      expect(payouts.fold<BigInt>(BigInt.zero, (s, p) => s + p.amountAtomic),
          BigInt.from(100));
    });

    test('rejects mainnet/testnet Exodus addresses and duplicate chained recipients',
        () {
      expect(
        () => splitPayout(BigInt.from(100), const [
          SplitLeg(recipient: kMainnetExodusAddress, bps: 5000),
          SplitLeg(recipient: _addrMain1, bps: 5000),
        ]),
        throwsArgumentError,
      );
      expect(
        () => splitPayout(BigInt.from(100), const [
          SplitLeg(recipient: kTestnetExodusAddress, bps: 5000),
          SplitLeg(recipient: _addrSignet, bps: 5000),
        ]),
        throwsArgumentError,
      );
      // Duplicate recipient across primary & secondary chained split rejected
      expect(
        () => chainedSplitPayout(
          BigInt.from(1000),
          const [
            SplitLeg(recipient: _addrMain1, bps: 5000),
            SplitLeg(recipient: _addrMain2, bps: 5000),
          ],
          0,
          const [
            SplitLeg(recipient: _addrMain3, bps: 5000),
            SplitLeg(recipient: _addrMain2, bps: 5000), // collides with primary[1]
          ],
          network: CommerceNetwork.mainnet,
        ),
        throwsArgumentError,
      );
    });

    test('chained split flattens cleanly with unique recipients', () {
      final payouts = chainedSplitPayout(
        BigInt.from(1001),
        const [
          SplitLeg(recipient: _addrMain1, bps: 5000),
          SplitLeg(recipient: _addrMain2, bps: 5000),
        ],
        0,
        const [
          SplitLeg(recipient: _addrMain3, bps: 5000),
          SplitLeg(recipient: _addrMain4, bps: 5000),
        ],
        network: CommerceNetwork.mainnet,
      );
      expect(payouts.map((p) => p.recipient),
          [_addrMain3, _addrMain4, _addrMain2]);
      expect(payouts.fold<BigInt>(BigInt.zero, (s, p) => s + p.amountAtomic),
          BigInt.from(1001));
    });
  });

  group('CSV formula-injection neutralization (raw tab/CR/newline/pipe)', () {
    test('neutralizes formulas, pipes, leading tab/CR, and leading newlines',
        () {
      expect(sanitizeCsvCell('=2+5'), "'=2+5");
      expect(sanitizeCsvCell('+SUM(A1)'), "'+SUM(A1)");
      expect(sanitizeCsvCell('-2+5'), "'-2+5");
      expect(sanitizeCsvCell('@SUM(A1)'), "'@SUM(A1)");
      expect(sanitizeCsvCell('|cmd'), "'|cmd");
      expect(sanitizeCsvCell('  =2+5'), "'  =2+5");
      expect(sanitizeCsvCell('\tplain'), "' plain");
      expect(sanitizeCsvCell('\rplain'), "' plain");
      expect(sanitizeCsvCell('\n=2+5'), "' =2+5");
      expect(sanitizeCsvCell('\r\n+SUM(A1)'), "'  +SUM(A1)");
      expect(sanitizeCsvCell('a,b'), '"a,b"');
      expect(sanitizeCsvCell('say "hi"'), '"say ""hi"""');
      expect(sanitizeCsvCell('plain'), 'plain');
    });

    test('receipt JSON uses exact wire asset token sUSDT', () {
      final receipt = CommerceReceipt.fromOrder(CommerceOrder(
        id: 'ORD-1',
        title: 'Widget',
        merchant: _addrMain1,
        amountAtomic: BigInt.from(250000000),
        asset: PayAsset.susdt,
        status: OrderStatus.paid,
        createdAtUnix: _nowUnix,
      ));
      final decoded = jsonDecode(exportReceiptJson(receipt)) as Map;
      expect(decoded['asset'], 'sUSDT');
      expect(decoded['amount_atomic'], '250000000');
    });
  });

  group('CheckoutScreen safety, fee display & Undo Window lifecycle (B4, B5, B6)',
      () {
    testWidgets('shows dynamic escrow fee %, disables direct-pay fake promise, and blocks expired links',
        (tester) async {
      // 1. Escrow link with 2.5% (250 bps) fee displays 2.5%, NEVER hardcoded 0.5%
      await tester.pumpWidget(MaterialApp(
        home: Scaffold(
          body: CheckoutScreen(
            link: _escrowLink(feeBps: 250, timeoutBlocks: 1008),
            trustInput: const MerchantTrustInput(),
            now: () => DateTime.fromMillisecondsSinceEpoch(_nowUnix * 1000,
                isUtc: true),
          ),
        ),
      ));
      expect(find.text('Buyer Protection (2.5%)'), findsOneWidget);
      expect(find.textContaining('0.5%'), findsNothing);
      expect(find.text('2.5625 sUSDT'), findsOneWidget);

      // 2. Direct-pay link never promises 'auto-refund in 7 days'
      await tester.pumpWidget(MaterialApp(
        home: Scaffold(
          body: CheckoutScreen(
            link: _payLink(),
            trustInput: const MerchantTrustInput(),
            now: () => DateTime.fromMillisecondsSinceEpoch(_nowUnix * 1000,
                isUtc: true),
          ),
        ),
      ));
      expect(find.textContaining('auto-refund in 7 days'), findsNothing);
      expect(find.text('Direct-pay link (no escrow terms)'), findsOneWidget);

      // 3. Expired link shows banner and disables confirm button
      await tester.pumpWidget(MaterialApp(
        home: Scaffold(
          body: CheckoutScreen(
            link: _payLink(exp: _nowUnix - 10),
            trustInput: const MerchantTrustInput(),
            now: () => DateTime.fromMillisecondsSinceEpoch(_nowUnix * 1000,
                isUtc: true),
          ),
        ),
      ));
      expect(find.byKey(const Key('expired-link-banner')), findsOneWidget);
      await tester.scrollUntilVisible(
        find.byKey(const Key('confirm-checkout')),
        300,
      );
      final btn = tester
          .widget<FilledButton>(find.byKey(const Key('confirm-checkout')));
      expect(btn.onPressed, isNull);
    });

    testWidgets(
        'cross-asset CheckoutScreen disables unquoted assets and quotes with SwapRateQuote',
        (tester) async {
      await tester.pumpWidget(MaterialApp(
        home: Scaffold(
          body: CheckoutScreen(
            link: _payLink(
              asset: PayAsset.susdt,
              amount: BigInt.from(250000000),
            ),
            trustInput: const MerchantTrustInput(
              wotVouches: 3,
              verifiedReceipts: 10,
            ),
            swapQuotes: {
              PayAsset.btc: SwapRateQuote(
                settlementAsset: PayAsset.susdt,
                payAsset: PayAsset.btc,
                numerator: BigInt.one,
                denominator: BigInt.from(100000),
              ),
            },
            now: () => DateTime.fromMillisecondsSinceEpoch(_nowUnix * 1000,
                isUtc: true),
          ),
        ),
      ));

      // MSC has no swap quote -> chip is disabled
      final mscChip =
          tester.widget<ChoiceChip>(find.byKey(const Key('pay-with-MSC')));
      expect(mscChip.onSelected, isNull);

      // BTC has an explicit SwapRateQuote -> selecting it quotes 0.000025 BTC (NOT 2.5 BTC!)
      await tester.tap(find.byKey(const Key('pay-with-BTC')));
      await tester.pump();
      expect(find.text('0.000025 BTC'), findsOneWidget);
      expect(find.text('2.5 BTC'), findsNothing);
    });

    testWidgets(
        'prevents double-submit, requires controller onUndo ack, ticks timer to Final, and resets on didUpdateWidget',
        (tester) async {
      var currentTime =
          DateTime.fromMillisecondsSinceEpoch(_nowUnix * 1000, isUtc: true);
      var confirms = 0;
      var allowUndo = false;

      Widget buildApp(CommerceLink link) => MaterialApp(
            home: Scaffold(
              body: CheckoutScreen(
                link: link,
                trustInput: const MerchantTrustInput(
                    wotVouches: 3, verifiedReceipts: 10),
                now: () => currentTime,
                onConfirm: (_) => confirms++,
                onUndo: (_) => allowUndo,
              ),
            ),
          );

      await tester.pumpWidget(buildApp(_payLink()));
      await tester.scrollUntilVisible(
        find.byKey(const Key('undo-window-toggle')),
        200,
      );
      await tester.tap(find.byKey(const Key('undo-window-toggle')));
      await tester.pump();

      await tester.scrollUntilVisible(
        find.byKey(const Key('confirm-checkout')),
        200,
      );
      await tester.tap(find.byKey(const Key('confirm-checkout')));
      await tester.pump();
      expect(confirms, 1);

      // Confirm button is disabled once submitted (no double-submit)
      final confirmBtn = tester
          .widget<FilledButton>(find.byKey(const Key('confirm-checkout')));
      expect(confirmBtn.onPressed, isNull);
      expect(find.text('Pending · Final in 45 min'), findsOneWidget);

      // When controller declines undo (returns false), UI MUST NOT claim Undone
      await tester.ensureVisible(find.byKey(const Key('undo-hold-button')));
      await tester.tap(find.byKey(const Key('undo-hold-button')));
      await tester.pump();
      expect(find.text('Undone · Funds returned'), findsNothing);
      expect(find.textContaining('not confirmed by wallet controller'),
          findsOneWidget);

      // Advance clock past 45 min -> periodic timer advances hold to Final & removes Undo button
      currentTime = currentTime.add(const Duration(minutes: 45));
      await tester.pump(const Duration(seconds: 1));
      expect(find.text('Final'), findsOneWidget);
      expect(find.byKey(const Key('undo-hold-button')), findsNothing);

      // didUpdateWidget with a new link resets hold & re-enables Confirm
      await tester.pumpWidget(
        buildApp(_payLink(asset: PayAsset.btc, amount: BigInt.from(50000))),
      );
      await tester.pump();
      expect(find.byKey(const Key('undo-hold-status')), findsNothing);
      expect(find.text('0.0005 BTC'), findsWidgets);
      await tester.scrollUntilVisible(
        find.byKey(const Key('confirm-checkout')),
        200,
      );
      final resetBtn = tester
          .widget<FilledButton>(find.byKey(const Key('confirm-checkout')));
      expect(resetBtn.onPressed, isNotNull);

      // Now test controller-acknowledged undo
      await tester.ensureVisible(find.byKey(const Key('undo-window-toggle')));
      await tester.tap(find.byKey(const Key('undo-window-toggle')));
      await tester.pump();
      allowUndo = true;
      await tester.ensureVisible(find.byKey(const Key('confirm-checkout')));
      await tester.tap(find.byKey(const Key('confirm-checkout')));
      await tester.pump();
      await tester.ensureVisible(find.byKey(const Key('undo-hold-button')));
      await tester.tap(find.byKey(const Key('undo-hold-button')));
      await tester.pump();
      expect(find.text('Undone · Funds returned'), findsOneWidget);
    });
  });

  group('CommerceHubScreen, MerchantPosScreen & OrderHubScreen (B2, B7)', () {
    testWidgets(
        'CommerceHubScreen loads link from paste input and switches across all 3 tabs',
        (tester) async {
      final nowDt =
          DateTime.fromMillisecondsSinceEpoch(_nowUnix * 1000, isUtc: true);
      final uri = buildCommerceLink(_payLink());

      await tester.pumpWidget(MaterialApp(
        home: Scaffold(
          body: CommerceHubScreen(
            trustInput: const MerchantTrustInput(
                wotVouches: 3, verifiedReceipts: 10),
            orders: [
              CommerceOrder(
                id: 'ORD-1',
                title: 'Widget',
                merchant: _addrMain1,
                amountAtomic: BigInt.from(250000000),
                asset: PayAsset.susdt,
                status: OrderStatus.shipped,
                createdAtUnix: _nowUnix,
              ),
            ],
            reviews: const [
              StorefrontReview(
                authorId: 'alice-secret-id',
                rating: 5,
                text: 'Great',
                verifiedBuyer: true,
                inMyNetwork: true,
                createdAtUnix: 1,
              ),
            ],
            merchantAddress: _addrMain1,
            sellerPubkeyHex: _sellerPk,
            posSignDigest: (Uint8List digest) =>
                signSecp256k1DerForTest(_sellerSk, digest),
            now: () => nowDt,
          ),
        ),
      ));

      expect(find.byKey(const Key('commerce-hub-screen')), findsOneWidget);
      expect(find.byKey(const Key('commerce-link-loader')), findsOneWidget);

      // Paste canonical URI and verify checkout opens
      await tester.enterText(find.byKey(const Key('commerce-link-input')), uri);
      await tester.tap(find.byKey(const Key('commerce-link-load-btn')));
      await tester.pump();
      expect(find.byKey(const Key('checkout-screen')), findsOneWidget);

      // Switch to Orders tab
      await tester.tap(find.text('Orders'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('order-hub-screen')), findsOneWidget);

      // Switch to POS tab
      await tester.tap(find.text('POS'));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('merchant-pos-screen')), findsOneWidget);
      final posList = find
          .descendant(
            of: find.byKey(const Key('merchant-pos-screen')),
            matching: find.byType(Scrollable),
          )
          .first;
      await tester.scrollUntilVisible(
        find.byKey(const Key('pos-pay-link')),
        200,
        scrollable: posList,
      );
      expect(find.byKey(const Key('pos-pay-link')), findsOneWidget);
    });

    testWidgets(
        'CommerceHubScreen rejects forged link with altered amt, valid DER sig, and freshly recomputed cs',
        (tester) async {
      final nowDt =
          DateTime.fromMillisecondsSinceEpoch(_nowUnix * 1000, isUtc: true);
      final forgedUri = _withValidCs(
        'mastercoin://pay?pk=$_sellerPk&asset=sUSDT&amt=999000000'
        '&net=mainnet&rails=btc-ln,msc-shielded&exp=$_expUnix'
        '&sig=$_structurallyValidBogusDerSig',
      );

      await tester.pumpWidget(MaterialApp(
        home: Scaffold(
          body: CommerceHubScreen(
            trustInput: const MerchantTrustInput(),
            orders: const [],
            reviews: const [],
            merchantAddress: _addrMain1,
            now: () => nowDt,
          ),
        ),
      ));

      await tester.enterText(
          find.byKey(const Key('commerce-link-input')), forgedUri);
      await tester.tap(find.byKey(const Key('commerce-link-load-btn')));
      await tester.pump();

      expect(find.byKey(const Key('checkout-screen')), findsNothing);
      expect(find.byKey(const Key('commerce-link-error')), findsOneWidget);
      final errText = tester
          .widget<Text>(find.byKey(const Key('commerce-link-error')))
          .data!
          .toLowerCase();
      expect(errText, contains('signature'));

      // Pasting the genuine Rust-signed golden URI opens checkout cleanly.
      await tester.enterText(
          find.byKey(const Key('commerce-link-input')), _rustGoldenPayUri);
      await tester.tap(find.byKey(const Key('commerce-link-load-btn')));
      await tester.pump();
      expect(find.byKey(const Key('checkout-screen')), findsOneWidget);
    });

    testWidgets(
        'MerchantPosScreen renders signed canonical QR, enables Export CSV with empty splits, and rejects Exodus address or invalid signer',
        (tester) async {
      final nowDt =
          DateTime.fromMillisecondsSinceEpoch(_nowUnix * 1000, isUtc: true);
      await tester.pumpWidget(MaterialApp(
        home: Scaffold(
          body: MerchantPosScreen(
            merchantAddress: _addrMain1,
            sellerPubkeyHex: _sellerPk,
            signDigest: (digest) => signSecp256k1DerForTest(_sellerSk, digest),
            now: () => nowDt,
          ),
        ),
      ));

      final posScrollable = find
          .descendant(
            of: find.byKey(const Key('merchant-pos-screen')),
            matching: find.byType(Scrollable),
          )
          .first;
      await tester.scrollUntilVisible(
        find.byKey(const Key('pos-pay-link')),
        200,
        scrollable: posScrollable,
      );
      expect(find.byKey(const Key('pos-pay-link')), findsOneWidget);
      final linkText = tester
          .widget<SelectableText>(find.byKey(const Key('pos-pay-link')))
          .data!;
      final parsed = parseCommerceLink(linkText, nowUnix: _nowUnix);
      expect(parsed.sellerPubkeyHex, _sellerPk);
      expect(parsed.asset, PayAsset.susdt);

      // Export CSV MUST be enabled in default single-merchant mode (splits empty)
      await tester.scrollUntilVisible(
        find.byKey(const Key('pos-export-csv')),
        200,
        scrollable: posScrollable,
      );
      final csvBtn = tester
          .widget<OutlinedButton>(find.byKey(const Key('pos-export-csv')));
      expect(csvBtn.onPressed, isNotNull);

      // Reject mismatched/invalid POS signer (must never emit unverifiable QR)
      await tester.pumpWidget(MaterialApp(
        home: Scaffold(
          body: MerchantPosScreen(
            merchantAddress: _addrMain1,
            sellerPubkeyHex: _sellerPk,
            signDigest: (_) => _structurallyValidBogusDerSig,
            now: () => nowDt,
          ),
        ),
      ));
      expect(find.byKey(const Key('pos-error')), findsOneWidget);
      expect(find.byKey(const Key('pos-pay-link')), findsNothing);

      // Reject Exodus address
      await tester.pumpWidget(MaterialApp(
        home: Scaffold(
          body: MerchantPosScreen(
            merchantAddress: kMainnetExodusAddress,
            sellerPubkeyHex: _sellerPk,
            signDigest: (digest) => signSecp256k1DerForTest(_sellerSk, digest),
            now: () => nowDt,
          ),
        ),
      ));
      expect(find.byKey(const Key('pos-error')), findsOneWidget);
      expect(find.byKey(const Key('pos-pay-link')), findsNothing);
      final disabledCsv = tester
          .widget<OutlinedButton>(find.byKey(const Key('pos-export-csv')));
      expect(disabledCsv.onPressed, isNull);
    });

    testWidgets(
        'OrderHubScreen blinds review keys (no authorId leak, allows duplicate authors) and guards out-of-range ratings',
        (tester) async {
      await tester.pumpWidget(const MaterialApp(
        home: Scaffold(
          body: OrderHubScreen(
            orders: [],
            reviews: [
              StorefrontReview(
                authorId: 'alice-secret-id',
                rating: 5,
                text: 'First purchase',
                verifiedBuyer: true,
                inMyNetwork: true,
                createdAtUnix: 1,
              ),
              StorefrontReview(
                authorId: 'alice-secret-id',
                rating: 4,
                text: 'Second purchase',
                verifiedBuyer: true,
                inMyNetwork: true,
                createdAtUnix: 2,
              ),
              StorefrontReview(
                authorId: 'bad-rating-author',
                rating: 99, // out-of-range rating must NOT crash build()
                text: 'Malformed',
                verifiedBuyer: true,
                inMyNetwork: true,
                createdAtUnix: 3,
              ),
            ],
          ),
        ),
      ));

      expect(find.text('First purchase'), findsOneWidget);
      expect(find.text('Second purchase'), findsOneWidget);
      expect(find.text('Malformed'), findsNothing);
      expect(find.byKey(const Key('reviews-invalid-rating-notice')),
          findsOneWidget);
      expect(find.byKey(const Key('review-alice-secret-id')), findsNothing);
      expect(find.textContaining('alice-secret-id'), findsNothing);
    });
  });
}
