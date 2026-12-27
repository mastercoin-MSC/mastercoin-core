import 'dart:typed_data';

/// Pure-Dart, zero-dependency offline verifier for Mastercoin Bitcoin L1
/// `OP_RETURN` anchors (`MCPP1` 76B, `MCPR1` 72B, `DCAN` 65B) and standard
/// Bitcoin Core Class C `OP_RETURN` AnyData (type 200) envelopes.
///
/// Uses `BigInt` for all unsigned 64-bit wire fields so Android, iOS, desktop,
/// and web targets preserve exact integer precision without signed-int64 or
/// IEEE-754 rounding issues.

const int maxStandardOpReturnScriptBytes = 83;
const int maxDuctorWitnessWindow = 50000;
const int defaultPerpsHaltThresholdBlocks = 144;

enum L1AnchorKind {
  mcpp1,
  mcpr1,
  dcan,
}

class L1AnchorException implements FormatException {
  @override
  final String message;
  @override
  final dynamic source;
  @override
  final int? offset;

  const L1AnchorException(this.message, [this.source, this.offset]);

  @override
  String toString() => 'L1AnchorException: $message';
}

class VerifiedL1Anchor {
  final L1AnchorKind kind;
  final int version;
  final bool unwrappedClassC;

  // MCPP1 fields
  final BigInt? epoch;
  final String? stateRootHex;
  final BigInt? markPrice;
  final BigInt? vaultReservesAtomic;
  final BigInt? insuranceFundAtomic;
  final int? accountCount;
  final int? protocolFeeBps;

  // MCPR1 fields
  final int? propertyId;
  final BigInt? l1CirculatingAtomic;
  final BigInt? offchainReservesAtomic;
  final BigInt? reserveSurplusAtomic;
  final BigInt? expiryUnix;
  final String? attestationDigestHex;

  // DCAN fields
  final BigInt? epochSeq;
  final int? entryCount;
  final String? merkleRootHex;
  final String? profileDigestHex;

  const VerifiedL1Anchor({
    required this.kind,
    required this.version,
    required this.unwrappedClassC,
    this.epoch,
    this.stateRootHex,
    this.markPrice,
    this.vaultReservesAtomic,
    this.insuranceFundAtomic,
    this.accountCount,
    this.protocolFeeBps,
    this.propertyId,
    this.l1CirculatingAtomic,
    this.offchainReservesAtomic,
    this.reserveSurplusAtomic,
    this.expiryUnix,
    this.attestationDigestHex,
    this.epochSeq,
    this.entryCount,
    this.merkleRootHex,
    this.profileDigestHex,
  });
}

class PerpsHaltStatus {
  final int lastCheckpointHeight;
  final int currentTipHeight;
  final int blocksSinceCheckpoint;
  final int haltThresholdBlocks;
  final bool equivocationDetected;
  final bool forceExitOpen;
  final List<String> reasons;

  const PerpsHaltStatus({
    required this.lastCheckpointHeight,
    required this.currentTipHeight,
    required this.blocksSinceCheckpoint,
    required this.haltThresholdBlocks,
    required this.equivocationDetected,
    required this.forceExitOpen,
    required this.reasons,
  });
}

Uint8List _parseHex(String rawHex) {
  if (rawHex.contains('\x00')) {
    throw const L1AnchorException('payload_hex must not contain NUL bytes');
  }
  var clean = rawHex.trim().toLowerCase();
  if (clean.startsWith('0x')) {
    clean = clean.substring(2);
  }
  if (clean.isEmpty ||
      clean.length > 512 ||
      clean.length.isOdd ||
      !RegExp(r'^[0-9a-f]+$').hasMatch(clean)) {
    throw const L1AnchorException(
      'payload_hex must be non-empty even-length ASCII hex <= 256 bytes',
    );
  }
  final out = Uint8List(clean.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    final byte = int.tryParse(clean.substring(i * 2, i * 2 + 2), radix: 16);
    if (byte == null) {
      throw const L1AnchorException('payload_hex contains non-hexadecimal characters');
    }
    out[i] = byte;
  }
  return out;
}

String _bytesToHex(Uint8List bytes) {
  final sb = StringBuffer();
  for (final b in bytes) {
    sb.write(b.toRadixString(16).padLeft(2, '0'));
  }
  return sb.toString();
}

bool _isAllZero(Uint8List bytes) {
  for (final b in bytes) {
    if (b != 0) return false;
  }
  return true;
}

BigInt _readBigUintBE(Uint8List bytes, int offset, int length) {
  var acc = BigInt.zero;
  for (var i = 0; i < length; i++) {
    acc = (acc << 8) | BigInt.from(bytes[offset + i]);
  }
  return acc;
}

int _readUint32BE(Uint8List bytes, int offset) {
  return (bytes[offset] << 24) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      bytes[offset + 3];
}

int _readUint16BE(Uint8List bytes, int offset) {
  return (bytes[offset] << 8) | bytes[offset + 1];
}

/// Unwrap a standard Bitcoin Core Class C `OP_RETURN` AnyData (ver=0, type=200)
/// `scriptPubKey`, enforcing `<= 83 B` `MAX_OP_RETURN_RELAY` and minimal push.
Uint8List unwrapOmniAnydataScript(Uint8List scriptBytes) {
  if (scriptBytes.length > maxStandardOpReturnScriptBytes) {
    throw L1AnchorException(
      'OP_RETURN script length ${scriptBytes.length} exceeds 83-byte MAX_OP_RETURN_RELAY',
    );
  }
  if (scriptBytes.length < 2 || scriptBytes[0] != 0x6a) {
    throw const L1AnchorException('scriptPubKey must start with OP_RETURN (0x6a)');
  }
  final op = scriptBytes[1];
  int pushLen;
  int offset;
  if (op >= 1 && op <= 75) {
    pushLen = op;
    offset = 2;
  } else if (op == 0x4c) {
    if (scriptBytes.length < 3) {
      throw const L1AnchorException('truncated OP_PUSHDATA1 in OP_RETURN');
    }
    pushLen = scriptBytes[2];
    if (pushLen <= 75) {
      throw const L1AnchorException('non-minimal OP_PUSHDATA1 encoding');
    }
    offset = 3;
  } else {
    throw L1AnchorException(
      'unsupported OP_RETURN push opcode 0x${op.toRadixString(16)}',
    );
  }
  if (offset + pushLen != scriptBytes.length) {
    throw const L1AnchorException('OP_RETURN push length mismatch');
  }
  final pushed = Uint8List.sublistView(scriptBytes, offset);
  // "omni" + ver=0 (0x0000) + type=200 (0x00c8)
  if (pushed.length < 8 ||
      pushed[0] != 0x6f ||
      pushed[1] != 0x6d ||
      pushed[2] != 0x6e ||
      pushed[3] != 0x69) {
    throw const L1AnchorException("OP_RETURN push missing 'omni' Class C prefix");
  }
  if (pushed[4] != 0x00 ||
      pushed[5] != 0x00 ||
      pushed[6] != 0x00 ||
      pushed[7] != 0xc8) {
    throw const L1AnchorException('expected Omni AnyData header (ver=0, type=200)');
  }
  return Uint8List.sublistView(pushed, 8);
}

/// Decode and verify an `MCPP1` (76B), `MCPR1` (72B), or `DCAN` (65B) Bitcoin L1
/// anchor payload (or standard Class C `OP_RETURN` `scriptPubKey`) from hex.
VerifiedL1Anchor verifyL1AnchorHex(
  String rawHex, {
  bool requireClassC = false,
  BigInt? nowUnix,
}) {
  var bytes = _parseHex(rawHex);
  var unwrappedClassC = false;
  if (requireClassC || (bytes.length >= 10 && bytes[0] == 0x6a)) {
    bytes = unwrapOmniAnydataScript(bytes);
    unwrappedClassC = true;
  }

  // 1. MCPP1 (76 bytes)
  if (bytes.length == 76 &&
      bytes[0] == 0x4d &&
      bytes[1] == 0x43 &&
      bytes[2] == 0x50 &&
      bytes[3] == 0x50 &&
      bytes[4] == 0x31) {
    final version = bytes[5];
    if (version != 1) {
      throw L1AnchorException('unsupported MCPP1 version $version');
    }
    final epoch = _readBigUintBE(bytes, 6, 8);
    final stateRoot = Uint8List.sublistView(bytes, 14, 46);
    final markPrice = _readBigUintBE(bytes, 46, 8);
    final vaultReserves = _readBigUintBE(bytes, 54, 8);
    final insuranceFund = _readBigUintBE(bytes, 62, 8);
    final accountCount = _readUint32BE(bytes, 70);
    final protocolFeeBps = _readUint16BE(bytes, 74);

    if (epoch == BigInt.zero) {
      throw const L1AnchorException('MCPP1 epoch must be >= 1');
    }
    if (_isAllZero(stateRoot)) {
      throw const L1AnchorException('MCPP1 state_root must be non-zero');
    }
    if (markPrice == BigInt.zero) {
      throw const L1AnchorException('MCPP1 mark_price must be > 0');
    }
    if (protocolFeeBps != 0) {
      throw L1AnchorException(
        'MCPP1 zero-tollman violation: protocol_fee_bps=$protocolFeeBps != 0',
      );
    }
    if (insuranceFund > vaultReserves) {
      throw const L1AnchorException('MCPP1 insurance_fund exceeds vault_reserves');
    }
    return VerifiedL1Anchor(
      kind: L1AnchorKind.mcpp1,
      version: version,
      unwrappedClassC: unwrappedClassC,
      epoch: epoch,
      stateRootHex: _bytesToHex(stateRoot),
      markPrice: markPrice,
      vaultReservesAtomic: vaultReserves,
      insuranceFundAtomic: insuranceFund,
      accountCount: accountCount,
      protocolFeeBps: protocolFeeBps,
    );
  }

  // 2. MCPR1 (72 bytes)
  if (bytes.length == 72 &&
      bytes[0] == 0x4d &&
      bytes[1] == 0x43 &&
      bytes[2] == 0x50 &&
      bytes[3] == 0x52 &&
      bytes[4] == 0x31) {
    final version = bytes[5];
    if (version != 1) {
      throw L1AnchorException('unsupported MCPR1 version $version');
    }
    final propertyId = _readUint32BE(bytes, 6);
    final epoch = _readBigUintBE(bytes, 10, 8);
    final l1Circulating = _readBigUintBE(bytes, 18, 8);
    final offchainReserves = _readBigUintBE(bytes, 26, 8);
    final expiryUnix = _readBigUintBE(bytes, 34, 6);
    final digest = Uint8List.sublistView(bytes, 40, 72);

    if (propertyId == 0) {
      throw const L1AnchorException('MCPR1 property_id must be >= 1');
    }
    if (epoch == BigInt.zero) {
      throw const L1AnchorException('MCPR1 epoch must be >= 1');
    }
    if (offchainReserves < l1Circulating) {
      throw const L1AnchorException(
        'MCPR1 under-collateralized: offchain_reserves < l1_circulating',
      );
    }
    if (expiryUnix == BigInt.zero) {
      throw const L1AnchorException('MCPR1 expiry_unix must be >= 1');
    }
    if (_isAllZero(digest)) {
      throw const L1AnchorException('MCPR1 attestation_digest must be non-zero');
    }
    if (nowUnix != null) {
      if (nowUnix < BigInt.zero) {
        throw L1AnchorException('now_unix must be non-negative, got $nowUnix');
      }
      if (nowUnix > expiryUnix) {
        throw L1AnchorException(
          'MCPR1 attestation expired: now_unix ($nowUnix) > expiry_unix ($expiryUnix)',
        );
      }
    }
    return VerifiedL1Anchor(
      kind: L1AnchorKind.mcpr1,
      version: version,
      unwrappedClassC: unwrappedClassC,
      propertyId: propertyId,
      epoch: epoch,
      l1CirculatingAtomic: l1Circulating,
      offchainReservesAtomic: offchainReserves,
      reserveSurplusAtomic: offchainReserves - l1Circulating,
      expiryUnix: expiryUnix,
      attestationDigestHex: _bytesToHex(digest),
    );
  }

  // 3. DCAN (65 bytes)
  if (bytes.length == 65 &&
      bytes[0] == 0x44 &&
      bytes[1] == 0x43 &&
      bytes[2] == 0x41 &&
      bytes[3] == 0x4e) {
    final version = bytes[4];
    if (version != 1) {
      throw L1AnchorException('unsupported DCAN version $version');
    }
    final epochSeq = _readBigUintBE(bytes, 5, 8);
    final entryCount = _readUint32BE(bytes, 13);
    final merkleRoot = Uint8List.sublistView(bytes, 17, 49);
    final profileDigest = Uint8List.sublistView(bytes, 49, 65);

    if (epochSeq == BigInt.zero) {
      throw const L1AnchorException('DCAN epoch_seq must be >= 1');
    }
    if (entryCount == 0 || entryCount > maxDuctorWitnessWindow) {
      throw L1AnchorException(
        'DCAN entry_count $entryCount outside 1..=$maxDuctorWitnessWindow',
      );
    }
    if (_isAllZero(merkleRoot)) {
      throw const L1AnchorException('DCAN merkle_root must be non-zero');
    }
    if (_isAllZero(profileDigest)) {
      throw const L1AnchorException('DCAN profile_digest must be non-zero');
    }
    return VerifiedL1Anchor(
      kind: L1AnchorKind.dcan,
      version: version,
      unwrappedClassC: unwrappedClassC,
      epochSeq: epochSeq,
      entryCount: entryCount,
      merkleRootHex: _bytesToHex(merkleRoot),
      profileDigestHex: _bytesToHex(profileDigest),
    );
  }

  throw const L1AnchorException(
    'unrecognized or malformed Bitcoin L1 anchor payload '
    '(expected MCPP1 76B, MCPR1 72B, or DCAN 65B)',
  );
}

/// Evaluate Private Perps unilateral force-exit halt status from L1 heights.
PerpsHaltStatus evaluatePerpsHaltStatus({
  required int lastCheckpointHeight,
  required int currentTipHeight,
  bool equivocationDetected = false,
  int haltThresholdBlocks = defaultPerpsHaltThresholdBlocks,
}) {
  if (lastCheckpointHeight < 0 ||
      currentTipHeight < 0 ||
      haltThresholdBlocks <= 0) {
    throw const L1AnchorException(
      'heights must be >= 0 and haltThresholdBlocks > 0',
    );
  }
  if (currentTipHeight < lastCheckpointHeight) {
    throw const L1AnchorException(
      'currentTipHeight cannot precede lastCheckpointHeight',
    );
  }
  final blocksSince = currentTipHeight - lastCheckpointHeight;
  final stalled = blocksSince >= haltThresholdBlocks;
  final reasons = <String>[];
  if (equivocationDetected) {
    reasons.add('operator_equivocation');
  }
  if (stalled) {
    reasons.add('checkpoint_stalled_${blocksSince}_blocks');
  }
  return PerpsHaltStatus(
    lastCheckpointHeight: lastCheckpointHeight,
    currentTipHeight: currentTipHeight,
    blocksSinceCheckpoint: blocksSince,
    haltThresholdBlocks: haltThresholdBlocks,
    equivocationDetected: equivocationDetected,
    forceExitOpen: equivocationDetected || stalled,
    reasons: List.unmodifiable(reasons),
  );
}
