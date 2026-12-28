import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../utils/commerce_checkout.dart';
import '../utils/qr_code.dart';

/// Instant Merchant POS: type an amount, get a canonical signed
/// `mastercoin://pay?...` link rendered as a QR code via the existing
/// zero-dependency encoder in `lib/utils/qr_code.dart`, with conserved
/// split payouts and spreadsheet-safe CSV export.
class MerchantPosScreen extends StatefulWidget {
  const MerchantPosScreen({
    super.key,
    required this.merchantAddress,
    this.sellerPubkeyHex,
    this.signDigest,
    this.asset = PayAsset.susdt,
    this.network = CommerceNetwork.mainnet,
    this.acceptedRails = const ['msc-shielded', 'btc-ln'],
    this.privateOnion,
    this.invoiceTtl = const Duration(hours: 1),
    this.splits = const [],
    this.now,
  });

  /// Payout address validated against [network] (rejects Exodus addresses).
  final String merchantAddress;

  /// Optional 33-byte compressed secp256k1 seller identity pubkey (66 hex).
  final String? sellerPubkeyHex;

  /// Optional seller signer returning canonical BIP-66 low-S DER hex for the
  /// 32-byte [commerceLinkSigningDigest].
  final String Function(Uint8List digest32)? signDigest;

  final PayAsset asset;
  final CommerceNetwork network;
  final List<String> acceptedRails;
  final String? privateOnion;
  final Duration invoiceTtl;

  /// Primary payout split; bps must sum to 10000 (validated by [splitPayout]).
  final List<SplitLeg> splits;

  /// Injectable clock for deterministic expiry timestamps in tests.
  final DateTime Function()? now;

  @override
  State<MerchantPosScreen> createState() => _MerchantPosScreenState();
}

class _MerchantPosScreenState extends State<MerchantPosScreen> {
  final _amountCtrl = TextEditingController(text: '250000000');
  final _memoCtrl = TextEditingController();

  @override
  void dispose() {
    _amountCtrl.dispose();
    _memoCtrl.dispose();
    super.dispose();
  }

  DateTime _now() => widget.now?.call() ?? DateTime.now();

  BigInt? get _amount {
    final raw = _amountCtrl.text.trim();
    if (!RegExp(r'^(0|[1-9][0-9]*)$').hasMatch(raw)) return null;
    final v = BigInt.parse(raw);
    if (v <= BigInt.zero || v > kMaxI64) return null;
    return v;
  }

  String? _buildResolvedLink(BigInt amount, List<String> errors) {
    final sellerPk = widget.sellerPubkeyHex;
    final signer = widget.signDigest;
    if (sellerPk == null || signer == null) return null;
    try {
      final nowUnix = _now().millisecondsSinceEpoch ~/ 1000;
      final expUnix = nowUnix + widget.invoiceTtl.inSeconds;
      final memoText = _memoCtrl.text.trim();
      final memoHashHex =
          memoText.isEmpty ? null : sha256Hex(utf8.encode(memoText));
      final unsigned = CommerceLink(
        kind: CommerceLinkKind.pay,
        sellerPubkeyHex: sellerPk,
        asset: widget.asset,
        amountAtomic: amount,
        network: widget.network,
        acceptedRails: widget.acceptedRails,
        expiresAtUnix: expUnix,
        privateOnion: widget.privateOnion,
        memoHashHex: memoHashHex,
        signatureHex: '',
      );
      final digest = commerceLinkSigningDigest(unsigned);
      final sigHex = signer(digest);
      if (!verifySecp256k1DerSignature(sellerPk, digest, sigHex)) {
        throw const FormatException(
          'POS signer returned an invalid secp256k1 ECDSA signature for sellerPubkeyHex',
        );
      }
      final signed = CommerceLink(
        kind: unsigned.kind,
        sellerPubkeyHex: unsigned.sellerPubkeyHex,
        asset: unsigned.asset,
        amountAtomic: unsigned.amountAtomic,
        network: unsigned.network,
        acceptedRails: unsigned.acceptedRails,
        expiresAtUnix: unsigned.expiresAtUnix,
        privateOnion: unsigned.privateOnion,
        memoHashHex: unsigned.memoHashHex,
        signatureHex: sigHex,
      );
      return buildCommerceLink(signed);
    } catch (e) {
      errors.add(e.toString());
      return null;
    }
  }

  void _exportCsv(BigInt amount) {
    final csv = ordersToCsv([
      CommerceOrder(
        id: 'POS-1',
        title: _memoCtrl.text.trim().isEmpty
            ? 'POS sale'
            : _memoCtrl.text.trim(),
        merchant: widget.merchantAddress,
        amountAtomic: amount,
        asset: widget.asset,
        status: OrderStatus.paid,
        createdAtUnix: _now().millisecondsSinceEpoch ~/ 1000,
      ),
    ]);
    Clipboard.setData(ClipboardData(text: csv));
    ScaffoldMessenger.of(context).showSnackBar(
      const SnackBar(content: Text('POS sale CSV copied.')),
    );
  }

  @override
  Widget build(BuildContext context) {
    final errors = <String>[];
    String? validAddress;
    try {
      validAddress = validateRecipientAddress(
        widget.merchantAddress,
        network: widget.network,
        field: 'merchantAddress',
      );
    } on FormatException catch (e) {
      errors.add(e.message);
    }

    final amount = _amount;
    final String? resolvedLink = (validAddress != null && amount != null)
        ? _buildResolvedLink(amount, errors)
        : null;

    List<SplitPayout>? payouts;
    if (validAddress != null && amount != null && widget.splits.isNotEmpty) {
      try {
        payouts = splitPayout(amount, widget.splits, network: widget.network);
      } catch (e) {
        payouts = null;
        errors.add(e.toString());
      }
    }

    final canExportCsv = validAddress != null &&
        amount != null &&
        (widget.splits.isEmpty || payouts != null);

    return ListView(
      key: const Key('merchant-pos-screen'),
      padding: const EdgeInsets.all(16),
      children: [
        const Text('Merchant POS',
            style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold)),
        const SizedBox(height: 4),
        Text(
          'Instant checkout QR (${widget.asset.token} · ${widget.network.token}) — '
          'no terminal, no BTC gas for buyers.',
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('pos-amount'),
          controller: _amountCtrl,
          keyboardType: TextInputType.number,
          decoration: InputDecoration(
            labelText: 'Amount (${widget.asset.token} atomic units)',
            hintText: 'e.g. 250000000 = 2.5 ${widget.asset.token}',
          ),
          onChanged: (_) => setState(() {}),
        ),
        if (amount != null)
          Padding(
            padding: const EdgeInsets.only(top: 6),
            child: Text(
              'Formatted: ${formatAtomicAmount(amount, widget.asset)}',
              style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
            ),
          ),
        const SizedBox(height: 8),
        TextField(
          key: const Key('pos-memo'),
          controller: _memoCtrl,
          decoration: const InputDecoration(
            labelText: 'Memo (optional · committed as SHA-256 hash in URI)',
          ),
          onChanged: (_) => setState(() {}),
        ),
        if (errors.isNotEmpty)
          Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Text(
              errors.join('\n'),
              key: const Key('pos-error'),
              style: TextStyle(color: Theme.of(context).colorScheme.error),
            ),
          ),
        const SizedBox(height: 16),
        if (resolvedLink != null) ...[
          Center(child: MastercoinQrView(data: resolvedLink, size: 240)),
          const SizedBox(height: 12),
          SelectableText(
            resolvedLink,
            key: const Key('pos-pay-link'),
            style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
          ),
          const SizedBox(height: 8),
        ] else if (validAddress != null && amount != null) ...[
          if (widget.sellerPubkeyHex == null || widget.signDigest == null)
            const Text(
              'Attach a seller signing key to generate a signed mastercoin://pay QR.',
              key: Key('pos-signer-required'),
            ),
          const SizedBox(height: 8),
        ] else if (amount == null)
          const Text(
            'Enter a positive canonical amount (1..=9223372036854775807) to continue.',
          ),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            if (resolvedLink != null)
              FilledButton.icon(
                key: const Key('pos-copy-link'),
                onPressed: () =>
                    Clipboard.setData(ClipboardData(text: resolvedLink)),
                icon: const Icon(Icons.copy),
                label: const Text('Copy pay link'),
              ),
            OutlinedButton.icon(
              key: const Key('pos-export-csv'),
              onPressed: canExportCsv ? () => _exportCsv(amount) : null,
              icon: const Icon(Icons.table_view),
              label: const Text('Export CSV'),
            ),
          ],
        ),
        if (payouts != null) ...[
          const SizedBox(height: 16),
          const Text('Split payout (conserved to the atomic unit)',
              style: TextStyle(fontWeight: FontWeight.bold)),
          for (final payout in payouts)
            ListTile(
              contentPadding: EdgeInsets.zero,
              title: Text(payout.recipient),
              trailing: Text(
                formatAtomicAmount(payout.amountAtomic, widget.asset),
                style: const TextStyle(fontFamily: 'monospace'),
              ),
            ),
        ],
      ],
    );
  }
}
