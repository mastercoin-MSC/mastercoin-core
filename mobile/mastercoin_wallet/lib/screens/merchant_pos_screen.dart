import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../models/commerce_models.dart';
import '../utils/commerce_checkout.dart';
import '../utils/qr_code.dart';

/// Instant Merchant POS: type an amount, get a canonical
/// `mastercoin://pay?...` link rendered as a QR code via the existing
/// zero-dependency encoder in `lib/utils/qr_code.dart`, with chained
/// split-payout conservation shown live and spreadsheet-safe CSV export.
class MerchantPosScreen extends StatefulWidget {
  const MerchantPosScreen({
    super.key,
    required this.merchantAddress,
    this.asset = PayAsset.susdt,
    this.splits = const [],
  });

  final String merchantAddress;
  final PayAsset asset;

  /// Primary payout split; bps must sum to 10000 (validated by
  /// [splitPayout], which also conserves every atomic unit).
  final List<SplitLeg> splits;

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

  BigInt? get _amount {
    final raw = _amountCtrl.text.trim();
    if (!RegExp(r'^(0|[1-9][0-9]*)$').hasMatch(raw)) return null;
    final v = BigInt.parse(raw);
    return v > BigInt.zero ? v : null;
  }

  CommerceLink? get _link {
    final amount = _amount;
    if (amount == null) return null;
    try {
      return CommerceLink(
        kind: CommerceLinkKind.pay,
        to: widget.merchantAddress,
        asset: widget.asset,
        amountAtomic: amount,
        memo: _memoCtrl.text.trim().isEmpty ? null : _memoCtrl.text.trim(),
      );
    } catch (_) {
      return null;
    }
  }

  @override
  Widget build(BuildContext context) {
    final link = _link;
    String? linkText;
    if (link != null) {
      try {
        linkText = buildCommerceLink(link);
      } catch (_) {
        linkText = null;
      }
    }
    List<SplitPayout>? payouts;
    String? splitError;
    if (link != null && widget.splits.isNotEmpty) {
      try {
        payouts = splitPayout(link.amountAtomic, widget.splits);
      } catch (e) {
        payouts = null;
        splitError = e.toString();
      }
    }
    final error = splitError;

    return ListView(
      key: const Key('merchant-pos-screen'),
      padding: const EdgeInsets.all(16),
      children: [
        const Text('Merchant POS',
            style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold)),
        const SizedBox(height: 4),
        const Text('Instant checkout QR — no terminal, no BTC gas for buyers.'),
        const SizedBox(height: 12),
        TextField(
          key: const Key('pos-amount'),
          controller: _amountCtrl,
          keyboardType: TextInputType.number,
          decoration: const InputDecoration(
            labelText: 'Amount (atomic units)',
            hintText: 'e.g. 250000000 = 2.5 units',
          ),
          onChanged: (_) => setState(() {}),
        ),
        const SizedBox(height: 8),
        TextField(
          key: const Key('pos-memo'),
          controller: _memoCtrl,
          decoration: const InputDecoration(labelText: 'Memo (optional)'),
          onChanged: (_) => setState(() {}),
        ),
        if (error != null)
          Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Text(error,
                style: TextStyle(color: Theme.of(context).colorScheme.error)),
          ),
        const SizedBox(height: 16),
        if (linkText != null) ...[
          Center(child: MastercoinQrView(data: linkText, size: 240)),
          const SizedBox(height: 12),
          SelectableText(
            linkText,
            key: const Key('pos-pay-link'),
            style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            children: [
              FilledButton.icon(
                key: const Key('pos-copy-link'),
                onPressed: () =>
                    Clipboard.setData(ClipboardData(text: linkText)),
                icon: const Icon(Icons.copy),
                label: const Text('Copy pay link'),
              ),
              OutlinedButton.icon(
                key: const Key('pos-export-csv'),
                onPressed: payouts == null
                    ? null
                    : () {
                        final csv = ordersToCsv([
                          CommerceOrder(
                            id: 'POS-1',
                            title: _memoCtrl.text.trim().isEmpty
                                ? 'POS sale'
                                : _memoCtrl.text.trim(),
                            merchant: widget.merchantAddress,
                            amountAtomic: link!.amountAtomic,
                            asset: widget.asset,
                            status: OrderStatus.paid,
                            createdAtUnix:
                                DateTime.now().millisecondsSinceEpoch ~/ 1000,
                          ),
                        ]);
                        Clipboard.setData(ClipboardData(text: csv));
                        ScaffoldMessenger.of(context).showSnackBar(
                          const SnackBar(
                              content: Text('POS sale CSV copied.')),
                        );
                      },
                icon: const Icon(Icons.table_view),
                label: const Text('Export CSV'),
              ),
            ],
          ),
        ] else
          const Text('Enter a positive canonical amount to render the QR.'),
        if (payouts != null) ...[
          const SizedBox(height: 16),
          const Text('Split payout (conserved to the atomic unit)',
              style: TextStyle(fontWeight: FontWeight.bold)),
          for (final payout in payouts)
            ListTile(
              contentPadding: EdgeInsets.zero,
              title: Text(payout.recipient),
              trailing: Text('${payout.amountAtomic}',
                  style: const TextStyle(fontFamily: 'monospace')),
            ),
        ],
      ],
    );
  }
}
