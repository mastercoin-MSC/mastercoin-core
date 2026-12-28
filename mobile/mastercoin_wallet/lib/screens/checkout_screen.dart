import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../models/commerce_models.dart';
import '../theme/mastercoin_theme.dart';
import '../utils/commerce_checkout.dart';

/// Zero-gas pay-in-anything checkout with Trust Strip, optional Buyer
/// Protection, and the optional 45-minute Undo Window hold.
///
/// Pure presentation: quotes come from [quoteCheckout] and the Trust Strip
/// from [evaluateTrustStrip]; confirming only reports the draft via
/// [onConfirm] — broadcasting stays with the wallet controller.
class CheckoutScreen extends StatefulWidget {
  const CheckoutScreen({
    super.key,
    required this.link,
    required this.trustInput,
    this.onConfirm,
    this.now,
  });

  final CommerceLink link;
  final MerchantTrustInput trustInput;
  final ValueChanged<CheckoutDraft>? onConfirm;

  /// Injectable clock for deterministic tests; defaults to [DateTime.now].
  final DateTime Function()? now;

  @override
  State<CheckoutScreen> createState() => _CheckoutScreenState();
}

class _CheckoutScreenState extends State<CheckoutScreen> {
  late PayAsset _payWith;
  late bool _protection;
  bool _undoWindow = false;
  UndoHold? _hold;

  TrustStrip get _trust => evaluateTrustStrip(
        widget.trustInput,
        amountAtomic: widget.link.amountAtomic,
      );

  DateTime _now() => widget.now?.call() ?? DateTime.now();

  @override
  void initState() {
    super.initState();
    _payWith = widget.link.asset;
    _protection = _trust.buyerProtectionRecommended;
  }

  CheckoutDraft get _draft => CheckoutDraft(
        link: widget.link,
        payWith: _payWith,
        buyerProtection: _protection,
        undoWindow: _undoWindow,
      );

  @override
  Widget build(BuildContext context) {
    final link = widget.link;
    final trust = _trust;
    final quote = quoteCheckout(_draft);
    final hold = _hold?.advance(_now());

    return ListView(
      key: const Key('checkout-screen'),
      padding: const EdgeInsets.all(16),
      children: [
        _TrustStripCard(trust: trust, merchant: link.to),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Pay with',
                    style:
                        TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 8,
                  children: [
                    for (final asset in PayAsset.values)
                      ChoiceChip(
                        key: Key('pay-with-${asset.token}'),
                        label: Text(asset.label),
                        selected: _payWith == asset,
                        onSelected: (_) => setState(() => _payWith = asset),
                      ),
                  ],
                ),
                const SizedBox(height: 12),
                Row(
                  children: [
                    const Icon(Icons.local_gas_station_outlined, size: 18),
                    const SizedBox(width: 6),
                    Chip(
                      key: const Key('gas-sponsored-chip'),
                      label: Text(quote.gasLabel),
                      backgroundColor: MastercoinColors.shieldedEmerald
                          .withValues(alpha: 0.18),
                    ),
                  ],
                ),
                const Divider(),
                _AmountRow(
                    label: 'Amount (atomic)',
                    value: '${link.amountAtomic} ${link.asset.token}'),
                if (_protection)
                  _AmountRow(
                    label: 'Buyer Protection (0.5%)',
                    value: quote.protectionFeeAtomic.toString(),
                  ),
                _AmountRow(
                  label: 'Total (atomic)',
                  value: quote.totalAtomic.toString(),
                  bold: true,
                ),
              ],
            ),
          ),
        ),
        Card(
          child: Column(
            children: [
              SwitchListTile(
                key: const Key('buyer-protection-toggle'),
                title: Text(trust.buyerProtectionRecommended
                    ? kBuyerProtectionLabel
                    : 'Add Buyer Protection +0.5% · 7d auto-refund'),
                subtitle: Text(_protection
                    ? 'Protection on · auto-refund in 7 days if undelivered'
                    : kPayDirectLabel),
                value: _protection,
                onChanged: (v) => setState(() => _protection = v),
              ),
              SwitchListTile(
                key: const Key('undo-window-toggle'),
                title: const Text('Undo Window · 45 min'),
                subtitle: const Text(
                    'Reversible hold — funds stay pending until final'),
                value: _undoWindow,
                onChanged: (v) => setState(() => _undoWindow = v),
              ),
              if (hold != null)
                ListTile(
                  key: const Key('undo-hold-status'),
                  leading: const Icon(Icons.hourglass_top),
                  title: Text(hold.statusLabelAt(_now())),
                  subtitle: Text(hold.state == UndoHoldState.held
                      ? 'Not spendable until final'
                      : hold.state.name),
                  trailing: hold.state == UndoHoldState.held &&
                          !hold.isSpendableAt(_now())
                      ? TextButton(
                          key: const Key('undo-hold-button'),
                          onPressed: () =>
                              setState(() => _hold = hold.undo(_now())),
                          child: const Text('Undo'),
                        )
                      : null,
                ),
            ],
          ),
        ),
        const SizedBox(height: 8),
        FilledButton.icon(
          key: const Key('confirm-checkout'),
          icon: const Icon(Icons.lock),
          label: Text(_protection ? 'Pay with Protection' : 'Pay Direct'),
          onPressed: () {
            if (_undoWindow) {
              setState(() {
                _hold = startUndoHold(
                  direction: UndoDirection.outgoing,
                  amountAtomic: quote.totalAtomic,
                  now: _now(),
                );
              });
            }
            widget.onConfirm?.call(_draft);
          },
        ),
        TextButton.icon(
          onPressed: () => Clipboard.setData(
              ClipboardData(text: buildCommerceLink(link))),
          icon: const Icon(Icons.link),
          label: const Text('Copy payment link'),
        ),
      ],
    );
  }
}

class _TrustStripCard extends StatelessWidget {
  const _TrustStripCard({required this.trust, required this.merchant});

  final TrustStrip trust;
  final String merchant;

  @override
  Widget build(BuildContext context) {
    final established = trust.tier == TrustTier.established;
    return Card(
      key: const Key('trust-strip'),
      color: established
          ? MastercoinColors.shieldedEmerald.withValues(alpha: 0.14)
          : MastercoinColors.warningAmber.withValues(alpha: 0.14),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(established ? Icons.verified : Icons.shield_outlined),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(trust.label,
                      style: const TextStyle(
                          fontSize: 16, fontWeight: FontWeight.bold)),
                ),
              ],
            ),
            const SizedBox(height: 6),
            Text('Merchant: $merchant'),
            for (final reason in trust.reasons) Text('· $reason'),
          ],
        ),
      ),
    );
  }
}

class _AmountRow extends StatelessWidget {
  const _AmountRow({required this.label, required this.value, this.bold = false});

  final String label;
  final String value;
  final bool bold;

  @override
  Widget build(BuildContext context) {
    final style = TextStyle(
      fontFamily: 'monospace',
      fontWeight: bold ? FontWeight.bold : FontWeight.normal,
    );
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [Text(label), Text(value, style: style)],
      ),
    );
  }
}
