import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../theme/mastercoin_theme.dart';
import '../utils/commerce_checkout.dart';

/// Zero-gas checkout with asset-aware Trust Strip, explicit cross-asset swap
/// quotes, honest direct-pay vs escrow terms handling, and a guarded 45-minute
/// Undo Window hold.
///
/// Pure presentation: quotes come from [quoteCheckout] and the Trust Strip
/// from [evaluateTrustStrip]; confirming reports the draft via [onConfirm]
/// and undo requires explicit controller confirmation via [onUndo].
class CheckoutScreen extends StatefulWidget {
  const CheckoutScreen({
    super.key,
    required this.link,
    required this.trustInput,
    this.swapQuotes = const {},
    this.onConfirm,
    this.onUndo,
    this.now,
  });

  final CommerceLink link;
  final MerchantTrustInput trustInput;

  /// Explicit rational swap quotes keyed by funding [PayAsset] for cross-asset
  /// payments (`payWith != link.asset`).
  final Map<PayAsset, SwapRateQuote> swapQuotes;

  final ValueChanged<CheckoutDraft>? onConfirm;

  /// Controller callback invoked when the buyer taps Undo during an active hold.
  /// Must return `true` to confirm cancellation before the UI marks the hold
  /// as undone.
  final bool Function(UndoHold hold)? onUndo;

  /// Injectable clock for deterministic tests; defaults to [DateTime.now].
  final DateTime Function()? now;

  @override
  State<CheckoutScreen> createState() => _CheckoutScreenState();
}

class _CheckoutScreenState extends State<CheckoutScreen> {
  late PayAsset _payWith;
  late bool _protection;
  bool _undoWindow = false;
  bool _submitted = false;
  UndoHold? _hold;
  String? _holdError;
  Timer? _countdownTimer;

  DateTime _now() => widget.now?.call() ?? DateTime.now();

  @override
  void initState() {
    super.initState();
    _resetForWidget();
  }

  @override
  void didUpdateWidget(covariant CheckoutScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.link != widget.link ||
        oldWidget.trustInput != widget.trustInput) {
      _stopCountdown();
      _resetForWidget();
    }
  }

  void _resetForWidget() {
    _payWith = widget.link.asset;
    _protection = widget.link.isEscrow;
    _undoWindow = false;
    _submitted = false;
    _hold = null;
    _holdError = null;
  }

  @override
  void dispose() {
    _stopCountdown();
    super.dispose();
  }

  void _startCountdown() {
    _countdownTimer?.cancel();
    _countdownTimer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (!mounted) {
        _stopCountdown();
        return;
      }
      final current = _hold;
      if (current == null || current.state != UndoHoldState.held) {
        _stopCountdown();
        return;
      }
      final advanced = current.advance(_now());
      if (advanced.state != UndoHoldState.held) {
        _stopCountdown();
      }
      setState(() {
        _hold = advanced;
      });
    });
  }

  void _stopCountdown() {
    _countdownTimer?.cancel();
    _countdownTimer = null;
  }

  SwapRateQuote? _validSwapFor(PayAsset asset) {
    if (asset == widget.link.asset) return null;
    final q = widget.swapQuotes[asset];
    if (q == null) return null;
    if (q.settlementAsset != widget.link.asset ||
        q.payAsset != asset ||
        q.numerator <= BigInt.zero ||
        q.denominator <= BigInt.zero) {
      return null;
    }
    return q;
  }

  CheckoutDraft get _draft => CheckoutDraft(
        link: widget.link,
        payWith: _payWith,
        buyerProtection: _protection,
        undoWindow: _undoWindow,
        swapQuote: _validSwapFor(_payWith),
      );

  void _handleUndo(UndoHold currentHold) {
    final onUndo = widget.onUndo;
    if (onUndo == null) return;
    final now = _now();
    if (currentHold.state != UndoHoldState.held ||
        currentHold.isSpendableAt(now)) {
      _stopCountdown();
      setState(() {
        _hold = currentHold.advance(now);
        _holdError = 'Undo Window has closed; the transfer is final.';
      });
      return;
    }
    final acknowledged = onUndo(currentHold);
    if (!acknowledged) {
      setState(() {
        _holdError =
            'Cancellation was not confirmed by wallet controller; hold remains active.';
      });
      return;
    }
    try {
      final undone = currentHold.undo(now);
      _stopCountdown();
      setState(() {
        _hold = undone;
        _holdError = null;
      });
    } on StateError {
      _stopCountdown();
      setState(() {
        _hold = currentHold.advance(now);
        _holdError = 'Undo Window has closed; the transfer is final.';
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final link = widget.link;
    final now = _now();
    final nowUnix = now.millisecondsSinceEpoch ~/ 1000;
    final isExpired = nowUnix > link.expiresAtUnix;
    final trust = evaluateTrustStrip(
      widget.trustInput,
      amountAtomic: link.amountAtomic,
      asset: link.asset,
      advertisedFeeBps: link.arbiterFeeBps,
      advertisedTimeoutBlocks: link.timeoutBlocks,
    );

    CheckoutQuote? quote;
    String? quoteError;
    try {
      quote = quoteCheckout(_draft);
    } catch (e) {
      quote = null;
      quoteError = e.toString();
    }

    final hold = _hold?.advance(now);
    final lockedControls = _submitted || hold != null;
    final canUndoNow = hold != null &&
        hold.state == UndoHoldState.held &&
        !hold.isSpendableAt(now);
    final pkPreview = link.sellerPubkeyHex.length > 16
        ? '${link.sellerPubkeyHex.substring(0, 12)}…${link.sellerPubkeyHex.substring(link.sellerPubkeyHex.length - 6)}'
        : link.sellerPubkeyHex;

    return ListView(
      key: const Key('checkout-screen'),
      padding: const EdgeInsets.all(16),
      children: [
        _TrustStripCard(
          trust: trust,
          sellerPreview: pkPreview,
          network: link.network.token,
          rails: link.acceptedRails,
        ),
        if (isExpired)
          Card(
            key: const Key('expired-link-banner'),
            color: MastercoinColors.dangerRed.withValues(alpha: 0.16),
            child: const ListTile(
              leading: Icon(Icons.timer_off_outlined),
              title: Text('Invoice expired'),
              subtitle:
                  Text('This commerce link is past its expiry timestamp.'),
            ),
          ),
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
                  runSpacing: 8,
                  children: [
                    for (final asset in PayAsset.values)
                      ChoiceChip(
                        key: Key('pay-with-${asset.token}'),
                        label: Text(
                          asset == link.asset || _validSwapFor(asset) != null
                              ? asset.label
                              : '${asset.label} (quote needed)',
                        ),
                        selected: _payWith == asset,
                        onSelected: lockedControls ||
                                (asset != link.asset &&
                                    _validSwapFor(asset) == null)
                            ? null
                            : (_) => setState(() => _payWith = asset),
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
                      label: Text(quote?.gasLabel ?? '0 BTC · Gas sponsored'),
                      backgroundColor: MastercoinColors.shieldedEmerald
                          .withValues(alpha: 0.18),
                    ),
                  ],
                ),
                const Divider(),
                _AmountRow(
                  label: 'Invoice amount',
                  value: formatAtomicAmount(link.amountAtomic, link.asset),
                ),
                if (quote != null && quote.buyerProtection)
                  _AmountRow(
                    label:
                        'Buyer Protection (${formatBpsPercent(quote.protectionFeeBps)})',
                    value: formatAtomicAmount(
                        quote.protectionFeeAtomic, quote.settlementAsset),
                  ),
                if (quote != null && quote.payWith != quote.settlementAsset)
                  _AmountRow(
                    label: 'Settlement total',
                    value: formatAtomicAmount(
                        quote.settlementTotalAtomic, quote.settlementAsset),
                  ),
                if (quote != null)
                  _AmountRow(
                    label: 'Total to pay',
                    value: formatAtomicAmount(
                        quote.payTotalAtomic, quote.payWith),
                    bold: true,
                  ),
                if (quoteError != null)
                  Padding(
                    padding: const EdgeInsets.only(top: 6),
                    child: Text(
                      quoteError,
                      key: const Key('checkout-quote-error'),
                      style:
                          TextStyle(color: Theme.of(context).colorScheme.error),
                    ),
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
                title: Text(
                  link.isEscrow && link.escrowTerms != null
                      ? 'Escrow terms +${formatBpsPercent(link.escrowTerms!.arbiterFeeBps)} · '
                          '${link.escrowTerms!.timeoutBlocks} blocks'
                      : 'Direct-pay link (no escrow terms)',
                ),
                subtitle: Text(
                  link.isEscrow && link.escrowTerms != null
                      ? 'Advertised escrow terms locked on · requires buyer funding & pre-signed refund'
                      : trust.buyerProtectionRecommended
                          ? 'Escrow recommended — request a mastercoin://escrow link from seller'
                          : kPayDirectLabel,
                ),
                value: _protection,
                // Direct-pay links have no arbiter terms; escrow links cannot
                // have their advertised terms stripped at checkout.
                onChanged: null,
              ),
              SwitchListTile(
                key: const Key('undo-window-toggle'),
                title: const Text('Undo Window · 45 min'),
                subtitle: const Text(
                    'Reversible hold — funds stay pending until final'),
                value: _undoWindow,
                onChanged: lockedControls || isExpired
                    ? null
                    : (v) => setState(() => _undoWindow = v),
              ),
              if (hold != null)
                ListTile(
                  key: const Key('undo-hold-status'),
                  leading: const Icon(Icons.hourglass_top),
                  title: Text(hold.statusLabelAt(now)),
                  subtitle: Text(
                    _holdError ??
                        (hold.state == UndoHoldState.held &&
                                !hold.isSpendableAt(now)
                            ? (widget.onUndo == null
                                ? 'Not spendable until final · controller undo unavailable'
                                : 'Not spendable until final')
                            : hold.state.name),
                  ),
                  trailing: canUndoNow
                      ? TextButton(
                          key: const Key('undo-hold-button'),
                          onPressed: widget.onUndo == null
                              ? null
                              : () => _handleUndo(hold),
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
          label: Text(
            isExpired
                ? 'Invoice Expired'
                : lockedControls
                    ? 'Submitted'
                    : _protection
                        ? 'Pay with Escrow Terms'
                        : 'Pay Direct',
          ),
          onPressed: lockedControls || isExpired || quote == null
              ? null
              : () {
                  final confirmedQuote = quote!;
                  setState(() {
                    _submitted = true;
                    _holdError = null;
                    if (_undoWindow) {
                      _hold = startUndoHold(
                        direction: UndoHoldDirection.outgoing,
                        amountAtomic: confirmedQuote.payTotalAtomic,
                        now: _now(),
                      );
                    }
                  });
                  if (_undoWindow) {
                    _startCountdown();
                  }
                  widget.onConfirm?.call(_draft);
                },
        ),
        TextButton.icon(
          onPressed: () {
            try {
              final uri = buildCommerceLink(link);
              Clipboard.setData(ClipboardData(text: uri));
            } on FormatException catch (e) {
              ScaffoldMessenger.of(context).showSnackBar(
                SnackBar(content: Text('Cannot copy invalid link: ${e.message}')),
              );
            }
          },
          icon: const Icon(Icons.link),
          label: const Text('Copy payment link'),
        ),
      ],
    );
  }
}

class _TrustStripCard extends StatelessWidget {
  const _TrustStripCard({
    required this.trust,
    required this.sellerPreview,
    required this.network,
    required this.rails,
  });

  final TrustStrip trust;
  final String sellerPreview;
  final String network;
  final List<String> rails;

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
            Text('Seller key: $sellerPreview · $network'),
            Text('Rails: ${rails.join(', ')}'),
            for (final reason in trust.reasons) Text('· $reason'),
          ],
        ),
      ),
    );
  }
}

class _AmountRow extends StatelessWidget {
  const _AmountRow({
    required this.label,
    required this.value,
    this.bold = false,
  });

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
