import 'dart:typed_data';

import 'package:flutter/material.dart';

import '../utils/commerce_checkout.dart';
import 'checkout_screen.dart';
import 'merchant_pos_screen.dart';
import 'order_hub_screen.dart';

/// Commerce Hub shell: Checkout, Order Hub, and Instant Merchant POS
/// behind one tabbed view (Refs #806, #70).
///
/// When [link] is omitted (e.g. when opened from [HomeShell] before scanning an
/// invoice), the Checkout tab lets the user paste a signed `mastercoin://pay?`
/// or `mastercoin://escrow?` URI and validates it via [parseCommerceLink].
class CommerceHubScreen extends StatefulWidget {
  const CommerceHubScreen({
    super.key,
    this.link,
    required this.trustInput,
    required this.orders,
    required this.reviews,
    required this.merchantAddress,
    this.sellerPubkeyHex,
    this.posSignDigest,
    this.posAsset = PayAsset.susdt,
    this.posNetwork = CommerceNetwork.mainnet,
    this.posSplits = const [],
    this.swapQuotes = const {},
    this.onConfirm,
    this.onUndo,
    this.now,
  });

  final CommerceLink? link;
  final MerchantTrustInput trustInput;
  final List<CommerceOrder> orders;
  final List<StorefrontReview> reviews;
  final String merchantAddress;
  final String? sellerPubkeyHex;
  final String Function(Uint8List digest32)? posSignDigest;
  final PayAsset posAsset;
  final CommerceNetwork posNetwork;
  final List<SplitLeg> posSplits;
  final Map<PayAsset, SwapRateQuote> swapQuotes;
  final ValueChanged<CheckoutDraft>? onConfirm;
  final bool Function(UndoHold hold)? onUndo;
  final DateTime Function()? now;

  @override
  State<CommerceHubScreen> createState() => _CommerceHubScreenState();
}

class _CommerceHubScreenState extends State<CommerceHubScreen> {
  final _linkCtrl = TextEditingController();
  CommerceLink? _parsedLink;
  String? _parseError;

  @override
  void initState() {
    super.initState();
    _parsedLink = widget.link;
  }

  @override
  void didUpdateWidget(covariant CommerceHubScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.link != widget.link) {
      _parsedLink = widget.link;
      _parseError = null;
    }
  }

  @override
  void dispose() {
    _linkCtrl.dispose();
    super.dispose();
  }

  DateTime _now() => widget.now?.call() ?? DateTime.now();

  void _loadLink() {
    final raw = _linkCtrl.text.trim();
    try {
      final parsed = parseCommerceLink(
        raw,
        nowUnix: _now().millisecondsSinceEpoch ~/ 1000,
      );
      setState(() {
        _parsedLink = parsed;
        _parseError = null;
      });
    } on FormatException catch (e) {
      setState(() {
        _parseError = e.message;
      });
    }
  }

  Widget _buildCheckoutTab(BuildContext context) {
    final active = _parsedLink;
    if (active != null) {
      return CheckoutScreen(
        link: active,
        trustInput: widget.trustInput,
        swapQuotes: widget.swapQuotes,
        onConfirm: widget.onConfirm,
        onUndo: widget.onUndo,
        now: widget.now,
      );
    }
    return ListView(
      key: const Key('commerce-link-loader'),
      padding: const EdgeInsets.all(16),
      children: [
        const Text(
          'Open Commerce Link',
          style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold),
        ),
        const SizedBox(height: 6),
        const Text(
          'Paste a signed mastercoin://pay?... or mastercoin://escrow?... link '
          'to verify its seller signature, checksum, expiry, and terms before paying.',
        ),
        const SizedBox(height: 12),
        TextField(
          key: const Key('commerce-link-input'),
          controller: _linkCtrl,
          maxLines: 4,
          decoration: const InputDecoration(
            labelText: 'mastercoin://pay?... or mastercoin://escrow?...',
          ),
        ),
        if (_parseError != null) ...[
          const SizedBox(height: 8),
          Text(
            _parseError!,
            key: const Key('commerce-link-error'),
            style: TextStyle(color: Theme.of(context).colorScheme.error),
          ),
        ],
        const SizedBox(height: 12),
        FilledButton.icon(
          key: const Key('commerce-link-load-btn'),
          onPressed: _loadLink,
          icon: const Icon(Icons.qr_code_scanner),
          label: const Text('Verify & Load Checkout'),
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final activeAsset = _parsedLink?.asset ?? widget.posAsset;
    final activeNetwork = _parsedLink?.network ?? widget.posNetwork;

    return DefaultTabController(
      length: 3,
      child: Column(
        key: const Key('commerce-hub-screen'),
        children: [
          const TabBar(
            tabs: [
              Tab(icon: Icon(Icons.shopping_cart_checkout), text: 'Checkout'),
              Tab(icon: Icon(Icons.receipt_long), text: 'Orders'),
              Tab(icon: Icon(Icons.point_of_sale), text: 'POS'),
            ],
          ),
          Expanded(
            child: TabBarView(
              children: [
                _buildCheckoutTab(context),
                OrderHubScreen(orders: widget.orders, reviews: widget.reviews),
                MerchantPosScreen(
                  merchantAddress: widget.merchantAddress,
                  sellerPubkeyHex: widget.sellerPubkeyHex,
                  signDigest: widget.posSignDigest,
                  asset: activeAsset,
                  network: activeNetwork,
                  splits: widget.posSplits,
                  now: widget.now,
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
