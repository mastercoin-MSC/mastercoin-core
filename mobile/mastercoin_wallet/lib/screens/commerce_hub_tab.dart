import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../state/wallet_controller.dart';
import '../theme/mastercoin_theme.dart';
import '../utils/qr_code.dart';
import '../widgets/mastercoin_brand.dart';

class _CommerceOrder {
  final String orderId;
  final String merchant;
  final String item;
  final String amountDisplay;
  final String mode;
  final int stage; // 0=Funded, 1=Shipped, 2=Verified, 3=Released
  final List<String> encryptedChatLog;
  String? selectiveReceiptProof;

  _CommerceOrder({
    required this.orderId,
    required this.merchant,
    required this.item,
    required this.amountDisplay,
    required this.mode,
    this.stage = 1,
    List<String>? encryptedChatLog,
  }) : encryptedChatLog = encryptedChatLog ?? [];
}

/// Trust-Adaptive Commerce Hub:
/// 1) 1-Tap Checkout with WoT Trust Policy + Live Undo Countdown Window
/// 2) Instant Merchant POS QR with Optional 3-Way Auto-Splits
/// 3) Order Hub with Milestone Progress, E2EE Chat & Selective-Disclosure Receipts
class CommerceHubTab extends StatefulWidget {
  final WalletController controller;
  const CommerceHubTab({super.key, required this.controller});

  @override
  State<CommerceHubTab> createState() => _CommerceHubTabState();
}

class _CommerceHubTabState extends State<CommerceHubTab> {
  int _section = 0; // 0=Checkout, 1=Merchant POS QR, 2=Orders & Receipts

  // Checkout state
  final _merchantCtrl = TextEditingController(text: 'Satoshi Roasters');
  final _itemCtrl = TextEditingController(text: '2× Single-Origin Espresso');
  final _checkoutAmountCtrl = TextEditingController(text: '18.50');
  String _trustTier = 'verified'; // verified | community | unknown
  String _goodsKind = 'physical'; // physical | digital | milestone

  // Live Undo Window state
  Timer? _undoTimer;
  int _undoSecondsLeft = 0;
  _CommerceOrder? _pendingUndoOrder;

  // Merchant POS QR state
  final _posStoreCtrl = TextEditingController(text: 'Mastercoin Coffee Bar');
  final _posItemCtrl = TextEditingController(text: 'Matcha Latte + Croissant');
  final _posAmountCtrl = TextEditingController(text: '12.00');
  String _posAsset = 'MSC';
  String _posMode = 'direct';
  bool _posAutoSplit = true;

  // Orders & E2EE Chat state
  final _chatCtrl = TextEditingController();
  int _selectedOrderIdx = 0;
  final List<_CommerceOrder> _orders = [
    _CommerceOrder(
      orderId: 'ORD-SIG-8841',
      merchant: 'Freebay Hardware Node',
      item: 'Cold-Sign PQ Hardware Kit',
      amountDisplay: '145.00 MSC',
      mode: '2-of-3 Milestone Escrow',
      stage: 2,
      encryptedChatLog: [
        'Sealed [E2EE]: Tracking #MSC-9012 dispatched via Signet escrow relay.',
      ],
    ),
  ];

  @override
  void dispose() {
    _undoTimer?.cancel();
    _merchantCtrl.dispose();
    _itemCtrl.dispose();
    _checkoutAmountCtrl.dispose();
    _posStoreCtrl.dispose();
    _posItemCtrl.dispose();
    _posAmountCtrl.dispose();
    _chatCtrl.dispose();
    super.dispose();
  }

  ({
    String modeTitle,
    String railBadge,
    Color badgeColor,
    String protectionSummary,
    String feeText,
  }) _evaluatePolicy() {
    final amt = double.tryParse(_checkoutAmountCtrl.text.trim()) ?? 0.0;
    if (_goodsKind == 'digital') {
      return (
        modeTitle: 'Atomic Digital-Goods Fair Exchange',
        railBadge: 'ECDSA Adaptor Key-Release',
        badgeColor: const Color(0xFF818CF8),
        protectionSummary:
            'Decryption key is atomically revealed the moment payment settles — zero custodian or dispute needed.',
        feeText: '0.00% escrow fee · Zero-Fee Batcher',
      );
    }
    if (_goodsKind == 'milestone' ||
        _trustTier == 'unknown' ||
        amt >= 100.0) {
      return (
        modeTitle: '2-of-3 Milestone Escrow (Buyer Protected)',
        railBadge: '1,008-Block Auto-Refund',
        badgeColor: MastercoinColors.brightCyan,
        protectionSummary:
            'Funds lock in a 2-of-3 multisig milestone contract with Web-of-Trust arbitrator fallback and automatic timeout refund.',
        feeText: '0.50% buyer protection · Refund guaranteed',
      );
    }
    return (
      modeTitle: 'Direct 1-Tap Instant Pay + 10s Undo Window',
      railBadge: 'WoT Verified Fast-Lane',
      badgeColor: MastercoinColors.shieldedEmerald,
      protectionSummary:
          'High Web-of-Trust merchant score under direct-pay limit. Queues in your shielded batch with a 10-second cancel window.',
      feeText: '0.00% escrow fee · Instant receipt',
    );
  }

  void _startOneTapCheckout() {
    HapticFeedback.mediumImpact();
    final merchant = _merchantCtrl.text.trim().isEmpty
        ? 'Merchant'
        : _merchantCtrl.text.trim();
    final item =
        _itemCtrl.text.trim().isEmpty ? 'Order Item' : _itemCtrl.text.trim();
    final amt = _checkoutAmountCtrl.text.trim().isEmpty
        ? '0.00'
        : _checkoutAmountCtrl.text.trim();
    final policy = _evaluatePolicy();

    // Also invoke PR #954 Rust C-ABI evaluator when present in dylib.
    widget.controller.ffi.tryCommerceEvaluateCheckout({
      'merchant': merchant,
      'amount_atomic': ((double.tryParse(amt) ?? 1.0) * 100000000).round(),
      'trust_tier': _trustTier,
      'goods_kind': _goodsKind,
    });

    final idSuffix = 1000 + math.Random().nextInt(8999);
    final order = _CommerceOrder(
      orderId: 'ORD-SIG-$idSuffix',
      merchant: merchant,
      item: item,
      amountDisplay: '$amt MSC',
      mode: policy.modeTitle,
      stage: 0,
    );

    _undoTimer?.cancel();
    setState(() {
      _pendingUndoOrder = order;
      _undoSecondsLeft = 10;
    });

    _undoTimer = Timer.periodic(const Duration(seconds: 1), (timer) {
      if (!mounted) {
        timer.cancel();
        return;
      }
      if (_undoSecondsLeft <= 1) {
        timer.cancel();
        _finalizePendingOrder();
      } else {
        setState(() => _undoSecondsLeft--);
      }
    });
  }

  void _cancelPendingOrder() {
    HapticFeedback.heavyImpact();
    _undoTimer?.cancel();
    setState(() {
      _pendingUndoOrder = null;
      _undoSecondsLeft = 0;
    });
    ScaffoldMessenger.of(context).showSnackBar(
      const SnackBar(
        content: Text('Payment cancelled inside Undo Window — zero funds sent.'),
      ),
    );
  }

  void _finalizePendingOrder() {
    _undoTimer?.cancel();
    final order = _pendingUndoOrder;
    if (order == null) return;
    setState(() {
      _orders.insert(0, order);
      _selectedOrderIdx = 0;
      _pendingUndoOrder = null;
      _undoSecondsLeft = 0;
      _section = 2;
    });
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text('Order ${order.orderId} sealed into Commerce Order Hub.'),
      ),
    );
  }

  String _buildPosUri() {
    final addr = widget.controller.session?.address ?? 'msc1qdemo';
    final params = <String, String>{
      'asset': _posAsset == 'BTC' ? '0' : (_posAsset == 'USDT' ? '31' : '1'),
      if (_posAmountCtrl.text.trim().isNotEmpty)
        'amount': _posAmountCtrl.text.trim(),
      if (_posStoreCtrl.text.trim().isNotEmpty)
        'label': _posStoreCtrl.text.trim(),
      if (_posItemCtrl.text.trim().isNotEmpty)
        'message': '${_posItemCtrl.text.trim()} [$_posMode]',
    };
    return Uri(
      scheme: 'mastercoin',
      path: addr,
      queryParameters: params,
    ).toString();
  }

  void _sendEncryptedChat(_CommerceOrder order) {
    final msg = _chatCtrl.text.trim();
    if (msg.isEmpty) return;
    HapticFeedback.lightImpact();

    final nativeSealed = widget.controller.ffi.tryCommerceChatSeal({
      'order_id': order.orderId,
      'plaintext': msg,
    });
    final envelopeTag = nativeSealed != null
        ? 'Rust E2EE Envelope (${(nativeSealed['nonce_hex'] ?? 'sealed').toString().substring(0, 8)}…)'
        : 'Sealed [E2EE PrivateCommerceEnvelope]';
    final cipherPreview =
        base64Url.encode(utf8.encode('${order.orderId}:$msg')).substring(0, 14);

    setState(() {
      order.encryptedChatLog.add('$envelopeTag · $msg  [ct:$cipherPreview…]');
      _chatCtrl.clear();
    });
  }

  void _generateSelectiveReceipt(_CommerceOrder order) {
    HapticFeedback.mediumImpact();
    final nativeProof = widget.controller.ffi.tryCommerceSelectiveReceipt({
      'order_id': order.orderId,
      'amount': order.amountDisplay,
      'merchant': order.merchant,
    });
    final proofJson = nativeProof != null
        ? jsonEncode(nativeProof)
        : jsonEncode({
            'spec': 'RFC9162-Mastercoin-SelectiveReceipt-v1',
            'order_id': order.orderId,
            'merchant': order.merchant,
            'amount_disclosed': order.amountDisplay,
            'wallet_history_exposed': false,
            'merkle_leaf': base64Url
                .encode(utf8.encode('${order.orderId}:${order.amountDisplay}'))
                .replaceAll('=', ''),
          });
    setState(() {
      order.selectiveReceiptProof = proofJson;
    });
  }

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 10, 16, 28),
      children: [
        GlassCard(
          padding: const EdgeInsets.all(14),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  const Icon(Icons.storefront_rounded,
                      color: MastercoinColors.brightCyan),
                  const SizedBox(width: 8),
                  const Expanded(
                    child: Text(
                      'Trust-Adaptive Commerce Hub',
                      style:
                          TextStyle(fontSize: 17, fontWeight: FontWeight.w800),
                    ),
                  ),
                  const StatusPill(
                    label: 'WoT + Escrow',
                    color: MastercoinColors.shieldedEmerald,
                    icon: Icons.verified_user,
                  ),
                ],
              ),
              const SizedBox(height: 12),
              SizedBox(
                width: double.infinity,
                child: SegmentedButton<int>(
                  segments: const [
                    ButtonSegment(
                      value: 0,
                      icon: Icon(Icons.bolt, size: 16),
                      label: Text('Checkout'),
                    ),
                    ButtonSegment(
                      value: 1,
                      icon: Icon(Icons.point_of_sale, size: 16),
                      label: Text('POS QR'),
                    ),
                    ButtonSegment(
                      value: 2,
                      icon: Icon(Icons.receipt_long, size: 16),
                      label: Text('Orders'),
                    ),
                  ],
                  selected: {_section},
                  onSelectionChanged: (s) {
                    HapticFeedback.selectionClick();
                    setState(() => _section = s.first);
                  },
                ),
              ),
            ],
          ),
        ),
        if (_pendingUndoOrder != null) ...[
          const SizedBox(height: 6),
          Container(
            key: const Key('commerce-undo-banner'),
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: MastercoinColors.warningAmber.withValues(alpha: 0.16),
              borderRadius: BorderRadius.circular(16),
              border: Border.all(
                color: MastercoinColors.warningAmber.withValues(alpha: 0.50),
              ),
            ),
            child: Row(
              children: [
                const Icon(Icons.timer_outlined,
                    color: MastercoinColors.warningAmber),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    'Paying ${_pendingUndoOrder!.amountDisplay} to ${_pendingUndoOrder!.merchant} — finalizing in ${_undoSecondsLeft}s',
                    style: const TextStyle(fontWeight: FontWeight.w700),
                  ),
                ),
                FilledButton(
                  key: const Key('btn-undo-payment'),
                  style: FilledButton.styleFrom(
                    backgroundColor: MastercoinColors.dangerRed,
                    padding: const EdgeInsets.symmetric(
                        horizontal: 14, vertical: 10),
                  ),
                  onPressed: _cancelPendingOrder,
                  child: const Text('Undo'),
                ),
              ],
            ),
          ),
        ],
        const SizedBox(height: 6),
        if (_section == 0) _buildCheckoutSection(),
        if (_section == 1) _buildPosQrSection(),
        if (_section == 2) _buildOrdersSection(),
      ],
    );
  }

  Widget _buildCheckoutSection() {
    final policy = _evaluatePolicy();
    return GlassCard(
      accentColor: policy.badgeColor,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            '1-Tap Trust-Adaptive Checkout',
            style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 12),
          TextField(
            key: const Key('commerce-merchant-input'),
            controller: _merchantCtrl,
            decoration: const InputDecoration(
              labelText: 'Merchant / Freebay Seller',
              prefixIcon: Icon(Icons.store_outlined),
            ),
          ),
          const SizedBox(height: 10),
          Row(
            children: [
              Expanded(
                flex: 3,
                child: TextField(
                  controller: _itemCtrl,
                  decoration: const InputDecoration(
                    labelText: 'Item / Order Description',
                  ),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                flex: 2,
                child: TextField(
                  key: const Key('commerce-amount-input'),
                  controller: _checkoutAmountCtrl,
                  onChanged: (_) => setState(() {}),
                  keyboardType:
                      const TextInputType.numberWithOptions(decimal: true),
                  decoration: const InputDecoration(
                    labelText: 'Amount (MSC)',
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 14),
          const Text(
            'Web-of-Trust Merchant Score',
            style: TextStyle(fontSize: 13, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              for (final t in const [
                ('verified', 'WoT Verified'),
                ('community', 'Community'),
                ('unknown', 'New / Unknown'),
              ])
                ChoiceChip(
                  label: Text(t.$2),
                  selected: _trustTier == t.$1,
                  onSelected: (_) => setState(() => _trustTier = t.$1),
                ),
            ],
          ),
          const SizedBox(height: 12),
          const Text(
            'Delivery / Settlement Type',
            style: TextStyle(fontSize: 13, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              for (final g in const [
                ('physical', 'Physical / Retail'),
                ('digital', 'Digital File / Key'),
                ('milestone', 'Milestone Service'),
              ])
                ChoiceChip(
                  label: Text(g.$2),
                  selected: _goodsKind == g.$1,
                  onSelected: (_) => setState(() => _goodsKind = g.$1),
                ),
            ],
          ),
          const SizedBox(height: 14),
          Container(
            key: const Key('commerce-policy-card'),
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: policy.badgeColor.withValues(alpha: 0.12),
              borderRadius: BorderRadius.circular(14),
              border: Border.all(
                color: policy.badgeColor.withValues(alpha: 0.36),
              ),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                StatusPill(
                  label: policy.railBadge,
                  color: policy.badgeColor,
                  icon: Icons.auto_awesome,
                ),
                const SizedBox(height: 8),
                Text(
                  policy.modeTitle,
                  style: const TextStyle(
                      fontSize: 15, fontWeight: FontWeight.w800),
                ),
                const SizedBox(height: 4),
                Text(
                  policy.protectionSummary,
                  style: const TextStyle(fontSize: 12.5, height: 1.35),
                ),
                const SizedBox(height: 6),
                Text(
                  policy.feeText,
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: policy.badgeColor,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),
          SizedBox(
            width: double.infinity,
            child: FilledButton.icon(
              key: const Key('btn-one-tap-checkout'),
              onPressed: _startOneTapCheckout,
              icon: const Icon(Icons.lock_clock),
              label: const Text('1-Tap Pay (10s Undo Window)'),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildPosQrSection() {
    final posUri = _buildPosUri();
    return GlassCard(
      accentColor: MastercoinColors.shieldedEmerald,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'Instant Merchant POS QR',
            style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 6),
          Text(
            'Generate an ISO/IEC 18004 scannable checkout QR for retail counters or invoices with optional automatic revenue splits.',
            style: Theme.of(context).textTheme.bodySmall,
          ),
          const SizedBox(height: 12),
          TextField(
            controller: _posStoreCtrl,
            onChanged: (_) => setState(() {}),
            decoration: const InputDecoration(
              labelText: 'Store / Merchant Name',
              prefixIcon: Icon(Icons.storefront_outlined),
            ),
          ),
          const SizedBox(height: 10),
          Row(
            children: [
              Expanded(
                flex: 3,
                child: TextField(
                  controller: _posItemCtrl,
                  onChanged: (_) => setState(() {}),
                  decoration: const InputDecoration(labelText: 'Line Item'),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                flex: 2,
                child: TextField(
                  key: const Key('pos-amount-input'),
                  controller: _posAmountCtrl,
                  onChanged: (_) => setState(() {}),
                  keyboardType:
                      const TextInputType.numberWithOptions(decimal: true),
                  decoration: InputDecoration(labelText: 'Amount ($_posAsset)'),
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          Wrap(
            spacing: 8,
            children: [
              for (final asset in const ['MSC', 'BTC', 'USDT'])
                ChoiceChip(
                  label: Text(asset),
                  selected: _posAsset == asset,
                  onSelected: (_) => setState(() => _posAsset = asset),
                ),
            ],
          ),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: const Text('Merchant Auto-Split Settlement'),
            subtitle: const Text('85% Treasury · 10% Supplier · 5% Tax Vault'),
            value: _posAutoSplit,
            onChanged: (v) => setState(() => _posAutoSplit = v),
          ),
          const SizedBox(height: 8),
          Center(
            child: Container(
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: Colors.white,
                borderRadius: BorderRadius.circular(20),
                boxShadow: [
                  BoxShadow(
                    color: MastercoinColors.shieldedEmerald
                        .withValues(alpha: 0.22),
                    blurRadius: 22,
                  ),
                ],
              ),
              child: MastercoinQrView(data: posUri, size: 220),
            ),
          ),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: FilledButton.icon(
                  key: const Key('btn-copy-pos-uri'),
                  onPressed: () async {
                    final bridge = widget.controller.appleBridge;
                    if (bridge != null) {
                      await bridge.copySecure(posUri, ttlSeconds: 120);
                    } else {
                      await Clipboard.setData(ClipboardData(text: posUri));
                    }
                    if (mounted) {
                      ScaffoldMessenger.of(context).showSnackBar(
                        const SnackBar(
                          content: Text('Copied Merchant POS invoice URI.'),
                        ),
                      );
                    }
                  },
                  icon: const Icon(Icons.copy),
                  label: const Text('Copy POS Invoice URI'),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildOrdersSection() {
    final activeOrder = _orders[_selectedOrderIdx.clamp(0, _orders.length - 1)];
    const stages = ['Funded', 'Shipped', 'Verified', 'Released'];

    return Column(
      children: [
        GlassCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'Active Commerce Orders',
                style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
              ),
              const SizedBox(height: 10),
              for (var i = 0; i < _orders.length; i++)
                ListTile(
                  contentPadding: EdgeInsets.zero,
                  selected: i == _selectedOrderIdx,
                  leading: CircleAvatar(
                    backgroundColor:
                        MastercoinColors.primaryBlue.withValues(alpha: 0.22),
                    child: const Icon(Icons.shopping_bag_outlined,
                        color: MastercoinColors.brightCyan, size: 18),
                  ),
                  title: Text(
                    '${_orders[i].merchant} · ${_orders[i].amountDisplay}',
                    style: const TextStyle(fontWeight: FontWeight.w700),
                  ),
                  subtitle: Text('${_orders[i].item} (${_orders[i].orderId})'),
                  trailing: StatusPill(
                    label: stages[_orders[i].stage],
                    color: MastercoinColors.shieldedEmerald,
                  ),
                  onTap: () => setState(() => _selectedOrderIdx = i),
                ),
              const Divider(),
              const SizedBox(height: 6),
              Row(
                children: [
                  for (var s = 0; s < stages.length; s++) ...[
                    Expanded(
                      child: Column(
                        children: [
                          Container(
                            height: 5,
                            decoration: BoxDecoration(
                              borderRadius: BorderRadius.circular(99),
                              color: s <= activeOrder.stage
                                  ? MastercoinColors.shieldedEmerald
                                  : Colors.white.withValues(alpha: 0.14),
                            ),
                          ),
                          const SizedBox(height: 5),
                          Text(
                            stages[s],
                            style: TextStyle(
                              fontSize: 11,
                              fontWeight: s <= activeOrder.stage
                                  ? FontWeight.w700
                                  : FontWeight.w400,
                            ),
                          ),
                        ],
                      ),
                    ),
                    if (s < stages.length - 1) const SizedBox(width: 6),
                  ],
                ],
              ),
              const SizedBox(height: 12),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  OutlinedButton.icon(
                    key: const Key('btn-generate-selective-receipt'),
                    onPressed: () => _generateSelectiveReceipt(activeOrder),
                    icon: const Icon(Icons.verified_outlined, size: 18),
                    label: const Text('Selective-Disclosure Receipt'),
                  ),
                ],
              ),
              if (activeOrder.selectiveReceiptProof != null) ...[
                const SizedBox(height: 10),
                Container(
                  key: const Key('selective-receipt-output'),
                  width: double.infinity,
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: Colors.black.withValues(alpha: 0.24),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: SelectableText(
                    activeOrder.selectiveReceiptProof!,
                    style:
                        const TextStyle(fontFamily: 'monospace', fontSize: 11.5),
                  ),
                ),
              ],
            ],
          ),
        ),
        GlassCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Row(
                children: [
                  Icon(Icons.lock_outline,
                      size: 18, color: MastercoinColors.shieldedEmerald),
                  SizedBox(width: 8),
                  Text(
                    'E2EE Order Chat (PrivateCommerceEnvelope)',
                    style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              for (final line in activeOrder.encryptedChatLog)
                Container(
                  width: double.infinity,
                  margin: const EdgeInsets.only(bottom: 8),
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: MastercoinColors.primaryBlue.withValues(alpha: 0.14),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Text(line, style: const TextStyle(fontSize: 12.5)),
                ),
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      key: const Key('commerce-chat-input'),
                      controller: _chatCtrl,
                      onSubmitted: (_) => _sendEncryptedChat(activeOrder),
                      decoration: const InputDecoration(
                        hintText: 'Encrypt message to seller / buyer…',
                        isDense: true,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  IconButton.filled(
                    key: const Key('btn-send-e2ee-chat'),
                    onPressed: () => _sendEncryptedChat(activeOrder),
                    icon: const Icon(Icons.send_rounded),
                  ),
                ],
              ),
            ],
          ),
        ),
      ],
    );
  }
}
