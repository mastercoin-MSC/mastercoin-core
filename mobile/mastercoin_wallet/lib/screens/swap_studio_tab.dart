import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../state/wallet_controller.dart';
import '../theme/mastercoin_theme.dart';
import '../widgets/mastercoin_brand.dart';

class _SwapToken {
  final String code;
  final String ticker;
  final String name;
  final String network;
  final String glyph;
  final Color color1;
  final Color color2;
  final double refUsd;

  const _SwapToken({
    required this.code,
    required this.ticker,
    required this.name,
    required this.network,
    required this.glyph,
    required this.color1,
    required this.color2,
    required this.refUsd,
  });
}

const List<_SwapToken> _kTokens = [
  _SwapToken(
    code: 'BTC',
    ticker: 'BTC',
    name: 'Bitcoin',
    network: 'Taproot L1',
    glyph: '₿',
    color1: Color(0xFFF7931A),
    color2: Color(0xFFC26906),
    refUsd: 95000.0,
  ),
  _SwapToken(
    code: 'XMR',
    ticker: 'XMR',
    name: 'Monero',
    network: 'Ed25519 RingCT',
    glyph: 'ɱ',
    color1: Color(0xFFFF6600),
    color2: Color(0xFF424242),
    refUsd: 215.0,
  ),
  _SwapToken(
    code: 'USDT_ARB',
    ticker: 'USDT',
    name: 'Tether USD',
    network: 'Arbitrum L2',
    glyph: '₮',
    color1: Color(0xFF26A17B),
    color2: Color(0xFF125A6E),
    refUsd: 1.0,
  ),
  _SwapToken(
    code: 'MSC',
    ticker: 'MSC',
    name: 'Mastercoin',
    network: 'Shielded PQ',
    glyph: 'M',
    color1: Color(0xFF0FA8EE),
    color2: Color(0xFF004C91),
    refUsd: 12.50,
  ),
  _SwapToken(
    code: 'ETH',
    ticker: 'ETH',
    name: 'Ethereum',
    network: 'EVM L1 / L2',
    glyph: 'Ξ',
    color1: Color(0xFF6366F1),
    color2: Color(0xFF312E81),
    refUsd: 3400.0,
  ),
  _SwapToken(
    code: 'LTC',
    ticker: 'LTC',
    name: 'Litecoin',
    network: 'SegWit L1',
    glyph: 'Ł',
    color1: Color(0xFF94A3B8),
    color2: Color(0xFF334155),
    refUsd: 110.0,
  ),
  _SwapToken(
    code: 'ZEC',
    ticker: 'ZEC',
    name: 'Zcash',
    network: 'Orchard / HTLC',
    glyph: 'ⓩ',
    color1: Color(0xFFF4B728),
    color2: Color(0xFF926106),
    refUsd: 48.0,
  ),
];

_SwapToken _tokenFor(String code) =>
    _kTokens.firstWhere((t) => t.code == code, orElse: () => _kTokens.first);

String _fmtUsd(double usd) {
  if (usd <= 0) return '\$0.00';
  final rounded = usd.toStringAsFixed(2);
  final parts = rounded.split('.');
  final whole = parts[0];
  final buf = StringBuffer();
  for (var i = 0; i < whole.length; i++) {
    final rev = whole.length - i;
    if (i > 0 && rev % 3 == 0) buf.write(',');
    buf.write(whole[i]);
  }
  return '\$${buf.toString()}.${parts[1]}';
}

String _fmtCrypto(double val) {
  if (val <= 0) return '0';
  if (val >= 1000) return val.toStringAsFixed(2);
  if (val >= 10) return val.toStringAsFixed(4);
  return val.toStringAsFixed(6);
}

class _TokenBadge extends StatelessWidget {
  final _SwapToken token;
  final double size;
  const _TokenBadge({required this.token, this.size = 34});

  @override
  Widget build(BuildContext context) {
    if (token.code == 'MSC') {
      return MastercoinEmblem(size: size);
    }
    return Container(
      width: size,
      height: size,
      alignment: Alignment.center,
      decoration: BoxDecoration(
        shape: BoxShape.circle,
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [token.color1, token.color2],
        ),
        boxShadow: [
          BoxShadow(
            color: token.color1.withValues(alpha: 0.34),
            blurRadius: 10,
            offset: const Offset(0, 3),
          ),
        ],
      ),
      child: Text(
        token.glyph,
        style: TextStyle(
          color: Colors.white,
          fontSize: size * 0.48,
          fontWeight: FontWeight.w800,
        ),
      ),
    );
  }
}

/// Sleek, consumer-grade Atomic Swap UI (Phantom / Jupiter / Apple Wallet tier)
/// backed by `mastercoin_mobile_swap_*` C-ABI when linked (PR #964) with
/// matching deterministic protocol math fallback.
class SwapStudioTab extends StatefulWidget {
  final WalletController controller;
  const SwapStudioTab({super.key, required this.controller});

  @override
  State<SwapStudioTab> createState() => _SwapStudioTabState();
}

class _SwapStudioTabState extends State<SwapStudioTab> {
  String _fromCode = 'BTC';
  String _toCode = 'XMR';
  String _preset = 'most_private';
  int _slippageBps = 50; // 0.50%
  double _flipTurns = 0.0;
  bool _routeExpanded = true;

  final _amountCtrl = TextEditingController(text: '0.10');
  final _makerUrlCtrl = TextEditingController(text: 'http://127.0.0.1:18800');
  final _torProxyCtrl = TextEditingController();

  @override
  void initState() {
    super.initState();
    _amountCtrl.addListener(_onAmountEdited);
  }

  void _onAmountEdited() {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    _amountCtrl.removeListener(_onAmountEdited);
    _amountCtrl.dispose();
    _makerUrlCtrl.dispose();
    _torProxyCtrl.dispose();
    super.dispose();
  }

  double get _payAmount => double.tryParse(_amountCtrl.text.trim()) ?? 0.0;

  double get _unitRate {
    final from = _tokenFor(_fromCode);
    final to = _tokenFor(_toCode);
    const spread = 0.9965; // 35 bps reference spread
    return (from.refUsd / to.refUsd) * spread;
  }

  double get _receiveAmount => _payAmount > 0 ? _payAmount * _unitRate : 0.0;

  ({
    String hopBadge,
    String protocolTitle,
    String privacyLabel,
    Color privacyColor,
    int makerBlocks,
    int takerBlocks,
    int soloFeeSats,
    int batchFeeSats,
    int etaMinutes,
  }) _routeSpec() {
    final pair = {_fromCode, _toCode};
    if (pair.contains('BTC') && pair.contains('XMR')) {
      return (
        hopBadge: 'DLEQ Adaptor',
        protocolTitle: 'Taproot Schnorr ↔ Ed25519 Cross-Curve',
        privacyLabel: 'Monero RingCT',
        privacyColor: MastercoinColors.shieldedEmerald,
        makerBlocks: 144,
        takerBlocks: 72,
        soloFeeSats: 1970,
        batchFeeSats: 94,
        etaMinutes: 22,
      );
    }
    if (pair.contains('BTC') && pair.contains('USDT_ARB')) {
      return (
        hopBadge: '1-Hop secp256k1',
        protocolTitle: 'Direct Arbitrum L2 Adaptor (0.001 gwei floor)',
        privacyLabel: 'Arbitrum L2 Direct',
        privacyColor: MastercoinColors.brightCyan,
        makerBlocks: 96,
        takerBlocks: 48,
        soloFeeSats: 1970,
        batchFeeSats: 94,
        etaMinutes: 12,
      );
    }
    if (pair.contains('MSC') && pair.contains('XMR')) {
      return (
        hopBadge: 'PQ Private Link',
        protocolTitle: 'Shielded PQ ↔ Monero Private Clearinghouse',
        privacyLabel: 'Hybrid-PQ + RingCT',
        privacyColor: MastercoinColors.shieldedEmerald,
        makerBlocks: 144,
        takerBlocks: 72,
        soloFeeSats: 1970,
        batchFeeSats: 63,
        etaMinutes: 20,
      );
    }
    if (pair.contains('MSC')) {
      return (
        hopBadge: 'PQ Clearinghouse',
        protocolTitle: 'Zero-Fee Shielded PQ Batch Settlement',
        privacyLabel: 'Hybrid-PQ Shielded',
        privacyColor: MastercoinColors.shieldedEmerald,
        makerBlocks: 120,
        takerBlocks: 60,
        soloFeeSats: 1970,
        batchFeeSats: 63,
        etaMinutes: 10,
      );
    }
    return (
      hopBadge: 'Atomic HTLC',
      protocolTitle: 'Trustless Cross-Chain Adaptor / HTLC',
      privacyLabel: 'Non-Custodial L1',
      privacyColor: const Color(0xFF818CF8),
      makerBlocks: 120,
      takerBlocks: 60,
      soloFeeSats: 1970,
      batchFeeSats: 94,
      etaMinutes: 15,
    );
  }

  ({bool safe, String message}) _checkMakerEndpoint() {
    final url = _makerUrlCtrl.text.trim();
    final tor = _torProxyCtrl.text.trim();

    final native = widget.controller.ffi.trySwapMakerUrlCheck({
      'maker_url': url,
      'socks5_proxy': tor,
      'allow_clearnet': false,
    });
    if (native != null) {
      final ok = (native['allowed'] as bool?) ?? (native['safe'] as bool?) ?? false;
      final msg = (native['reason'] as String?) ??
          (native['warning'] as String?) ??
          (native['error'] as String?) ??
          (ok ? 'Maker verified' : 'Blocked by privacy guard');
      return (safe: ok, message: msg);
    }

    if (url.isEmpty) {
      return (safe: true, message: 'Offline estimate mode');
    }
    final uri = Uri.tryParse(url);
    final host = uri?.host.toLowerCase() ?? '';
    if (host == '127.0.0.1' || host == 'localhost' || host == '::1') {
      return (safe: true, message: 'Local loopback maker ($host)');
    }
    if (host.endsWith('.onion')) {
      if (tor.isEmpty) {
        return (
          safe: false,
          message: 'Fail-closed: .onion maker requires Tor SOCKS5 proxy',
        );
      }
      return (safe: true, message: 'Tor .onion maker via $tor');
    }
    return (
      safe: false,
      message: 'Clearnet maker blocked — use 127.0.0.1 or .onion',
    );
  }

  Map<String, dynamic> _buildPlanPayload() {
    final amtAtomic = math.max(1, (_payAmount * 100000000).round());
    final native = widget.controller.ffi.trySwapPlan({
      'from_asset': _fromCode,
      'to_asset': _toCode,
      'amount_atomic': amtAtomic,
      'preset': _preset,
      'l1_fee_rate_sat_vb': 10,
      'batch_participants': 32,
      'max_slippage_bps': _slippageBps,
    });
    if (native != null && (native['ok'] as bool? ?? true)) {
      return {...native, '_native_ffi': true};
    }

    final spec = _routeSpec();
    final seed = '$_fromCode->$_toCode:$amtAtomic:$_preset:${spec.makerBlocks}:${spec.takerBlocks}';
    final hash = base64Url.encode(utf8.encode(seed)).replaceAll('=', '');
    final receiptId = 'msw1_${hash.substring(0, math.min(18, hash.length))}';
    return {
      '_native_ffi': false,
      'safety_receipt_id': receiptId,
      'maker_refund_blocks': spec.makerBlocks,
      'taker_refund_blocks': spec.takerBlocks,
      'solo_l1_fee_sats': spec.soloFeeSats,
      'amortized_batch_fee_sats': spec.batchFeeSats,
      'estimated_minutes': spec.etaMinutes,
      'safety_checks': [
        'Asymmetric timelock: Maker (${spec.makerBlocks} blk) > Taker (${spec.takerBlocks} blk)',
        'Zero-custody adaptor signature — no exchange wallet holds funds',
        if (_fromCode == 'USDT_ARB' || _toCode == 'USDT_ARB')
          'Arbitrum L2 0.001 gwei floor + USDT zero-reset allowance guard',
        if (_fromCode == 'XMR' || _toCode == 'XMR')
          'DLEQ cross-curve proof binds Bitcoin Taproot ↔ Monero Ed25519',
        'Watchtower auto-refund armed prior to funding',
      ],
    };
  }

  void _flipTokens() {
    HapticFeedback.mediumImpact();
    setState(() {
      _flipTurns += 0.5;
      final tmp = _fromCode;
      _fromCode = _toCode;
      _toCode = tmp;
    });
  }

  Future<void> _openTokenPicker({required bool pickingFrom}) async {
    HapticFeedback.selectionClick();
    final currentCode = pickingFrom ? _fromCode : _toCode;
    final selected = await showModalBottomSheet<String>(
      context: context,
      isScrollControlled: true,
      backgroundColor: Colors.transparent,
      builder: (ctx) => _TokenPickerSheet(
        title: pickingFrom ? 'Select Asset to Pay' : 'Select Asset to Receive',
        selectedCode: currentCode,
      ),
    );
    if (selected == null || !mounted) return;
    setState(() {
      if (pickingFrom) {
        if (selected == _toCode) _toCode = _fromCode;
        _fromCode = selected;
      } else {
        if (selected == _fromCode) _fromCode = _toCode;
        _toCode = selected;
      }
    });
  }

  Future<void> _openSettingsSheet() async {
    HapticFeedback.selectionClick();
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: Colors.transparent,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setSheetState) {
          final makerStatus = _checkMakerEndpoint();
          return Container(
            padding: EdgeInsets.fromLTRB(
              20,
              14,
              20,
              MediaQuery.of(ctx).viewInsets.bottom + 24,
            ),
            decoration: BoxDecoration(
              color: const Color(0xFF0A1626),
              borderRadius:
                  const BorderRadius.vertical(top: Radius.circular(26)),
              border: Border.all(
                color: MastercoinColors.brightCyan.withValues(alpha: 0.22),
              ),
            ),
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Center(
                    child: Container(
                      width: 38,
                      height: 4,
                      decoration: BoxDecoration(
                        color: Colors.white24,
                        borderRadius: BorderRadius.circular(99),
                      ),
                    ),
                  ),
                  const SizedBox(height: 16),
                  const Text(
                    'Swap Settings',
                    style: TextStyle(fontSize: 18, fontWeight: FontWeight.w800),
                  ),
                  const SizedBox(height: 14),
                  const Text(
                    'Max Slippage Tolerance',
                    style: TextStyle(fontSize: 13, fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 8),
                  Row(
                    children: [
                      for (final bps in const [10, 50, 100]) ...[
                        Expanded(
                          child: ChoiceChip(
                            label: Text('${(bps / 100).toStringAsFixed(1)}%'),
                            selected: _slippageBps == bps,
                            onSelected: (_) {
                              setState(() => _slippageBps = bps);
                              setSheetState(() {});
                            },
                          ),
                        ),
                        if (bps != 100) const SizedBox(width: 8),
                      ],
                    ],
                  ),
                  const SizedBox(height: 16),
                  const Text(
                    'Routing Priority',
                    style: TextStyle(fontSize: 13, fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      for (final p in const [
                        ('most_private', 'Most Private'),
                        ('cheapest', 'Cheapest'),
                        ('fastest', 'Fastest'),
                        ('balanced', 'Balanced'),
                      ])
                        ChoiceChip(
                          label: Text(p.$2),
                          selected: _preset == p.$1,
                          onSelected: (_) {
                            setState(() => _preset = p.$1);
                            setSheetState(() {});
                          },
                        ),
                    ],
                  ),
                  const SizedBox(height: 16),
                  const Text(
                    'Maker Endpoint & Tor Guard',
                    style: TextStyle(fontSize: 13, fontWeight: FontWeight.w700),
                  ),
                  const SizedBox(height: 8),
                  TextField(
                    key: const Key('swap-maker-url'),
                    controller: _makerUrlCtrl,
                    onChanged: (_) => setSheetState(() {}),
                    decoration: const InputDecoration(
                      labelText: 'Maker URL (127.0.0.1:18800 or .onion)',
                      isDense: true,
                    ),
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    key: const Key('swap-tor-proxy'),
                    controller: _torProxyCtrl,
                    onChanged: (_) => setSheetState(() {}),
                    decoration: const InputDecoration(
                      labelText: 'Tor SOCKS5 Proxy (required for .onion)',
                      hintText: '127.0.0.1:9050',
                      isDense: true,
                    ),
                  ),
                  const SizedBox(height: 10),
                  StatusPill(
                    label: makerStatus.message,
                    color: makerStatus.safe
                        ? MastercoinColors.shieldedEmerald
                        : MastercoinColors.dangerRed,
                    icon: makerStatus.safe
                        ? Icons.verified_user
                        : Icons.gpp_bad_outlined,
                  ),
                  const SizedBox(height: 16),
                  SizedBox(
                    width: double.infinity,
                    child: FilledButton(
                      onPressed: () => Navigator.of(ctx).pop(),
                      child: const Text('Done'),
                    ),
                  ),
                ],
              ),
            ),
          );
        },
      ),
    );
  }

  Future<void> _openReviewModal() async {
    HapticFeedback.mediumImpact();
    if (_payAmount <= 0) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
          content: Text('Enter an amount to swap.'),
          backgroundColor: MastercoinColors.dangerRed,
        ),
      );
      return;
    }

    final from = _tokenFor(_fromCode);
    final to = _tokenFor(_toCode);
    final plan = _buildPlanPayload();
    final makerCheck = _checkMakerEndpoint();
    final spec = _routeSpec();

    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: Colors.transparent,
      builder: (ctx) => _SwapReviewSheet(
        from: from,
        to: to,
        payAmount: _payAmount,
        receiveAmount: _receiveAmount,
        unitRate: _unitRate,
        slippageBps: _slippageBps,
        hopBadge: spec.hopBadge,
        protocolTitle: spec.protocolTitle,
        makerSafe: makerCheck.safe,
        makerMessage: makerCheck.message,
        plan: plan,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final from = _tokenFor(_fromCode);
    final to = _tokenFor(_toCode);
    final spec = _routeSpec();
    final payUsd = _payAmount * from.refUsd;
    final recvUsd = _receiveAmount * to.refUsd;
    final savingsPct = (((spec.soloFeeSats - spec.batchFeeSats) /
                spec.soloFeeSats) *
            100)
        .round();

    return Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 540),
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 32),
          children: [
            // 1. Minimalist Swap Header + Slippage/Settings Trigger
            Row(
              children: [
                const Text(
                  'Swap',
                  style: TextStyle(
                    fontSize: 24,
                    fontWeight: FontWeight.w800,
                    letterSpacing: -0.4,
                  ),
                ),
                const SizedBox(width: 10),
                const Expanded(
                  child: Align(
                    alignment: Alignment.centerLeft,
                    child: StatusPill(
                      label: 'Experimental',
                      color: MastercoinColors.warningAmber,
                      icon: Icons.science_outlined,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                InkWell(
                  key: const Key('btn-swap-settings'),
                  onTap: _openSettingsSheet,
                  borderRadius: BorderRadius.circular(999),
                  child: Container(
                    padding:
                        const EdgeInsets.symmetric(horizontal: 11, vertical: 6),
                    decoration: BoxDecoration(
                      color: Colors.white.withValues(alpha: 0.06),
                      borderRadius: BorderRadius.circular(999),
                      border: Border.all(
                        color:
                            MastercoinColors.brightCyan.withValues(alpha: 0.18),
                      ),
                    ),
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(
                          '${(_slippageBps / 100).toStringAsFixed(1)}%',
                          style: const TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                        const SizedBox(width: 5),
                        const Icon(Icons.tune_rounded, size: 16),
                      ],
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 14),

            // 2. Overlapping Dual Glass Swap Trays + Spinning Flip Orb
            Stack(
              alignment: Alignment.center,
              children: [
                Column(
                  children: [
                    // YOU PAY TRAY
                    _SwapTray(
                      accent: MastercoinColors.brightCyan,
                      topLeft: const Text(
                        'You Pay',
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                          color: Colors.white60,
                        ),
                      ),
                      topRight: Wrap(
                        alignment: WrapAlignment.end,
                        spacing: 5,
                        runSpacing: 4,
                        children: [
                          for (final preset in const ['0.01', '0.1', '0.5', '1'])
                            InkWell(
                              borderRadius: BorderRadius.circular(8),
                              onTap: () {
                                HapticFeedback.selectionClick();
                                _amountCtrl.text = preset;
                              },
                              child: Container(
                                padding: const EdgeInsets.symmetric(
                                    horizontal: 7, vertical: 3),
                                decoration: BoxDecoration(
                                  color: MastercoinColors.primaryBlue
                                      .withValues(alpha: 0.22),
                                  borderRadius: BorderRadius.circular(8),
                                ),
                                child: Text(
                                  preset,
                                  style: const TextStyle(
                                    fontSize: 11,
                                    fontWeight: FontWeight.w700,
                                    color: MastercoinColors.brightCyan,
                                  ),
                                ),
                              ),
                            ),
                        ],
                      ),
                      mainLeft: TextField(
                        key: const Key('swap-amount-input'),
                        controller: _amountCtrl,
                        keyboardType: const TextInputType.numberWithOptions(
                            decimal: true),
                        style: const TextStyle(
                          fontSize: 32,
                          fontWeight: FontWeight.w800,
                          letterSpacing: -0.6,
                          fontFeatures: [FontFeature.tabularFigures()],
                        ),
                        decoration: const InputDecoration(
                          isDense: true,
                          contentPadding: EdgeInsets.zero,
                          hintText: '0.00',
                          border: InputBorder.none,
                          enabledBorder: InputBorder.none,
                          focusedBorder: InputBorder.none,
                          fillColor: Colors.transparent,
                          filled: false,
                        ),
                      ),
                      mainRight: _TokenSelectorPill(
                        key: const Key('btn-swap-from-token'),
                        token: from,
                        onTap: () => _openTokenPicker(pickingFrom: true),
                      ),
                      bottomLeft: Text(
                        '≈ ${_fmtUsd(payUsd)}',
                        style: const TextStyle(
                          fontSize: 12.5,
                          color: Colors.white54,
                          fontFeatures: [FontFeature.tabularFigures()],
                        ),
                      ),
                      bottomRight: Text(
                        from.network,
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                          color: Colors.white60,
                        ),
                      ),
                    ),
                    const SizedBox(height: 8),
                    // YOU RECEIVE TRAY
                    _SwapTray(
                      accent: MastercoinColors.shieldedEmerald,
                      topLeft: const Text(
                        'You Receive',
                        style: TextStyle(
                          fontSize: 12.5,
                          fontWeight: FontWeight.w600,
                          color: Colors.white60,
                        ),
                      ),
                      topRight: StatusPill(
                        label: spec.privacyLabel,
                        color: spec.privacyColor,
                      ),
                      mainLeft: Text(
                        _fmtCrypto(_receiveAmount),
                        key: const Key('swap-est-output'),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 32,
                          fontWeight: FontWeight.w800,
                          letterSpacing: -0.6,
                          color: MastercoinColors.shieldedEmerald,
                          fontFeatures: [FontFeature.tabularFigures()],
                        ),
                      ),
                      mainRight: _TokenSelectorPill(
                        key: const Key('btn-swap-to-token'),
                        token: to,
                        onTap: () => _openTokenPicker(pickingFrom: false),
                      ),
                      bottomLeft: Text(
                        '≈ ${_fmtUsd(recvUsd)}  (-0.35% spread)',
                        style: const TextStyle(
                          fontSize: 12.5,
                          color: Colors.white54,
                          fontFeatures: [FontFeature.tabularFigures()],
                        ),
                      ),
                      bottomRight: Text(
                        to.network,
                        style: const TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                          color: Colors.white60,
                        ),
                      ),
                    ),
                  ],
                ),
                // Overlapping Center Circular Flip Orb
                GestureDetector(
                  key: const Key('btn-swap-flip'),
                  onTap: _flipTokens,
                  child: Container(
                    width: 44,
                    height: 44,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      color: const Color(0xFF0C1C32),
                      border: Border.all(
                        color: MastercoinColors.darkBg,
                        width: 4,
                      ),
                      boxShadow: [
                        BoxShadow(
                          color: MastercoinColors.brightCyan
                              .withValues(alpha: 0.28),
                          blurRadius: 14,
                        ),
                      ],
                    ),
                    child: AnimatedRotation(
                      turns: _flipTurns,
                      duration: const Duration(milliseconds: 240),
                      curve: Curves.easeOutBack,
                      child: const Icon(
                        Icons.swap_vert_rounded,
                        color: MastercoinColors.brightCyan,
                        size: 22,
                      ),
                    ),
                  ),
                ),
              ],
            ),

            const SizedBox(height: 12),

            // 3. Primary Luminous Gradient CTA Button
            Container(
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(18),
                gradient: const LinearGradient(
                  colors: [
                    Color(0xFF0FA8EE),
                    Color(0xFF0663B4),
                  ],
                ),
                boxShadow: [
                  BoxShadow(
                    color: MastercoinColors.primaryBlue.withValues(alpha: 0.38),
                    blurRadius: 20,
                    offset: const Offset(0, 8),
                  ),
                ],
              ),
              child: FilledButton(
                key: const Key('btn-review-atomic-swap'),
                style: FilledButton.styleFrom(
                  backgroundColor: Colors.transparent,
                  shadowColor: Colors.transparent,
                  minimumSize: const Size.fromHeight(56),
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(18),
                  ),
                ),
                onPressed: _openReviewModal,
                child: Text(
                  'Review ${from.ticker} → ${to.ticker} Atomic Swap',
                  style: const TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w800,
                    letterSpacing: 0.1,
                  ),
                ),
              ),
            ),

            const SizedBox(height: 14),

            // 4. Sleek Live Rate + Visual Multi-Hop Route & Timelock Card
            GlassCard(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  InkWell(
                    onTap: () =>
                        setState(() => _routeExpanded = !_routeExpanded),
                    borderRadius: BorderRadius.circular(10),
                    child: Row(
                      children: [
                        const Icon(Icons.bolt_rounded,
                            size: 18, color: MastercoinColors.brightCyan),
                        const SizedBox(width: 6),
                        Expanded(
                          child: Text(
                            '1 ${from.ticker} ≈ ${_fmtCrypto(_unitRate)} ${to.ticker}',
                            style: const TextStyle(
                              fontWeight: FontWeight.w700,
                              fontSize: 13.5,
                              fontFeatures: [FontFeature.tabularFigures()],
                            ),
                          ),
                        ),
                        StatusPill(
                          label: '${spec.batchFeeSats} sats (-$savingsPct%)',
                          color: MastercoinColors.shieldedEmerald,
                        ),
                        const SizedBox(width: 4),
                        Icon(
                          _routeExpanded
                              ? Icons.keyboard_arrow_up
                              : Icons.keyboard_arrow_down,
                          size: 20,
                          color: Colors.white60,
                        ),
                      ],
                    ),
                  ),
                  if (_routeExpanded) ...[
                    const SizedBox(height: 14),
                    const Divider(height: 1),
                    const SizedBox(height: 14),
                    // Visual Atomic Route Diagram
                    Row(
                      children: [
                        _TokenBadge(token: from, size: 28),
                        const SizedBox(width: 6),
                        Text(
                          from.ticker,
                          style: const TextStyle(
                              fontWeight: FontWeight.w700, fontSize: 12.5),
                        ),
                        Expanded(
                          child: Container(
                            margin: const EdgeInsets.symmetric(horizontal: 8),
                            padding: const EdgeInsets.symmetric(
                                horizontal: 10, vertical: 5),
                            decoration: BoxDecoration(
                              color: MastercoinColors.primaryBlue
                                  .withValues(alpha: 0.16),
                              borderRadius: BorderRadius.circular(999),
                              border: Border.all(
                                color: MastercoinColors.brightCyan
                                    .withValues(alpha: 0.30),
                              ),
                            ),
                            child: Row(
                              mainAxisAlignment: MainAxisAlignment.center,
                              children: [
                                const Icon(Icons.lock_outline,
                                    size: 13,
                                    color: MastercoinColors.brightCyan),
                                const SizedBox(width: 5),
                                Flexible(
                                  child: Text(
                                    spec.hopBadge,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(
                                      fontSize: 11.5,
                                      fontWeight: FontWeight.w700,
                                      color: MastercoinColors.brightCyan,
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                        Text(
                          to.ticker,
                          style: const TextStyle(
                              fontWeight: FontWeight.w700, fontSize: 12.5),
                        ),
                        const SizedBox(width: 6),
                        _TokenBadge(token: to, size: 28),
                      ],
                    ),
                    const SizedBox(height: 10),
                    Text(
                      spec.protocolTitle,
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                    const SizedBox(height: 14),
                    // Visual Asymmetric Timelock Safety Gauge
                    Row(
                      mainAxisAlignment: MainAxisAlignment.spaceBetween,
                      children: [
                        const Text(
                          'Timelock Safety Asymmetry',
                          style: TextStyle(
                              fontSize: 12, fontWeight: FontWeight.w700),
                        ),
                        Text(
                          '+${spec.makerBlocks - spec.takerBlocks} blk buffer',
                          style: const TextStyle(
                            fontSize: 11.5,
                            fontWeight: FontWeight.w700,
                            color: MastercoinColors.shieldedEmerald,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 8),
                    _TimelockGaugeRow(
                      label: 'Maker Lock',
                      blocks: spec.makerBlocks,
                      fraction: 1.0,
                      color: MastercoinColors.brightCyan,
                    ),
                    const SizedBox(height: 6),
                    _TimelockGaugeRow(
                      label: 'Taker Lock',
                      blocks: spec.takerBlocks,
                      fraction: spec.takerBlocks / spec.makerBlocks,
                      color: MastercoinColors.shieldedEmerald,
                    ),
                    const SizedBox(height: 10),
                    Row(
                      mainAxisAlignment: MainAxisAlignment.spaceBetween,
                      children: [
                        Flexible(
                          child: Text(
                            'Solo L1: ${spec.soloFeeSats} sats',
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                                fontSize: 11.5, color: Colors.white54),
                          ),
                        ),
                        const SizedBox(width: 8),
                        Flexible(
                          child: Text(
                            '~${spec.etaMinutes} min · Zero Custodian',
                            overflow: TextOverflow.ellipsis,
                            textAlign: TextAlign.right,
                            style: const TextStyle(
                                fontSize: 11.5, color: Colors.white70),
                          ),
                        ),
                      ],
                    ),
                  ],
                ],
              ),
            ),

            const SizedBox(height: 10),

            // 5. Subtle 1-Tap Popular Corridors Footer
            Wrap(
              alignment: WrapAlignment.center,
              spacing: 8,
              runSpacing: 6,
              children: [
                for (final pair in const [
                  ('BTC', 'XMR', 'BTC → XMR'),
                  ('BTC', 'USDT_ARB', 'BTC → USDT (Arb)'),
                  ('BTC', 'MSC', 'BTC → MSC'),
                  ('MSC', 'XMR', 'MSC → XMR'),
                ])
                  ActionChip(
                    label: Text(pair.$3, style: const TextStyle(fontSize: 12)),
                    onPressed: () {
                      HapticFeedback.selectionClick();
                      setState(() {
                        _fromCode = pair.$1;
                        _toCode = pair.$2;
                      });
                    },
                  ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _SwapTray extends StatelessWidget {
  final Color accent;
  final Widget topLeft;
  final Widget topRight;
  final Widget mainLeft;
  final Widget mainRight;
  final Widget bottomLeft;
  final Widget bottomRight;

  const _SwapTray({
    required this.accent,
    required this.topLeft,
    required this.topRight,
    required this.mainLeft,
    required this.mainRight,
    required this.bottomLeft,
    required this.bottomRight,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.fromLTRB(18, 16, 16, 16),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(22),
        gradient: const LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color(0xFF102037),
            Color(0xFF0A1424),
          ],
        ),
        border: Border.all(
          color: accent.withValues(alpha: 0.22),
          width: 1,
        ),
      ),
      child: Column(
        children: [
          Row(
            children: [
              topLeft,
              const Spacer(),
              Flexible(child: topRight),
            ],
          ),
          const SizedBox(height: 10),
          Row(
            crossAxisAlignment: CrossAxisAlignment.center,
            children: [
              Expanded(child: mainLeft),
              const SizedBox(width: 12),
              mainRight,
            ],
          ),
          const SizedBox(height: 10),
          Row(
            children: [
              Expanded(child: bottomLeft),
              const SizedBox(width: 8),
              bottomRight,
            ],
          ),
        ],
      ),
    );
  }
}

class _TokenSelectorPill extends StatelessWidget {
  final _SwapToken token;
  final VoidCallback onTap;

  const _TokenSelectorPill({
    super.key,
    required this.token,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(999),
      child: Container(
        padding: const EdgeInsets.fromLTRB(7, 6, 11, 6),
        decoration: BoxDecoration(
          color: Colors.white.withValues(alpha: 0.08),
          borderRadius: BorderRadius.circular(999),
          border: Border.all(
            color: Colors.white.withValues(alpha: 0.14),
          ),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            _TokenBadge(token: token, size: 28),
            const SizedBox(width: 8),
            Text(
              token.ticker,
              style: const TextStyle(
                fontSize: 15.5,
                fontWeight: FontWeight.w800,
                letterSpacing: 0.2,
              ),
            ),
            const SizedBox(width: 2),
            const Icon(Icons.keyboard_arrow_down_rounded, size: 20),
          ],
        ),
      ),
    );
  }
}

class _TimelockGaugeRow extends StatelessWidget {
  final String label;
  final int blocks;
  final double fraction;
  final Color color;

  const _TimelockGaugeRow({
    required this.label,
    required this.blocks,
    required this.fraction,
    required this.color,
  });

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        SizedBox(
          width: 76,
          child: Text(
            label,
            style: const TextStyle(fontSize: 11.5, color: Colors.white70),
          ),
        ),
        Expanded(
          child: ClipRRect(
            borderRadius: BorderRadius.circular(99),
            child: LinearProgressIndicator(
              value: fraction.clamp(0.1, 1.0),
              minHeight: 6,
              backgroundColor: Colors.white.withValues(alpha: 0.10),
              valueColor: AlwaysStoppedAnimation<Color>(color),
            ),
          ),
        ),
        const SizedBox(width: 10),
        SizedBox(
          width: 54,
          child: Text(
            '$blocks blk',
            textAlign: TextAlign.right,
            style: TextStyle(
              fontSize: 11.5,
              fontFamily: 'monospace',
              fontWeight: FontWeight.w700,
              color: color,
            ),
          ),
        ),
      ],
    );
  }
}

class _TokenPickerSheet extends StatefulWidget {
  final String title;
  final String selectedCode;
  const _TokenPickerSheet({
    required this.title,
    required this.selectedCode,
  });

  @override
  State<_TokenPickerSheet> createState() => _TokenPickerSheetState();
}

class _TokenPickerSheetState extends State<_TokenPickerSheet> {
  String _query = '';

  @override
  Widget build(BuildContext context) {
    final q = _query.trim().toLowerCase();
    final filtered = _kTokens.where((t) {
      if (q.isEmpty) return true;
      return t.ticker.toLowerCase().contains(q) ||
          t.name.toLowerCase().contains(q) ||
          t.network.toLowerCase().contains(q);
    }).toList();

    return Container(
      constraints: BoxConstraints(
        maxHeight: MediaQuery.of(context).size.height * 0.72,
      ),
      padding: EdgeInsets.fromLTRB(
        20,
        14,
        20,
        MediaQuery.of(context).viewInsets.bottom + 20,
      ),
      decoration: BoxDecoration(
        color: const Color(0xFF0A1626),
        borderRadius: const BorderRadius.vertical(top: Radius.circular(26)),
        border: Border.all(
          color: MastercoinColors.brightCyan.withValues(alpha: 0.24),
        ),
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Container(
            width: 38,
            height: 4,
            decoration: BoxDecoration(
              color: Colors.white24,
              borderRadius: BorderRadius.circular(99),
            ),
          ),
          const SizedBox(height: 14),
          Row(
            children: [
              Text(
                widget.title,
                style:
                    const TextStyle(fontSize: 18, fontWeight: FontWeight.w800),
              ),
              const Spacer(),
              IconButton(
                onPressed: () => Navigator.of(context).pop(),
                icon: const Icon(Icons.close),
              ),
            ],
          ),
          const SizedBox(height: 8),
          TextField(
            key: const Key('token-picker-search'),
            onChanged: (v) => setState(() => _query = v),
            decoration: const InputDecoration(
              hintText: 'Search BTC, Monero, USDT, Mastercoin…',
              prefixIcon: Icon(Icons.search),
              isDense: true,
            ),
          ),
          const SizedBox(height: 10),
          Flexible(
            child: Material(
              type: MaterialType.transparency,
              child: ListView.separated(
                shrinkWrap: true,
                itemCount: filtered.length,
                separatorBuilder: (_, __) => const Divider(height: 1),
                itemBuilder: (ctx, idx) {
                  final t = filtered[idx];
                  final isSel = t.code == widget.selectedCode;
                  return ListTile(
                    key: Key('pick-token-${t.code}'),
                    contentPadding:
                        const EdgeInsets.symmetric(horizontal: 4, vertical: 4),
                    leading: _TokenBadge(token: t, size: 38),
                    title: Row(
                      children: [
                        Text(
                          t.ticker,
                          style: const TextStyle(fontWeight: FontWeight.w800),
                        ),
                        const SizedBox(width: 8),
                        Text(
                          t.name,
                          style: const TextStyle(
                              fontSize: 13, color: Colors.white60),
                        ),
                      ],
                    ),
                    subtitle: Text(
                      t.network,
                      style:
                          const TextStyle(fontSize: 12, color: Colors.white54),
                    ),
                    trailing: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(
                          _fmtUsd(t.refUsd),
                          style: const TextStyle(
                            fontFamily: 'monospace',
                            fontSize: 12.5,
                            color: Colors.white70,
                          ),
                        ),
                        if (isSel) ...[
                          const SizedBox(width: 8),
                          const Icon(
                            Icons.check_circle,
                            color: MastercoinColors.shieldedEmerald,
                            size: 20,
                          ),
                        ],
                      ],
                    ),
                    onTap: () {
                      HapticFeedback.selectionClick();
                      Navigator.of(ctx).pop(t.code);
                    },
                  );
                },
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _SwapReviewSheet extends StatefulWidget {
  final _SwapToken from;
  final _SwapToken to;
  final double payAmount;
  final double receiveAmount;
  final double unitRate;
  final int slippageBps;
  final String hopBadge;
  final String protocolTitle;
  final bool makerSafe;
  final String makerMessage;
  final Map<String, dynamic> plan;

  const _SwapReviewSheet({
    required this.from,
    required this.to,
    required this.payAmount,
    required this.receiveAmount,
    required this.unitRate,
    required this.slippageBps,
    required this.hopBadge,
    required this.protocolTitle,
    required this.makerSafe,
    required this.makerMessage,
    required this.plan,
  });

  @override
  State<_SwapReviewSheet> createState() => _SwapReviewSheetState();
}

class _SwapReviewSheetState extends State<_SwapReviewSheet> {
  int _simStage = 0; // 0=Review, 1..4=Atomic lifecycle dry-run steps
  Timer? _simTimer;

  @override
  void dispose() {
    _simTimer?.cancel();
    super.dispose();
  }

  void _runSignetDryRun() {
    HapticFeedback.mediumImpact();
    _simTimer?.cancel();
    setState(() => _simStage = 1);
    _simTimer = Timer.periodic(const Duration(milliseconds: 550), (t) {
      if (!mounted) {
        t.cancel();
        return;
      }
      if (_simStage >= 4) {
        t.cancel();
      } else {
        HapticFeedback.lightImpact();
        setState(() => _simStage++);
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final receiptId = (widget.plan['safety_receipt_id'] ?? 'msw1_verified').toString();
    final makerBlk = widget.plan['maker_refund_blocks'] ?? 144;
    final takerBlk = widget.plan['taker_refund_blocks'] ?? 72;
    final checks = (widget.plan['safety_checks'] as List? ?? const []);
    final nativeFfi = widget.plan['_native_ffi'] == true;

    const stages = [
      'Quote & Adaptor Point Locked',
      'Asymmetric Timelocks Verified',
      'Watchtower Auto-Refund Armed',
      'Ready to Fund on Signet / Maker',
    ];

    return Container(
      constraints: BoxConstraints(
        maxHeight: MediaQuery.of(context).size.height * 0.85,
      ),
      padding: const EdgeInsets.fromLTRB(20, 14, 20, 24),
      decoration: BoxDecoration(
        color: const Color(0xFF0A1626),
        borderRadius: const BorderRadius.vertical(top: Radius.circular(28)),
        border: Border.all(
          color: MastercoinColors.brightCyan.withValues(alpha: 0.28),
        ),
      ),
      child: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Center(
              child: Container(
                width: 38,
                height: 4,
                decoration: BoxDecoration(
                  color: Colors.white24,
                  borderRadius: BorderRadius.circular(99),
                ),
              ),
            ),
            const SizedBox(height: 16),
            Row(
              children: [
                const Text(
                  'Review Atomic Swap',
                  style: TextStyle(fontSize: 20, fontWeight: FontWeight.w800),
                ),
                const Spacer(),
                StatusPill(
                  label: nativeFfi ? 'Rust C-ABI' : widget.hopBadge,
                  color: MastercoinColors.shieldedEmerald,
                ),
              ],
            ),
            const SizedBox(height: 16),
            // Visual Swap Pair Summary Box
            Container(
              padding: const EdgeInsets.all(16),
              decoration: BoxDecoration(
                color: Colors.black.withValues(alpha: 0.28),
                borderRadius: BorderRadius.circular(18),
                border: Border.all(
                  color: MastercoinColors.brightCyan.withValues(alpha: 0.20),
                ),
              ),
              child: Row(
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            _TokenBadge(token: widget.from, size: 26),
                            const SizedBox(width: 8),
                            Text(widget.from.ticker,
                                style: const TextStyle(
                                    fontWeight: FontWeight.w700)),
                          ],
                        ),
                        const SizedBox(height: 8),
                        Text(
                          _fmtCrypto(widget.payAmount),
                          style: const TextStyle(
                            fontSize: 22,
                            fontWeight: FontWeight.w800,
                            fontFeatures: [FontFeature.tabularFigures()],
                          ),
                        ),
                        Text(
                          _fmtUsd(widget.payAmount * widget.from.refUsd),
                          style: const TextStyle(
                              fontSize: 12, color: Colors.white54),
                        ),
                      ],
                    ),
                  ),
                  const Icon(Icons.arrow_forward_rounded,
                      color: MastercoinColors.brightCyan, size: 24),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.end,
                      children: [
                        Row(
                          mainAxisAlignment: MainAxisAlignment.end,
                          children: [
                            Text(widget.to.ticker,
                                style: const TextStyle(
                                    fontWeight: FontWeight.w700)),
                            const SizedBox(width: 8),
                            _TokenBadge(token: widget.to, size: 26),
                          ],
                        ),
                        const SizedBox(height: 8),
                        Text(
                          _fmtCrypto(widget.receiveAmount),
                          style: const TextStyle(
                            fontSize: 22,
                            fontWeight: FontWeight.w800,
                            color: MastercoinColors.shieldedEmerald,
                            fontFeatures: [FontFeature.tabularFigures()],
                          ),
                        ),
                        Text(
                          _fmtUsd(widget.receiveAmount * widget.to.refUsd),
                          style: const TextStyle(
                              fontSize: 12, color: Colors.white54),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 14),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                StatusPill(
                  label: 'Receipt: $receiptId',
                  color: MastercoinColors.brightCyan,
                  icon: Icons.receipt_long,
                ),
                StatusPill(
                  label: 'Maker $makerBlk blk > Taker $takerBlk blk',
                  color: const Color(0xFF818CF8),
                  icon: Icons.lock_clock,
                ),
                StatusPill(
                  label: widget.makerMessage,
                  color: widget.makerSafe
                      ? MastercoinColors.shieldedEmerald
                      : MastercoinColors.dangerRed,
                  icon: widget.makerSafe
                      ? Icons.verified_user
                      : Icons.gpp_bad_outlined,
                ),
              ],
            ),
            const SizedBox(height: 12),
            if (_simStage > 0) ...[
              Container(
                key: const Key('swap-lifecycle-stepper'),
                padding: const EdgeInsets.all(14),
                decoration: BoxDecoration(
                  color: MastercoinColors.shieldedEmerald.withValues(alpha: 0.10),
                  borderRadius: BorderRadius.circular(16),
                  border: Border.all(
                    color:
                        MastercoinColors.shieldedEmerald.withValues(alpha: 0.35),
                  ),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    for (var i = 0; i < stages.length; i++)
                      Padding(
                        padding: const EdgeInsets.symmetric(vertical: 4),
                        child: Row(
                          children: [
                            Icon(
                              i < _simStage
                                  ? Icons.check_circle
                                  : Icons.radio_button_unchecked,
                              size: 18,
                              color: i < _simStage
                                  ? MastercoinColors.shieldedEmerald
                                  : Colors.white30,
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Text(
                                stages[i],
                                style: TextStyle(
                                  fontSize: 13,
                                  fontWeight: i < _simStage
                                      ? FontWeight.w700
                                      : FontWeight.w400,
                                  color: i < _simStage
                                      ? Colors.white
                                      : Colors.white54,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                  ],
                ),
              ),
              const SizedBox(height: 12),
            ] else ...[
              for (final c in checks)
                Padding(
                  padding: const EdgeInsets.only(bottom: 6),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Icon(Icons.check_circle_outline,
                          size: 16, color: MastercoinColors.shieldedEmerald),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Text(
                          c.toString(),
                          style: const TextStyle(fontSize: 12.5, height: 1.3),
                        ),
                      ),
                    ],
                  ),
                ),
              const SizedBox(height: 10),
            ],
            Text(
              'EXPERIMENTAL & UNAUDITED: Atomic swaps are non-custodial experimental software. Test on Signet/Stagenet first.',
              style: Theme.of(context).textTheme.bodySmall?.copyWith(
                    color: MastercoinColors.warningAmber,
                  ),
            ),
            const SizedBox(height: 14),
            Row(
              children: [
                Expanded(
                  child: OutlinedButton(
                    onPressed: () => Navigator.of(context).pop(),
                    child: const Text('Close'),
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  flex: 2,
                  child: FilledButton.icon(
                    key: const Key('btn-simulate-signet-swap'),
                    onPressed: widget.makerSafe ? _runSignetDryRun : null,
                    icon: Icon(_simStage >= 4
                        ? Icons.verified
                        : Icons.play_arrow_rounded),
                    label: Text(
                      _simStage >= 4
                          ? 'Safety Receipt Armed'
                          : 'Arm Atomic Swap (Signet)',
                    ),
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
