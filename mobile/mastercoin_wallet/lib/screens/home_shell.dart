import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../models/wallet_models.dart';
import '../state/wallet_controller.dart';
import '../theme/mastercoin_theme.dart';
import '../utils/msc_uri_parser.dart';
import '../utils/qr_code.dart';
import '../utils/wallet_format.dart';
import '../widgets/mastercoin_brand.dart';
import 'commerce_hub_tab.dart';
import 'swap_studio_tab.dart';

class HomeShell extends StatefulWidget {
  final WalletController controller;
  const HomeShell({super.key, required this.controller});

  @override
  State<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends State<HomeShell> {
  int _tab = 0;
  bool _hideBalances = false;

  // Receive Payment Request controllers
  final _recvAmountCtrl = TextEditingController();
  final _recvMemoCtrl = TextEditingController();

  // Send Studio controllers
  final _sendDestCtrl = TextEditingController();
  final _sendAssetCtrl = TextEditingController(text: '1');
  final _sendAmountCtrl = TextEditingController(text: '1.00');
  final _sendMemoCtrl = TextEditingController();
  String _selectedRail = 'shielded_pq';
  bool _requireQuantumSafe = true;
  bool _batchedEpoch = true;
  AddressClassification? _destClassification;

  // QSB Cloud-GPU Delegate controllers
  final _qsbBundleCtrl = TextEditingController();
  String _qsbProvider = 'morpheus';
  QsbAuditResult? _qsbAudit;

  // Contacts controllers
  final _ctNameCtrl = TextEditingController();
  final _ctShieldedCtrl = TextEditingController();
  final _ctQsbCtrl = TextEditingController();
  final _ctL1Ctrl = TextEditingController();

  // Zero-Fee Batcher & Settle to Bitcoin Now controllers
  final _batcherAddrCtrl = TextEditingController(text: '127.0.0.1:18900');
  final _batcherWireCtrl = TextEditingController();
  final _batcherSponsorTxidCtrl = TextEditingController();
  final _batcherSponsorValCtrl = TextEditingController(text: '50000');
  String? _batcherOutput;

  // Backup & Biometric controllers
  final _bakPassCtrl = TextEditingController();
  final _bioPassCtrl = TextEditingController();
  String? _backupOutput;

  @override
  void initState() {
    super.initState();
    widget.controller.addListener(_handleControllerUpdates);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _consumePendingUri();
    });
  }

  @override
  void dispose() {
    widget.controller.removeListener(_handleControllerUpdates);
    _recvAmountCtrl.dispose();
    _recvMemoCtrl.dispose();
    _sendDestCtrl.dispose();
    _sendAssetCtrl.dispose();
    _sendAmountCtrl.dispose();
    _sendMemoCtrl.dispose();
    _qsbBundleCtrl.dispose();
    _ctNameCtrl.dispose();
    _ctShieldedCtrl.dispose();
    _ctQsbCtrl.dispose();
    _ctL1Ctrl.dispose();
    _batcherAddrCtrl.dispose();
    _batcherWireCtrl.dispose();
    _batcherSponsorTxidCtrl.dispose();
    _batcherSponsorValCtrl.dispose();
    _bakPassCtrl.dispose();
    _bioPassCtrl.dispose();
    super.dispose();
  }

  void _handleControllerUpdates() {
    if (!mounted) return;
    if (widget.controller.pendingPaymentUri != null) {
      _consumePendingUri();
    }
  }

  void _consumePendingUri() {
    final raw = widget.controller.consumePendingPaymentUri();
    if (raw == null || raw.isEmpty) return;
    _applyScannedOrDeepLinkPayload(raw, source: 'payment link');
  }

  void _applyScannedOrDeepLinkPayload(String raw, {required String source}) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return;
    final lower = trimmed.toLowerCase();
    if (lower.startsWith('mastercoin:') || lower.startsWith('bitcoin:')) {
      try {
        final parsed = parseMastercoinUri(trimmed);
        if (parsed.address.isNotEmpty) {
          _sendDestCtrl.text = parsed.address;
          if (parsed.propertyId != null) {
            _sendAssetCtrl.text = parsed.propertyId.toString();
          }
          if (parsed.amountAtomic != null) {
            _sendAmountCtrl.text =
                formatAtomicHuman(parsed.amountAtomic!.toInt());
          }
          if (parsed.message != null && parsed.message!.isNotEmpty) {
            _sendMemoCtrl.text = parsed.message!;
          } else if (parsed.label != null && parsed.label!.isNotEmpty) {
            _sendMemoCtrl.text = parsed.label!;
          }
          _onDestChanged(parsed.address);
          setState(() => _tab = 2);
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(content: Text('Loaded $source into Send Studio.')),
          );
          return;
        }
      } on FormatException catch (e) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Rejected unsafe $source: ${e.message}'),
            backgroundColor: MastercoinColors.dangerRed,
          ),
        );
        return;
      }
    }
    _sendDestCtrl.text = trimmed;
    _onDestChanged(trimmed);
    setState(() => _tab = 2);
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text('Loaded address from $source into Send Studio.')),
    );
  }

  Future<void> _handleScanQr() async {
    HapticFeedback.lightImpact();
    final bridge = widget.controller.appleBridge;
    if (bridge == null) return;
    try {
      final scanned = await bridge.scanQrCode();
      if (scanned != null && scanned.isNotEmpty && mounted) {
        _applyScannedOrDeepLinkPayload(scanned, source: 'QR code');
      }
    } on PlatformException catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(e.message ?? 'Camera QR scan unavailable.'),
            backgroundColor: MastercoinColors.dangerRed,
          ),
        );
      }
    }
  }

  void _copy(String text, String label, {bool sensitive = false}) {
    HapticFeedback.lightImpact();
    final bridge = widget.controller.appleBridge;
    if (sensitive && bridge != null) {
      bridge.copySecure(text, ttlSeconds: 60);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
            content:
                Text('Copied $label (local-only, auto-clears in 60s).')),
      );
      return;
    }
    Clipboard.setData(ClipboardData(text: text));
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text('Copied $label to clipboard.')),
    );
  }

  void _onDestChanged(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) {
      setState(() => _destClassification = null);
      return;
    }
    // Instant local rail detection (no FFI round-trip) mirrors desktop.
    final detected = detectAddressRail(trimmed);
    AddressClassification? cls;
    try {
      cls = widget.controller.classifyAddress(trimmed);
    } catch (_) {
      cls = null;
    }
    setState(() {
      _destClassification = cls;
      if (detected.isKnown) {
        _selectedRail = detected.railId;
      } else if (cls != null && cls.valid && cls.recommendedRail.isNotEmpty) {
        _selectedRail = cls.recommendedRail;
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    final sess = ctrl.session!;
    final estimate = ctrl.estimateSend(
      rail: _selectedRail,
      requireQuantumSafe: _requireQuantumSafe,
      sourceIsShielded: true,
    );

    final pages = [
      _buildVaultTab(ctrl, sess),
      _buildReceiveTab(ctrl, sess),
      _buildSendStudioTab(ctrl, estimate),
      _buildQsbGpuTab(ctrl),
      _buildSecurityAndContactsTab(ctrl, sess),
      SwapStudioTab(controller: ctrl),
      CommerceHubTab(controller: ctrl),
    ];

    // Desktop sidebar order puts Swap & Commerce right next to Home/Receive/Send.
    const railToPage = [0, 5, 6, 1, 2, 3, 4];
    int railIndexForTab(int tab) {
      final idx = railToPage.indexOf(tab);
      return idx >= 0 ? idx : 0;
    }

    void selectTab(int idx) {
      HapticFeedback.selectionClick();
      setState(() {
        if (_tab == 4 && idx != 4) {
          _backupOutput = null;
        }
        _tab = idx;
      });
    }

    void lockNow() {
      HapticFeedback.mediumImpact();
      setState(() => _backupOutput = null);
      _bakPassCtrl.clear();
      _bioPassCtrl.clear();
      ctrl.lockVault();
    }

    return CallbackShortcuts(
      bindings: <ShortcutActivator, VoidCallback>{
        const SingleActivator(LogicalKeyboardKey.digit1, meta: true): () =>
            selectTab(railToPage[0]),
        const SingleActivator(LogicalKeyboardKey.digit2, meta: true): () =>
            selectTab(railToPage[1]),
        const SingleActivator(LogicalKeyboardKey.digit3, meta: true): () =>
            selectTab(railToPage[2]),
        const SingleActivator(LogicalKeyboardKey.digit4, meta: true): () =>
            selectTab(railToPage[3]),
        const SingleActivator(LogicalKeyboardKey.digit5, meta: true): () =>
            selectTab(railToPage[4]),
        const SingleActivator(LogicalKeyboardKey.digit6, meta: true): () =>
            selectTab(railToPage[5]),
        const SingleActivator(LogicalKeyboardKey.digit7, meta: true): () =>
            selectTab(railToPage[6]),
        const SingleActivator(LogicalKeyboardKey.keyL, meta: true): lockNow,
        const SingleActivator(LogicalKeyboardKey.keyR, meta: true):
            ctrl.syncPool,
      },
      child: Focus(
        autofocus: true,
        child: LayoutBuilder(
          builder: (context, constraints) {
            final isWide = constraints.maxWidth >= 840;
            final isExtended = constraints.maxWidth >= 1060;

            final mainColumn = Column(
              children: [
                if (ctrl.lastError != null)
                  MaterialBanner(
                    backgroundColor:
                        MastercoinColors.dangerRed.withValues(alpha: 0.16),
                    content: Text(ctrl.lastError!),
                    actions: [
                      TextButton(
                        onPressed: ctrl.clearMessages,
                        child: const Text('Dismiss'),
                      ),
                    ],
                  )
                else if (ctrl.lastNotice != null)
                  MaterialBanner(
                    backgroundColor:
                        MastercoinColors.shieldedEmerald.withValues(alpha: 0.16),
                    content: Text(ctrl.lastNotice!),
                    actions: [
                      TextButton(
                        onPressed: ctrl.clearMessages,
                        child: const Text('OK'),
                      ),
                    ],
                  ),
                Expanded(
                  child: AnimatedSwitcher(
                    duration: const Duration(milliseconds: 180),
                    switchInCurve: Curves.easeOutCubic,
                    switchOutCurve: Curves.easeInCubic,
                    child: KeyedSubtree(
                      key: ValueKey<int>(_tab),
                      child: isWide
                          ? Center(
                              child: ConstrainedBox(
                                constraints:
                                    const BoxConstraints(maxWidth: 960),
                                child: pages[_tab],
                              ),
                            )
                          : pages[_tab],
                    ),
                  ),
                ),
              ],
            );

            return Scaffold(
              appBar: AppBar(
                title: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    const MastercoinEmblem(size: 26),
                    const SizedBox(width: 10),
                    const Flexible(
                      child: Text(
                        'Mastercoin',
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontWeight: FontWeight.w700,
                          letterSpacing: 0.2,
                        ),
                      ),
                    ),
                    if (isWide) ...[
                      const SizedBox(width: 12),
                      const StatusPill(
                        label: 'PQ Shielded · 0 GB Light',
                        color: MastercoinColors.shieldedEmerald,
                      ),
                    ],
                  ],
                ),
                actions: [
                  if (!isWide) ...[
                    IconButton(
                      key: const Key('btn-appbar-swap'),
                      tooltip: 'Atomic Swap Studio',
                      icon: Icon(
                        Icons.swap_horiz_rounded,
                        color: _tab == 5 ? MastercoinColors.brightCyan : null,
                      ),
                      onPressed: () => selectTab(5),
                    ),
                    IconButton(
                      key: const Key('btn-appbar-commerce'),
                      tooltip: 'Commerce & POS Hub',
                      icon: Icon(
                        Icons.storefront_rounded,
                        color: _tab == 6 ? MastercoinColors.brightCyan : null,
                      ),
                      onPressed: () => selectTab(6),
                    ),
                  ],
                  IconButton(
                    key: const Key('btn-toggle-balance-privacy'),
                    tooltip: _hideBalances ? 'Show Balances' : 'Hide Balances',
                    icon: Icon(
                      _hideBalances
                          ? Icons.visibility_off_outlined
                          : Icons.visibility_outlined,
                    ),
                    onPressed: () {
                      HapticFeedback.selectionClick();
                      setState(() => _hideBalances = !_hideBalances);
                    },
                  ),
                  IconButton(
                    tooltip: 'Toggle Theme',
                    icon: Icon(
                        ctrl.darkMode ? Icons.light_mode : Icons.dark_mode),
                    onPressed: ctrl.toggleTheme,
                  ),
                  IconButton(
                    key: const Key('btn-lock-vault'),
                    tooltip: 'Lock Vault & Zeroize Keys (⌘L)',
                    icon: const Icon(Icons.lock_outline),
                    onPressed: lockNow,
                  ),
                  const SizedBox(width: 4),
                ],
              ),
              body: isWide
                  ? Row(
                      children: [
                        NavigationRail(
                          key: const Key('desktop-nav-rail'),
                          extended: isExtended,
                          selectedIndex: railIndexForTab(_tab),
                          onDestinationSelected: (r) =>
                              selectTab(railToPage[r]),
                          leading: Padding(
                            padding: const EdgeInsets.fromLTRB(8, 12, 8, 16),
                            child: isExtended
                                ? const StatusPill(
                                    label: 'Hybrid PQ Vault',
                                    color: MastercoinColors.brightCyan,
                                    icon: Icons.shield,
                                  )
                                : const MastercoinEmblem(size: 32, glow: true),
                          ),
                          trailing: Expanded(
                            child: Align(
                              alignment: Alignment.bottomCenter,
                              child: Padding(
                                padding: const EdgeInsets.only(bottom: 16),
                                child: isExtended
                                    ? Column(
                                        mainAxisSize: MainAxisSize.min,
                                        children: [
                                          StatusPill(
                                            label: sess.seedFingerprint.length >
                                                    10
                                                ? '${sess.seedFingerprint.substring(0, 10)}…'
                                                : sess.seedFingerprint,
                                            color: MastercoinColors.brightCyan,
                                            icon: Icons.fingerprint,
                                          ),
                                          const SizedBox(height: 6),
                                          Text(
                                            '⌘1–7 Tabs · ⌘L Lock',
                                            style: Theme.of(context)
                                                .textTheme
                                                .bodySmall
                                                ?.copyWith(fontSize: 10.5),
                                          ),
                                        ],
                                      )
                                    : const Icon(
                                        Icons.verified_user,
                                        size: 18,
                                        color: MastercoinColors.shieldedEmerald,
                                      ),
                              ),
                            ),
                          ),
                          destinations: const [
                            NavigationRailDestination(
                              icon: Icon(Icons.account_balance_wallet_outlined),
                              selectedIcon: Icon(Icons.account_balance_wallet),
                              label: Text('Home'),
                            ),
                            NavigationRailDestination(
                              icon: Icon(Icons.swap_horiz_rounded),
                              selectedIcon: Icon(Icons.swap_horiz_rounded),
                              label: Text('Swap'),
                            ),
                            NavigationRailDestination(
                              icon: Icon(Icons.storefront_outlined),
                              selectedIcon: Icon(Icons.storefront_rounded),
                              label: Text('Commerce'),
                            ),
                            NavigationRailDestination(
                              icon: Icon(Icons.qr_code_2_outlined),
                              selectedIcon: Icon(Icons.qr_code_2),
                              label: Text('Receive'),
                            ),
                            NavigationRailDestination(
                              icon: Icon(Icons.send_outlined),
                              selectedIcon: Icon(Icons.send),
                              label: Text('Send'),
                            ),
                            NavigationRailDestination(
                              icon: Icon(Icons.memory_outlined),
                              selectedIcon: Icon(Icons.memory),
                              label: Text('QSB GPU'),
                            ),
                            NavigationRailDestination(
                              icon: Icon(Icons.security_outlined),
                              selectedIcon: Icon(Icons.security),
                              label: Text('Security'),
                            ),
                          ],
                        ),
                        const VerticalDivider(width: 1),
                        Expanded(child: mainColumn),
                      ],
                    )
                  : mainColumn,
              bottomNavigationBar: isWide
                  ? null
                  : NavigationBar(
                      key: const Key('mobile-nav-bar'),
                      selectedIndex: _tab < 5 ? _tab : 0,
                      onDestinationSelected: selectTab,
                      destinations: const [
                        NavigationDestination(
                          icon: Icon(Icons.account_balance_wallet_outlined),
                          selectedIcon: Icon(Icons.account_balance_wallet),
                          label: 'Home',
                        ),
                        NavigationDestination(
                          icon: Icon(Icons.qr_code_2_outlined),
                          selectedIcon: Icon(Icons.qr_code_2),
                          label: 'Receive',
                        ),
                        NavigationDestination(
                          icon: Icon(Icons.send_outlined),
                          selectedIcon: Icon(Icons.send),
                          label: 'Send',
                        ),
                        NavigationDestination(
                          icon: Icon(Icons.memory_outlined),
                          selectedIcon: Icon(Icons.memory),
                          label: 'QSB GPU',
                        ),
                        NavigationDestination(
                          icon: Icon(Icons.security_outlined),
                          selectedIcon: Icon(Icons.security),
                          label: 'Security',
                        ),
                      ],
                    ),
            );
          },
        ),
      ),
    );
  }

  String _displayBalance(int atomic, String symbol) {
    if (_hideBalances) return '•••••• $symbol';
    return formatBalance(atomic, symbol);
  }

  String _buildReceivePayload(String address) {
    final amountStr = _recvAmountCtrl.text.trim();
    final memoStr = _recvMemoCtrl.text.trim();
    if (amountStr.isEmpty && memoStr.isEmpty) return address;
    final params = <String, String>{'asset': '1'};
    if (amountStr.isNotEmpty) {
      params['amount'] = amountStr;
    }
    if (memoStr.isNotEmpty) {
      params['message'] = memoStr;
    }
    return Uri(
      scheme: 'mastercoin',
      path: address,
      queryParameters: params,
    ).toString();
  }

  Widget _buildVaultTab(WalletController ctrl, MobileWalletSessionInfo sess) {
    final mscAtomic = sess.balances['1'] ?? 0;
    final isWide = MediaQuery.of(context).size.width >= 840;

    final heroCard = Container(
      padding: const EdgeInsets.all(22),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(24),
        gradient: const LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color(0xFF0E457B),
            Color(0xFF072344),
            Color(0xFF041022),
          ],
        ),
        border: Border.all(
          color: MastercoinColors.brightCyan.withValues(alpha: 0.30),
        ),
        boxShadow: [
          BoxShadow(
            color: MastercoinColors.primaryBlue.withValues(alpha: 0.24),
            blurRadius: 30,
            offset: const Offset(0, 12),
          ),
        ],
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const MastercoinEmblem(size: 38, glow: true),
              const SizedBox(width: 12),
              const Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'SHIELDED HYBRID-PQ VAULT',
                      style: TextStyle(
                        color: Colors.white70,
                        fontSize: 11.5,
                        letterSpacing: 1.3,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    SizedBox(height: 2),
                    Text(
                      'ML-KEM-768 + X25519 + SLH-DSA',
                      style: TextStyle(color: Colors.white54, fontSize: 11),
                    ),
                  ],
                ),
              ),
              const StatusPill(
                label: 'MCW1 Encrypted',
                color: MastercoinColors.shieldedEmerald,
              ),
            ],
          ),
          const SizedBox(height: 20),
          Text(
            _displayBalance(mscAtomic, 'MSC'),
            key: const Key('hero-msc-balance'),
            style: const TextStyle(
              color: Colors.white,
              fontSize: 32,
              fontWeight: FontWeight.w800,
              letterSpacing: -0.5,
              fontFeatures: [FontFeature.tabularFigures()],
            ),
          ),
          const SizedBox(height: 6),
          Text(
            'Seed Fingerprint: ${sess.seedFingerprint}',
            style: const TextStyle(
              color: Colors.white70,
              fontFamily: 'monospace',
              fontSize: 12.5,
            ),
          ),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              StatusPill(
                label: 'Pool ${sess.poolAddr}',
                color: MastercoinColors.brightCyan,
                icon: Icons.dns_outlined,
              ),
              StatusPill(
                label:
                    '${sess.ownedNoteCount} notes · ${sess.syncedNoteCount} synced',
                color: const Color(0xFF818CF8),
                icon: Icons.layers_outlined,
              ),
            ],
          ),
        ],
      ),
    );

    final quickActions = GlassCard(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 14),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceEvenly,
        children: [
          Expanded(
            child: ActionOrbButton(
              key: const Key('btn-home-send'),
              icon: Icons.arrow_upward_rounded,
              label: 'Send',
              accent: MastercoinColors.brightCyan,
              onTap: () => setState(() => _tab = 2),
            ),
          ),
          Expanded(
            child: ActionOrbButton(
              key: const Key('btn-home-receive'),
              icon: Icons.arrow_downward_rounded,
              label: 'Receive',
              accent: MastercoinColors.shieldedEmerald,
              onTap: () => setState(() => _tab = 1),
            ),
          ),
          Expanded(
            child: ActionOrbButton(
              icon: ctrl.biometricsInfo.hasCameraQr
                  ? Icons.qr_code_scanner_rounded
                  : Icons.memory_rounded,
              label: ctrl.biometricsInfo.hasCameraQr ? 'Scan' : 'QSB',
              accent: const Color(0xFF818CF8),
              onTap: ctrl.biometricsInfo.hasCameraQr
                  ? _handleScanQr
                  : () => setState(() => _tab = 3),
            ),
          ),
          Expanded(
            child: ActionOrbButton(
              key: const Key('btn-home-backup'),
              icon: Icons.shield_outlined,
              label: 'Backup',
              accent: MastercoinColors.warningAmber,
              onTap: () => setState(() => _tab = 4),
            ),
          ),
          Expanded(
            child: ActionOrbButton(
              icon: Icons.sync_rounded,
              label: 'Sync',
              accent: MastercoinColors.primaryBlue,
              onTap: ctrl.syncPool,
            ),
          ),
        ],
      ),
    );

    final allAssetIds = <String>[
      '1',
      '0',
      '31',
      ...sess.balances.keys.where((k) => !const {'0', '1', '31'}.contains(k)),
    ];

    final assetsCard = GlassCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              const Text(
                'Shielded Portfolio',
                style: TextStyle(fontSize: 16.5, fontWeight: FontWeight.w700),
              ),
              Text(
                'Balances',
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ],
          ),
          const SizedBox(height: 10),
          for (final assetId in allAssetIds) ...[
            InkWell(
              key: Key('home-balance-$assetId'),
              borderRadius: BorderRadius.circular(14),
              onTap: () {
                HapticFeedback.selectionClick();
                _sendAssetCtrl.text = assetId;
                setState(() => _tab = 2);
              },
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 8, horizontal: 4),
                child: Row(
                  children: [
                    AssetCoinBadge(
                      assetId: int.tryParse(assetId) ?? 99,
                      symbol: assetDisplay(assetId).symbol,
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            assetDisplay(assetId).label,
                            style: const TextStyle(
                              fontWeight: FontWeight.w700,
                              fontSize: 14.5,
                            ),
                          ),
                          Text(
                            'Asset #$assetId · Tap to Send',
                            style: Theme.of(context)
                                .textTheme
                                .bodySmall
                                ?.copyWith(fontSize: 11.5),
                          ),
                        ],
                      ),
                    ),
                    Text(
                      _displayBalance(
                        sess.balances[assetId] ?? 0,
                        assetDisplay(assetId).symbol,
                      ),
                      style: const TextStyle(
                        fontFamily: 'monospace',
                        fontWeight: FontWeight.w700,
                        fontSize: 14,
                        fontFeatures: [FontFeature.tabularFigures()],
                      ),
                    ),
                  ],
                ),
              ),
            ),
            if (assetId != allAssetIds.last) const Divider(height: 6),
          ],
          if (sess.balances.isEmpty) ...[
            const SizedBox(height: 10),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: MastercoinColors.primaryBlue.withValues(alpha: 0.10),
                borderRadius: BorderRadius.circular(12),
              ),
              child: const Text(
                'No shielded notes yet. Tap Receive to share your universal msc1... address or tap Sync.',
                style: TextStyle(fontSize: 12.5, height: 1.35),
              ),
            ),
          ],
        ],
      ),
    );

    final postureCard = GlassCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'Privacy & Vault Posture',
            style: TextStyle(fontSize: 16.5, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 10),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              const StatusPill(
                label: 'Quantum Guard On',
                color: MastercoinColors.shieldedEmerald,
                icon: Icons.verified_user,
              ),
              StatusPill(
                label: ctrl.biometricUnlockEnabled
                    ? '${ctrl.biometricsInfo.displayLabel} Active'
                    : '${ctrl.biometricsInfo.displayLabel} Off',
                color: ctrl.biometricUnlockEnabled
                    ? MastercoinColors.shieldedEmerald
                    : MastercoinColors.warningAmber,
                icon: ctrl.biometricsInfo.biometryType == 'faceId'
                    ? Icons.face
                    : Icons.fingerprint,
              ),
              StatusPill(
                label: '${ctrl.subaddresses.length} PQ Subaddresses',
                color: MastercoinColors.brightCyan,
                icon: Icons.account_tree_outlined,
              ),
              StatusPill(
                label: '${ctrl.contacts.length} Contacts',
                color: const Color(0xFF818CF8),
                icon: Icons.people_outline,
              ),
            ],
          ),
          const SizedBox(height: 14),
          const Text(
            'Send uniform 2-output cover transactions to mask timing metadata against passive observers.',
            style: TextStyle(fontSize: 12.5, height: 1.35),
          ),
          const SizedBox(height: 12),
          SizedBox(
            width: double.infinity,
            child: OutlinedButton.icon(
              onPressed: () => ctrl.sendCoverTraffic(1),
              icon: const Icon(Icons.shuffle),
              label: const Text('Queue Uniform 2-Output Cover Traffic'),
            ),
          ),
        ],
      ),
    );

    final featuredStudios = Row(
      children: [
        Expanded(
          child: InkWell(
            key: const Key('card-home-swap'),
            borderRadius: BorderRadius.circular(18),
            onTap: () {
              HapticFeedback.selectionClick();
              setState(() => _tab = 5);
            },
            child: GlassCard(
              padding: const EdgeInsets.all(14),
              accentColor: MastercoinColors.brightCyan,
              child: const Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Icon(Icons.swap_horiz_rounded,
                          color: MastercoinColors.brightCyan, size: 20),
                      SizedBox(width: 6),
                      Expanded(
                        child: Text(
                          'Atomic Swaps',
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                              fontWeight: FontWeight.w800, fontSize: 14),
                        ),
                      ),
                    ],
                  ),
                  SizedBox(height: 6),
                  Text(
                    'BTC ↔ XMR · USDT (Arb) · MSC',
                    style: TextStyle(fontSize: 11.5, color: Colors.white70),
                  ),
                ],
              ),
            ),
          ),
        ),
        const SizedBox(width: 10),
        Expanded(
          child: InkWell(
            key: const Key('card-home-commerce'),
            borderRadius: BorderRadius.circular(18),
            onTap: () {
              HapticFeedback.selectionClick();
              setState(() => _tab = 6);
            },
            child: GlassCard(
              padding: const EdgeInsets.all(14),
              accentColor: MastercoinColors.shieldedEmerald,
              child: const Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Icon(Icons.storefront_rounded,
                          color: MastercoinColors.shieldedEmerald, size: 20),
                      SizedBox(width: 6),
                      Expanded(
                        child: Text(
                          'Commerce & POS',
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                              fontWeight: FontWeight.w800, fontSize: 14),
                        ),
                      ),
                    ],
                  ),
                  SizedBox(height: 6),
                  Text(
                    '1-Tap Checkout · Escrow · POS QR',
                    style: TextStyle(fontSize: 11.5, color: Colors.white70),
                  ),
                ],
              ),
            ),
          ),
        ),
      ],
    );

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 10, 16, 28),
      children: [
        heroCard,
        const SizedBox(height: 8),
        quickActions,
        featuredStudios,
        const SizedBox(height: 4),
        if (isWide)
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Expanded(flex: 6, child: assetsCard),
              const SizedBox(width: 12),
              Expanded(flex: 5, child: postureCard),
            ],
          )
        else ...[
          assetsCard,
          postureCard,
        ],
      ],
    );
  }

  Widget _buildReceiveTab(WalletController ctrl, MobileWalletSessionInfo sess) {
    final payload = _buildReceivePayload(sess.address);
    final isPaymentRequest = payload != sess.address;

    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 10, 16, 28),
      children: [
        GlassCard(
          accentColor: MastercoinColors.brightCyan,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  const MastercoinEmblem(size: 30),
                  const SizedBox(width: 10),
                  const Expanded(
                    child: Text(
                      'Universal Shielded Address (msc1...)',
                      style:
                          TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
                    ),
                  ),
                  if (isPaymentRequest)
                    const StatusPill(
                      label: 'URI Request',
                      color: MastercoinColors.shieldedEmerald,
                      icon: Icons.link,
                    ),
                ],
              ),
              const SizedBox(height: 6),
              Text(
                '100% interoperable with Mastercoin Desktop, Mastercoin-Qt, and CLI. '
                'Hybrid ML-KEM-768 + X25519 post-quantum encrypted.',
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      height: 1.35,
                    ),
              ),
              const SizedBox(height: 16),
              Center(
                child: Container(
                  padding: const EdgeInsets.all(14),
                  decoration: BoxDecoration(
                    color: Colors.white,
                    borderRadius: BorderRadius.circular(22),
                    boxShadow: [
                      BoxShadow(
                        color:
                            MastercoinColors.brightCyan.withValues(alpha: 0.22),
                        blurRadius: 24,
                        offset: const Offset(0, 6),
                      ),
                    ],
                  ),
                  child: MastercoinQrView(
                    data: payload,
                    size: 230,
                  ),
                ),
              ),
              const SizedBox(height: 14),
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      key: const Key('receive-amount-input'),
                      controller: _recvAmountCtrl,
                      keyboardType:
                          const TextInputType.numberWithOptions(decimal: true),
                      onChanged: (_) => setState(() {}),
                      decoration: const InputDecoration(
                        labelText: 'Request Amount (MSC)',
                        hintText: 'Optional',
                        isDense: true,
                      ),
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: TextField(
                      key: const Key('receive-memo-input'),
                      controller: _recvMemoCtrl,
                      onChanged: (_) => setState(() {}),
                      decoration: const InputDecoration(
                        labelText: 'Memo / Label',
                        hintText: 'Optional',
                        isDense: true,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              Container(
                constraints: const BoxConstraints(maxHeight: 104),
                width: double.infinity,
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: Colors.black.withValues(alpha: 0.24),
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(
                    color: MastercoinColors.brightCyan.withValues(alpha: 0.16),
                  ),
                ),
                child: SingleChildScrollView(
                  child: SelectableText(
                    payload,
                    key: const Key('primary-msc1-address'),
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 12,
                    ),
                  ),
                ),
              ),
              const SizedBox(height: 12),
              Row(
                children: [
                  Expanded(
                    child: FilledButton.icon(
                      key: const Key('btn-copy-primary-address'),
                      onPressed: () => _copy(
                        payload,
                        isPaymentRequest
                            ? 'mastercoin: payment request URI'
                            : 'universal msc1... address',
                      ),
                      icon: const Icon(Icons.copy),
                      label: Text(
                        isPaymentRequest ? 'Copy Payment URI' : 'Copy Address',
                      ),
                    ),
                  ),
                  if (isPaymentRequest) ...[
                    const SizedBox(width: 8),
                    IconButton.outlined(
                      tooltip: 'Clear Request Amount & Memo',
                      onPressed: () {
                        _recvAmountCtrl.clear();
                        _recvMemoCtrl.clear();
                        setState(() {});
                      },
                      icon: const Icon(Icons.clear),
                    ),
                  ],
                ],
              ),
            ],
          ),
        ),
        GlassCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'Unlinkable PQ Subaddresses (msc1... v2)',
                style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
              ),
              const SizedBox(height: 6),
              Text(
                'Hand out a fresh Monero-style PQ subaddress per invoice or person — '
                'off-chain unlinkable with O(1) scanning from your single seed.',
                style: Theme.of(context).textTheme.bodySmall?.copyWith(
                      height: 1.35,
                    ),
              ),
              const SizedBox(height: 12),
              FilledButton.icon(
                key: const Key('btn-derive-subaddress'),
                onPressed: () {
                  HapticFeedback.lightImpact();
                  ctrl.generateNextSubaddress();
                },
                icon: const Icon(Icons.add_circle_outline),
                label: const Text('Generate Fresh PQ Subaddress'),
              ),
              const SizedBox(height: 10),
              ...ctrl.subaddresses.map(
                (sub) => ListTile(
                  contentPadding: EdgeInsets.zero,
                  leading: CircleAvatar(
                    radius: 18,
                    backgroundColor:
                        MastercoinColors.primaryBlue.withValues(alpha: 0.22),
                    child: Text(
                      '#${sub.index}',
                      style: const TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w700,
                        color: MastercoinColors.brightCyan,
                      ),
                    ),
                  ),
                  title: Text('Account #${sub.account} / Index #${sub.index}'),
                  subtitle: Text(
                    '${sub.address.substring(0, 26)}…${sub.address.substring(sub.address.length - 14)}',
                    style:
                        const TextStyle(fontFamily: 'monospace', fontSize: 12),
                  ),
                  trailing: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      IconButton(
                        tooltip: 'Show QR Code',
                        icon: const Icon(Icons.qr_code_2),
                        onPressed: () {
                          showDialog<void>(
                            context: context,
                            builder: (ctx) => AlertDialog(
                              shape: RoundedRectangleBorder(
                                borderRadius: BorderRadius.circular(20),
                              ),
                              title: Text(
                                'Subaddress #${sub.account}/${sub.index}',
                              ),
                              content: SingleChildScrollView(
                                child: Container(
                                  padding: const EdgeInsets.all(12),
                                  decoration: BoxDecoration(
                                    color: Colors.white,
                                    borderRadius: BorderRadius.circular(16),
                                  ),
                                  child: MastercoinQrView(
                                    data: sub.address,
                                    size: 240,
                                  ),
                                ),
                              ),
                              actions: [
                                TextButton(
                                  onPressed: () => _copy(
                                    sub.address,
                                    'subaddress #${sub.account}/${sub.index}',
                                  ),
                                  child: const Text('Copy'),
                                ),
                                FilledButton(
                                  onPressed: () => Navigator.of(ctx).pop(),
                                  child: const Text('Close'),
                                ),
                              ],
                            ),
                          );
                        },
                      ),
                      IconButton(
                        icon: const Icon(Icons.copy),
                        onPressed: () => _copy(
                          sub.address,
                          'subaddress #${sub.account}/${sub.index}',
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildSendStudioTab(WalletController ctrl, SendEstimate est) {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Unified Send Studio',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 8),
                if (ctrl.contacts.isNotEmpty) ...[
                  DropdownButtonFormField<ContactEntry>(
                    decoration: const InputDecoration(
                      labelText: 'Pick a Contact (Auto-fills Address)',
                    ),
                    items: ctrl.contacts
                        .map((c) => DropdownMenuItem(
                              value: c,
                              child: Text(c.name),
                            ))
                        .toList(),
                    onChanged: (c) {
                      if (c == null) return;
                      final chosen = c.shieldedAddress.isNotEmpty
                          ? c.shieldedAddress
                          : c.qsbAddress.isNotEmpty
                              ? c.qsbAddress
                              : c.l1Address;
                      _sendDestCtrl.text = chosen;
                      _onDestChanged(chosen);
                    },
                  ),
                  const SizedBox(height: 10),
                ],
                TextField(
                  key: const Key('send-dest-input'),
                  controller: _sendDestCtrl,
                  onChanged: _onDestChanged,
                  maxLines: 2,
                  decoration: InputDecoration(
                    labelText: 'Recipient (msc1…, qs1…, bc1…, or mastercoin: URI)',
                    hintText: 'Auto-detects rail & quantum safety',
                    suffixIcon: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        IconButton(
                          tooltip: 'Paste Address or Payment URI',
                          icon: const Icon(Icons.content_paste_rounded),
                          onPressed: () async {
                            final clip =
                                await Clipboard.getData(Clipboard.kTextPlain);
                            final text = clip?.text?.trim() ?? '';
                            if (text.isNotEmpty && mounted) {
                              _applyScannedOrDeepLinkPayload(
                                text,
                                source: 'clipboard',
                              );
                            }
                          },
                        ),
                        if (ctrl.biometricsInfo.hasCameraQr)
                          IconButton(
                            key: const Key('btn-scan-qr'),
                            tooltip: 'Scan Payment QR Code',
                            icon: const Icon(Icons.qr_code_scanner),
                            onPressed: _handleScanQr,
                          ),
                      ],
                    ),
                  ),
                ),
                if (_destClassification != null) ...[
                  const SizedBox(height: 8),
                  Chip(
                    avatar: Icon(
                      _destClassification!.valid
                          ? Icons.verified
                          : Icons.error_outline,
                      size: 18,
                    ),
                    label: Text(
                      _destClassification!.valid
                          ? _destClassification!.label
                          : (_destClassification!.error ?? 'Invalid address'),
                    ),
                  ),
                ],
                if (detectAddressRail(_sendDestCtrl.text).isKnown) ...[
                  const SizedBox(height: 8),
                  Chip(
                    key: const Key('detected-rail-badge'),
                    avatar: const Icon(Icons.bolt, size: 18),
                    label: Text(
                      'Rail: ${detectAddressRail(_sendDestCtrl.text).label}',
                    ),
                  ),
                ],
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    for (final pair in const [
                      ('shielded_pq', 'Shielded PQ'),
                      ('qsb_l1', 'QSB L1'),
                      ('gasless_sponsor', 'Gasless'),
                      ('public_l1', 'Public L1'),
                    ])
                      ChoiceChip(
                        label: Text(pair.$2),
                        selected: _selectedRail == pair.$1,
                        onSelected: (_) =>
                            setState(() => _selectedRail = pair.$1),
                      ),
                  ],
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _sendAssetCtrl,
                        keyboardType: TextInputType.number,
                        decoration:
                            const InputDecoration(labelText: 'Asset ID (0=BTC, 1=MSC)'),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: TextField(
                        key: const Key('send-amount-input'),
                        controller: _sendAmountCtrl,
                        keyboardType: const TextInputType.numberWithOptions(
                            decimal: true),
                        decoration: const InputDecoration(
                          labelText: 'Amount (e.g. 1.25)',
                          hintText: 'Up to 8 decimal places',
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: [
                    for (final preset in const ['0.5', '1.0', '10', '100'])
                      ActionChip(
                        label: Text(preset),
                        onPressed: () {
                          HapticFeedback.selectionClick();
                          setState(() => _sendAmountCtrl.text = preset);
                        },
                      ),
                  ],
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _sendMemoCtrl,
                  decoration: const InputDecoration(
                    labelText: 'Encrypted Memo (off-chain for Shielded PQ)',
                  ),
                ),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('Require Quantum-Safe Rail'),
                  subtitle:
                      const Text('Blocks classical ECDSA transfers automatically'),
                  value: _requireQuantumSafe,
                  onChanged: (v) => setState(() => _requireQuantumSafe = v),
                ),
                if (_selectedRail == 'shielded_pq')
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Shuffled Epoch Batching (Default)'),
                    subtitle: const Text('Hides submission timing'),
                    value: _batchedEpoch,
                    onChanged: (v) => setState(() => _batchedEpoch = v),
                  ),
              ],
            ),
          ),
        ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Live Pre-Send Security & Cost Receipt',
                  style: TextStyle(fontSize: 15, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 8),
                Text('Privacy: ${est.privacyLevel}'),
                Text(
                    'Quantum Safe: ${est.quantumSafe ? "YES (Post-Quantum)" : "NO (Classical ECDSA)"}'),
                Text(
                    'L1 Size & Fee: ${est.vsizeVb} vB · ${est.estimatedFeeSats} sat (+ ${est.dustSats} sat dust)'),
                Text('GPU / Compute: ${est.gpuNote}'),
                if (est.privacyDowngradeWarning) ...[
                  const SizedBox(height: 8),
                  const Text(
                    'WARNING: Moving from Shielded PQ to a Public L1 rail reveals amounts & addresses on-chain.',
                    style: TextStyle(
                      color: MastercoinColors.warningAmber,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ],
                if (est.blockedByQuantumGuard) ...[
                  const SizedBox(height: 8),
                  const Text(
                    'BLOCKED: Require Quantum-Safe is ON — switch to Shielded PQ or QSB L1.',
                    style: TextStyle(
                      color: MastercoinColors.dangerRed,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ],
                const SizedBox(height: 12),
                FilledButton.icon(
                  onPressed: est.blockedByQuantumGuard
                      ? null
                      : () {
                          final atomic =
                              tryParseDecimalToAtomic(_sendAmountCtrl.text);
                          if (atomic == null || atomic <= 0) {
                            ScaffoldMessenger.of(context).showSnackBar(
                              const SnackBar(
                                content: Text(
                                  'Enter a valid amount with up to 8 decimal places.',
                                ),
                              ),
                            );
                            return;
                          }
                          if (_selectedRail == 'shielded_pq') {
                            ctrl.sendShielded(
                              address: _sendDestCtrl.text.trim(),
                              assetId: int.tryParse(_sendAssetCtrl.text) ?? 1,
                              amount: atomic,
                              memo: _sendMemoCtrl.text,
                              batched: _batchedEpoch,
                            );
                          } else if (_selectedRail == 'qsb_l1') {
                            setState(() => _tab = 3);
                          } else {
                            ScaffoldMessenger.of(context).showSnackBar(
                              const SnackBar(
                                content: Text(
                                  'L1 / Gasless tx signing ready via mastercoin_mobile_build_l1_simple_send once proxy UTXOs are synced.',
                                ),
                              ),
                            );
                          }
                        },
                  icon: const Icon(Icons.bolt),
                  label: Text(_selectedRail == 'shielded_pq'
                      ? 'Prove & Send Privately (0 vB L1)'
                      : _selectedRail == 'qsb_l1'
                          ? 'Open QSB Cloud-GPU Delegate'
                          : 'Prepare L1 / Gasless Send'),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Zero-Fee STARK Batcher (0 Satoshis BTC)',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 4),
                const Text(
                  'Auto-solves client micro-PoW for 0-satoshi private transfers, supports '
                  'MCPM2 2-byte view tags + per-tx TxViewKey selective disclosure, and '
                  'flushes batches to Bitcoin L1 on demand.',
                  style: TextStyle(fontSize: 12),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _batcherAddrCtrl,
                  decoration: const InputDecoration(
                    labelText: 'Batcher Address (host:port or .onion:port via Tor)',
                  ),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _batcherWireCtrl,
                  maxLines: 2,
                  decoration: const InputDecoration(
                    labelText: 'Plonky3 PrivateTransfer Wire Hex',
                  ),
                ),
                const SizedBox(height: 8),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    FilledButton.icon(
                      onPressed: () {
                        final res = ctrl.submitZeroFeeTransfer(
                          wireHex: _batcherWireCtrl.text.trim(),
                          batcherAddr: _batcherAddrCtrl.text.trim(),
                        );
                        setState(() => _batcherOutput = res?.toString() ?? ctrl.lastError);
                      },
                      icon: const Icon(Icons.flash_on),
                      label: const Text('Send Privately (0 Satoshis)'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () {
                        final res = ctrl.fetchBatcherStatus(
                          batcherAddr: _batcherAddrCtrl.text.trim(),
                        );
                        setState(() => _batcherOutput = res?.toString() ?? ctrl.lastError);
                      },
                      icon: const Icon(Icons.sync),
                      label: const Text('Batcher Status'),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _batcherSponsorTxidCtrl,
                  decoration: const InputDecoration(
                    labelText: 'Sponsor UTXO Txid (64 hex for L1 anchor)',
                  ),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _batcherSponsorValCtrl,
                  keyboardType: TextInputType.number,
                  decoration: const InputDecoration(
                    labelText: 'Sponsor UTXO Value (sats)',
                  ),
                ),
                const SizedBox(height: 8),
                FilledButton.tonalIcon(
                  onPressed: () {
                    final res = ctrl.settleBatchToBitcoinNow(
                      sponsorTxid: _batcherSponsorTxidCtrl.text.trim(),
                      sponsorValueSats:
                          int.tryParse(_batcherSponsorValCtrl.text.trim()) ?? 50000,
                      batcherAddr: _batcherAddrCtrl.text.trim(),
                    );
                    setState(() => _batcherOutput = res?.toString() ?? ctrl.lastError);
                  },
                  icon: const Icon(Icons.anchor),
                  label: const Text('Settle to Bitcoin Now'),
                ),
                if (_batcherOutput != null) ...[
                  const SizedBox(height: 8),
                  SelectableText(
                    _batcherOutput!,
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                  ),
                ],
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildQsbGpuTab(WalletController ctrl) {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'QSB Cloud-GPU Delegate (Zero Secrets Leave Phone)',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 6),
                const Text(
                  'Phones never burn battery grinding 6.1×10¹³ hashes. Paste a public-only '
                  'exportqsbgrind JSON bundle to audit for zero secrets and generate a cloud-GPU job.',
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  children: [
                    for (final p in const [
                      ('morpheus', 'Morpheus'),
                      ('runpod', 'RunPod'),
                      ('colab', 'Colab'),
                      ('local_gpu', 'Local GPU'),
                    ])
                      ChoiceChip(
                        label: Text(p.$2),
                        selected: _qsbProvider == p.$1,
                        onSelected: (_) => setState(() => _qsbProvider = p.$1),
                      ),
                  ],
                ),
                const SizedBox(height: 10),
                TextField(
                  key: const Key('qsb-bundle-input'),
                  controller: _qsbBundleCtrl,
                  maxLines: 5,
                  decoration: const InputDecoration(
                    labelText: 'Public-Only grind_bundle.json',
                    hintText:
                        '{"funding_txid":"...","dest_address":"tb1q...","pin_sig":"...","sig_r1":"...","sig_r2":"...","contains_preimages":false}',
                  ),
                ),
                const SizedBox(height: 10),
                FilledButton.icon(
                  key: const Key('btn-audit-qsb'),
                  onPressed: () {
                    final res = ctrl.auditQsbBundle(
                        _qsbBundleCtrl.text, _qsbProvider);
                    setState(() => _qsbAudit = res);
                  },
                  icon: const Icon(Icons.verified_user),
                  label: const Text('Audit Bundle (Verify Zero Secrets)'),
                ),
                if (_qsbAudit != null) ...[
                  const SizedBox(height: 12),
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: MastercoinColors.shieldedEmerald
                          .withValues(alpha: 0.14),
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'SAFE PUBLIC-ONLY · ${_qsbAudit!.providerLabel}',
                          style: const TextStyle(fontWeight: FontWeight.bold),
                        ),
                        Text('Estimate: ${_qsbAudit!.estimatedCost}'),
                        const SizedBox(height: 6),
                        SelectableText(
                          _qsbAudit!.gpuCommand,
                          style: const TextStyle(
                              fontFamily: 'monospace', fontSize: 12),
                        ),
                        const SizedBox(height: 6),
                        Text(_qsbAudit!.note, style: const TextStyle(fontSize: 12)),
                      ],
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildSecurityAndContactsTab(
      WalletController ctrl, MobileWalletSessionInfo sess) {
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        if (ctrl.biometricsInfo.available)
          Card(
            child: Padding(
              padding: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      Icon(ctrl.biometricsInfo.biometryType == 'faceId'
                          ? Icons.face
                          : Icons.fingerprint),
                      const SizedBox(width: 8),
                      Text(
                        '${ctrl.biometricsInfo.displayLabel} Quick Unlock',
                        style: const TextStyle(
                            fontSize: 16, fontWeight: FontWeight.bold),
                      ),
                    ],
                  ),
                  const SizedBox(height: 6),
                  Text(
                    ctrl.biometricUnlockEnabled
                        ? 'Enabled: vault unlock credential is hardware-sealed in Apple Keychain (never synced to iCloud).'
                        : 'Optional: seal your vault passphrase in Apple Keychain behind ${ctrl.biometricsInfo.displayLabel} (ThisDeviceOnly, never iCloud-synced).',
                  ),
                  const SizedBox(height: 10),
                  if (!ctrl.biometricUnlockEnabled) ...[
                    TextField(
                      key: const Key('biometric-passphrase-input'),
                      controller: _bioPassCtrl,
                      obscureText: true,
                      autocorrect: false,
                      enableSuggestions: false,
                      decoration: const InputDecoration(
                        labelText: 'Confirm Vault Passphrase',
                      ),
                    ),
                    const SizedBox(height: 10),
                    FilledButton.icon(
                      key: const Key('btn-enable-biometrics'),
                      icon: Icon(ctrl.biometricsInfo.biometryType == 'faceId'
                          ? Icons.face
                          : Icons.fingerprint),
                      label: Text('Enable ${ctrl.biometricsInfo.displayLabel}'),
                      onPressed: () async {
                        final p = _bioPassCtrl.text;
                        _bioPassCtrl.clear();
                        await ctrl.enableBiometricUnlock(p);
                      },
                    ),
                  ] else
                    OutlinedButton.icon(
                      key: const Key('btn-disable-biometrics'),
                      icon: const Icon(Icons.no_encryption_gmailerrorred),
                      label:
                          Text('Disable ${ctrl.biometricsInfo.displayLabel}'),
                      onPressed: ctrl.disableBiometricUnlock,
                    ),
                ],
              ),
            ),
          ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Encrypted Backup & Recovery',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 6),
                Text(
                    'Active Vault Fingerprint: ${sess.seedFingerprint} (sealed in MCW1).'),
                const SizedBox(height: 10),
                TextField(
                  controller: _bakPassCtrl,
                  obscureText: true,
                  autocorrect: false,
                  enableSuggestions: false,
                  decoration: const InputDecoration(
                    labelText: 'Backup Passphrase (min 8 chars)',
                  ),
                ),
                const SizedBox(height: 10),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: [
                    FilledButton.icon(
                      onPressed: () {
                        final res =
                            ctrl.exportEncryptedBackup(_bakPassCtrl.text);
                        _bakPassCtrl.clear();
                        if (res != null) {
                          setState(() {
                            _backupOutput =
                                'MCW1 Backup (${res['bytes']} B)\nSHA-256: ${res['sha256']}\nBase64:\n${res['mcw_base64']}';
                          });
                        }
                      },
                      icon: const Icon(Icons.download),
                      label: const Text('Export Encrypted MCW1'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () {
                        final res = ctrl.revealRecoveryCode();
                        if (res != null) {
                          final phrase = (res['recovery_phrase'] as String?) ?? '';
                          setState(() {
                            _backupOutput =
                                'KEEP OFFLINE — 24-Word Recovery Phrase:\n$phrase\n\nCompact mscseed1… Code:\n${res['recovery_code']}\nFingerprint: ${res['seed_fingerprint']}';
                          });
                        }
                      },
                      icon: const Icon(Icons.key),
                      label: const Text('Reveal 24-Word Phrase'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () {
                        final res = ctrl.exportAuditKey();
                        if (res != null) {
                          setState(() {
                            _backupOutput =
                                'Read-Only Auditor View Key (Cannot Spend):\nspend_pk: ${res['spend_pk']}\nx25519_sk: ${res['x25519_sk']}';
                          });
                        }
                      },
                      icon: const Icon(Icons.visibility),
                      label: const Text('Auditor View Key'),
                    ),
                  ],
                ),
                if (_backupOutput != null) ...[
                  const SizedBox(height: 10),
                  SelectableText(
                    _backupOutput!,
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                  ),
                  Row(
                    children: [
                      TextButton.icon(
                        onPressed: () => _copy(_backupOutput!, 'secret backup',
                            sensitive: true),
                        icon: const Icon(Icons.copy, size: 16),
                        label: const Text('Copy (60s local-only)'),
                      ),
                      TextButton(
                        onPressed: () => setState(() => _backupOutput = null),
                        child: const Text('Clear Secret Display'),
                      ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'Unified Contacts (L1 + Shielded msc1… + QSB)',
                  style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _ctNameCtrl,
                  decoration: const InputDecoration(labelText: 'Contact Name'),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _ctShieldedCtrl,
                  decoration:
                      const InputDecoration(labelText: 'Shielded msc1... Address'),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _ctQsbCtrl,
                  decoration: const InputDecoration(
                      labelText: 'QSB Payment Code (qsbt1... / qsb1...)'),
                ),
                const SizedBox(height: 8),
                TextField(
                  controller: _ctL1Ctrl,
                  decoration: const InputDecoration(
                      labelText: 'Public L1 Address (tb1q... / bc1...)'),
                ),
                const SizedBox(height: 10),
                FilledButton.icon(
                  onPressed: () async {
                    final name = _ctNameCtrl.text.trim();
                    if (name.isEmpty) return;
                    await ctrl.addContact(ContactEntry(
                      id: DateTime.now().microsecondsSinceEpoch.toString(),
                      name: name,
                      shieldedAddress: _ctShieldedCtrl.text.trim(),
                      qsbAddress: _ctQsbCtrl.text.trim(),
                      l1Address: _ctL1Ctrl.text.trim(),
                    ));
                    _ctNameCtrl.clear();
                    _ctShieldedCtrl.clear();
                    _ctQsbCtrl.clear();
                    _ctL1Ctrl.clear();
                  },
                  icon: const Icon(Icons.person_add),
                  label: const Text('Save Unified Contact'),
                ),
                const SizedBox(height: 8),
                ...ctrl.contacts.map(
                  (c) => ListTile(
                    contentPadding: EdgeInsets.zero,
                    title: Text(c.name),
                    subtitle: Text([
                      if (c.shieldedAddress.isNotEmpty) 'PQ msc1…',
                      if (c.qsbAddress.isNotEmpty) 'QSB',
                      if (c.l1Address.isNotEmpty) 'L1',
                    ].join(' · ')),
                    trailing: IconButton(
                      icon: const Icon(Icons.delete_outline),
                      onPressed: () => ctrl.deleteContact(c.id),
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}
