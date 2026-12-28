import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../state/wallet_controller.dart';
import '../theme/mastercoin_theme.dart';
import '../widgets/mastercoin_brand.dart';

class OnboardingScreen extends StatefulWidget {
  final WalletController controller;
  const OnboardingScreen({super.key, required this.controller});

  @override
  State<OnboardingScreen> createState() => _OnboardingScreenState();
}

class _OnboardingScreenState extends State<OnboardingScreen> {
  final _passCtrl = TextEditingController();
  final _confirmPassCtrl = TextEditingController();
  final _poolCtrl = TextEditingController(text: '127.0.0.1:18700');
  final _socksCtrl = TextEditingController();
  final _restoreInputCtrl = TextEditingController();

  int _mode = 0; // 0 = unlock (if saved) / create, 1 = create new, 2 = restore
  bool _obscurePass = true;
  bool _obscureConfirm = true;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    _mode = widget.controller.hasSavedVault ? 0 : 1;
    _passCtrl.addListener(_onPassChanged);
  }

  void _onPassChanged() {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    _passCtrl.removeListener(_onPassChanged);
    _passCtrl.dispose();
    _confirmPassCtrl.dispose();
    _poolCtrl.dispose();
    _socksCtrl.dispose();
    _restoreInputCtrl.dispose();
    super.dispose();
  }

  Future<void> _handleCreate() async {
    final p1 = _passCtrl.text;
    final p2 = _confirmPassCtrl.text;
    if (p1.length < 8) {
      _showMsg('Passphrase must be at least 8 characters.', isError: true);
      return;
    }
    if (p1 != p2) {
      _showMsg('Passphrases do not match.', isError: true);
      return;
    }
    HapticFeedback.mediumImpact();
    final created = await widget.controller.createNewWallet(
      passphrase: p1,
      poolAddr: _poolCtrl.text.trim(),
      socks5Proxy: _socksCtrl.text.trim(),
    );
    _passCtrl.clear();
    _confirmPassCtrl.clear();
    if (created != null && mounted) {
      final phrase = created.recoveryPhrase.isNotEmpty
          ? created.recoveryPhrase
          : created.recoveryCode;
      final words = created.recoveryPhrase
          .trim()
          .split(RegExp(r'\s+'))
          .where((w) => w.isNotEmpty)
          .toList();
      await showDialog<void>(
        context: context,
        barrierDismissible: false,
        builder: (ctx) => AlertDialog(
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(22),
          ),
          title: Row(
            children: [
              const MastercoinEmblem(size: 32),
              const SizedBox(width: 12),
              const Expanded(
                child: Text('Back Up Your 24-Word Recovery Phrase'),
              ),
            ],
          ),
          content: SingleChildScrollView(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                const Text(
                  'Write down these 24 words offline in order. They restore your wallet across macOS, Windows, Linux, iOS, and Android. '
                  'Your encrypted MCW1 vault is also sealed in Apple Keychain on this device.',
                  style: TextStyle(height: 1.4),
                ),
                const SizedBox(height: 14),
                if (words.isNotEmpty)
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: [
                      for (var i = 0; i < words.length; i++)
                        Container(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 10,
                            vertical: 6,
                          ),
                          decoration: BoxDecoration(
                            color: MastercoinColors.primaryBlue
                                .withValues(alpha: 0.14),
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(
                              color: MastercoinColors.brightCyan
                                  .withValues(alpha: 0.25),
                            ),
                          ),
                          child: Text(
                            '${i + 1}. ${words[i]}',
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 12.5,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        ),
                    ],
                  )
                else
                  SelectableText(
                    created.recoveryCode,
                    style: const TextStyle(
                      fontFamily: 'monospace',
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                const SizedBox(height: 12),
                StatusPill(
                  label: 'Seed Fingerprint: ${created.session.seedFingerprint}',
                  color: MastercoinColors.brightCyan,
                  icon: Icons.fingerprint,
                ),
              ],
            ),
          ),
          actions: [
            TextButton.icon(
              onPressed: () async {
                HapticFeedback.mediumImpact();
                final bridge = widget.controller.appleBridge;
                if (bridge != null) {
                  await bridge.copySecure(phrase, ttlSeconds: 60);
                } else {
                  await Clipboard.setData(ClipboardData(text: phrase));
                  Timer(const Duration(seconds: 60), () async {
                    try {
                      final cur = await Clipboard.getData(Clipboard.kTextPlain);
                      if (cur?.text == phrase) {
                        await Clipboard.setData(const ClipboardData(text: ''));
                      }
                    } catch (_) {}
                  });
                }
                if (mounted) {
                  _showMsg(
                      'Copied recovery phrase (local-only, auto-clears in 60s).');
                }
              },
              icon: const Icon(Icons.copy, size: 16),
              label: const Text('Copy 24-Word Phrase'),
            ),
            FilledButton.icon(
              onPressed: () => Navigator.of(ctx).pop(),
              icon: const Icon(Icons.verified_user, size: 18),
              label: const Text('I Saved It Offline'),
            ),
          ],
        ),
      );
    }
  }

  Future<void> _handleUnlock() async {
    HapticFeedback.lightImpact();
    final pass = _passCtrl.text;
    _passCtrl.clear();
    await widget.controller.unlockSavedVault(
      passphrase: pass,
      poolAddr: _poolCtrl.text.trim(),
      socks5Proxy: _socksCtrl.text.trim(),
    );
  }

  Future<void> _handleBiometricUnlock() async {
    HapticFeedback.lightImpact();
    await widget.controller.unlockWithBiometrics(
      poolAddr: _poolCtrl.text.trim(),
      socks5Proxy: _socksCtrl.text.trim(),
    );
  }

  Future<void> _handleRestore() async {
    final input = _restoreInputCtrl.text.trim();
    final pass = _passCtrl.text;
    if (input.isEmpty) {
      _showMsg(
          'Enter a 24-word (or 12-word) recovery phrase, mscseed1... code, or MCW1 base64 backup.',
          isError: true);
      return;
    }
    if (pass.length < 8) {
      _showMsg('Enter a passphrase (min 8 chars).', isError: true);
      return;
    }
    HapticFeedback.mediumImpact();
    _passCtrl.clear();
    _restoreInputCtrl.clear();
    if (input.toLowerCase().startsWith('mscseed1')) {
      await widget.controller.restoreFromRecoveryCode(
        recoveryCode: input,
        newVaultPassphrase: pass,
        poolAddr: _poolCtrl.text.trim(),
        socks5Proxy: _socksCtrl.text.trim(),
      );
    } else if (input.contains(RegExp(r'\s+'))) {
      await widget.controller.restoreFromRecoveryPhrase(
        recoveryPhrase: input,
        newVaultPassphrase: pass,
        poolAddr: _poolCtrl.text.trim(),
        socks5Proxy: _socksCtrl.text.trim(),
      );
    } else {
      await widget.controller.restoreFromMcwBackup(
        mcwBase64: input,
        passphrase: pass,
        poolAddr: _poolCtrl.text.trim(),
        socks5Proxy: _socksCtrl.text.trim(),
      );
    }
  }

  void _showMsg(String msg, {bool isError = false}) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(msg),
        backgroundColor:
            isError ? MastercoinColors.dangerRed : MastercoinColors.primaryBlue,
      ),
    );
  }

  Widget _buildHeroShowcase(WalletController ctrl, {required bool isWide}) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Container(
      padding: EdgeInsets.all(isWide ? 28 : 22),
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(24),
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: isDark
              ? const [
                  Color(0xFF0E3A68),
                  Color(0xFF071D38),
                  Color(0xFF050F1E),
                ]
              : const [
                  Color(0xFF0A7EC2),
                  Color(0xFF064482),
                ],
        ),
        border: Border.all(
          color: MastercoinColors.brightCyan.withValues(alpha: 0.28),
        ),
        boxShadow: [
          BoxShadow(
            color: MastercoinColors.primaryBlue.withValues(alpha: 0.24),
            blurRadius: 32,
            offset: const Offset(0, 12),
          ),
        ],
      ),
      child: Column(
        crossAxisAlignment:
            isWide ? CrossAxisAlignment.start : CrossAxisAlignment.center,
        children: [
          Row(
            mainAxisAlignment:
                isWide ? MainAxisAlignment.start : MainAxisAlignment.center,
            children: [
              MastercoinEmblem(size: isWide ? 68 : 60, glow: true),
              const SizedBox(width: 14),
              Flexible(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'MASTERCOIN',
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        color: Colors.white,
                        fontSize: 22,
                        fontWeight: FontWeight.w800,
                        letterSpacing: 1.4,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      'Quantum-Safe Light Vault',
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        color: Colors.white.withValues(alpha: 0.78),
                        fontSize: 13.5,
                        fontWeight: FontWeight.w500,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 18),
          Text(
            '0 GB Chain · Hybrid Post-Quantum · Private by Default',
            textAlign: isWide ? TextAlign.left : TextAlign.center,
            style: const TextStyle(
              color: Colors.white,
              fontSize: 15,
              fontWeight: FontWeight.w600,
              height: 1.35,
            ),
          ),
          const SizedBox(height: 14),
          Wrap(
            alignment: isWide ? WrapAlignment.start : WrapAlignment.center,
            spacing: 8,
            runSpacing: 8,
            children: [
              const StatusPill(
                label: 'ML-KEM + SLH-DSA',
                color: MastercoinColors.shieldedEmerald,
                icon: Icons.verified_user,
              ),
              const StatusPill(
                label: 'Universal msc1…',
                color: MastercoinColors.brightCyan,
                icon: Icons.shield,
              ),
              const StatusPill(
                label: 'Zero-Fee Batcher',
                color: Color(0xFF818CF8),
                icon: Icons.bolt,
              ),
              if (ctrl.biometricsInfo.available)
                StatusPill(
                  label: '${ctrl.biometricsInfo.displayLabel} Ready',
                  color: MastercoinColors.shieldedEmerald,
                  icon: ctrl.biometricsInfo.biometryType == 'faceId'
                      ? Icons.face
                      : Icons.fingerprint,
                ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildVaultForm(WalletController ctrl) {
    return GlassCard(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          SegmentedButton<int>(
            segments: [
              if (ctrl.hasSavedVault)
                const ButtonSegment(
                  value: 0,
                  icon: Icon(Icons.lock_open, size: 16),
                  label: Text('Unlock'),
                ),
              const ButtonSegment(
                value: 1,
                icon: Icon(Icons.add_circle_outline, size: 16),
                label: Text('Create'),
              ),
              const ButtonSegment(
                value: 2,
                icon: Icon(Icons.restore, size: 16),
                label: Text('Restore'),
              ),
            ],
            selected: {_mode},
            onSelectionChanged: (s) {
              HapticFeedback.selectionClick();
              setState(() => _mode = s.first);
            },
          ),
          const SizedBox(height: 18),
          if (ctrl.lastError != null) ...[
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: MastercoinColors.dangerRed.withValues(alpha: 0.16),
                borderRadius: BorderRadius.circular(12),
                border: Border.all(
                  color: MastercoinColors.dangerRed.withValues(alpha: 0.40),
                ),
              ),
              child: Row(
                children: [
                  const Icon(
                    Icons.error_outline,
                    color: MastercoinColors.dangerRed,
                    size: 18,
                  ),
                  const SizedBox(width: 8),
                  Expanded(child: Text(ctrl.lastError!)),
                ],
              ),
            ),
            const SizedBox(height: 14),
          ],
          if (_mode == 0 &&
              ctrl.hasSavedVault &&
              ctrl.biometricsInfo.available &&
              ctrl.biometricUnlockEnabled) ...[
            FilledButton.icon(
              key: const Key('onboarding-biometric-unlock'),
              style: FilledButton.styleFrom(
                backgroundColor: MastercoinColors.shieldedEmerald,
                foregroundColor: Colors.white,
                minimumSize: const Size.fromHeight(52),
              ),
              onPressed: _busy ? null : _handleBiometricUnlock,
              icon: Icon(
                ctrl.biometricsInfo.biometryType == 'faceId'
                    ? Icons.face
                    : Icons.fingerprint,
                size: 22,
              ),
              label: Text('Unlock with ${ctrl.biometricsInfo.displayLabel}'),
            ),
            const SizedBox(height: 14),
            Row(
              children: [
                const Expanded(child: Divider()),
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 12),
                  child: Text(
                    'or enter passphrase',
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                ),
                const Expanded(child: Divider()),
              ],
            ),
            const SizedBox(height: 14),
          ],
          if (_mode == 2) ...[
            TextField(
              key: const Key('restore-input'),
              controller: _restoreInputCtrl,
              autocorrect: false,
              enableSuggestions: false,
              maxLines: 3,
              decoration: const InputDecoration(
                labelText:
                    '24-Word (or 12-Word) Recovery Phrase, mscseed1… or MCW1',
                hintText:
                    'Enter 24 or 12 recovery words separated by spaces, mscseed1..., or MCW1 base64',
                prefixIcon: Icon(Icons.key_outlined),
              ),
            ),
            const SizedBox(height: 12),
          ],
          TextField(
            key: const Key('vault-passphrase'),
            controller: _passCtrl,
            obscureText: _obscurePass,
            autocorrect: false,
            enableSuggestions: false,
            onSubmitted: (_) {
              if (!_busy && _mode == 0) _handleUnlock();
            },
            decoration: InputDecoration(
              labelText: _mode == 0
                  ? 'Vault Passphrase'
                  : _mode == 1
                      ? 'New Vault Passphrase (min 8 chars)'
                      : 'Passphrase (unlocks MCW1 or seals restored vault)',
              prefixIcon: const Icon(Icons.lock_outline),
              suffixIcon: IconButton(
                tooltip: _obscurePass ? 'Show passphrase' : 'Hide passphrase',
                icon: Icon(
                  _obscurePass
                      ? Icons.visibility_outlined
                      : Icons.visibility_off_outlined,
                ),
                onPressed: () => setState(() => _obscurePass = !_obscurePass),
              ),
            ),
          ),
          if (_mode == 1) ...[
            PassphraseStrengthBar(passphrase: _passCtrl.text),
            const SizedBox(height: 12),
            TextField(
              key: const Key('vault-passphrase-confirm'),
              controller: _confirmPassCtrl,
              obscureText: _obscureConfirm,
              onSubmitted: (_) {
                if (!_busy) _handleCreate();
              },
              decoration: InputDecoration(
                labelText: 'Confirm Vault Passphrase',
                prefixIcon: const Icon(Icons.verified_outlined),
                suffixIcon: IconButton(
                  tooltip:
                      _obscureConfirm ? 'Show passphrase' : 'Hide passphrase',
                  icon: Icon(
                    _obscureConfirm
                        ? Icons.visibility_outlined
                        : Icons.visibility_off_outlined,
                  ),
                  onPressed: () =>
                      setState(() => _obscureConfirm = !_obscureConfirm),
                ),
              ),
            ),
          ],
          const SizedBox(height: 10),
          Theme(
            data: Theme.of(context).copyWith(dividerColor: Colors.transparent),
            child: ExpansionTile(
              tilePadding: EdgeInsets.zero,
              leading: const Icon(Icons.hub_outlined, size: 20),
              title: const Text(
                'Network & Tor Settings (0 GB Light Mode)',
                style: TextStyle(fontSize: 13.5, fontWeight: FontWeight.w600),
              ),
              children: [
                TextField(
                  controller: _poolCtrl,
                  decoration: const InputDecoration(
                    labelText: 'Shielded Pool / Light Server (host:port)',
                    hintText: '127.0.0.1:18700',
                    prefixIcon: Icon(Icons.dns_outlined),
                  ),
                ),
                const SizedBox(height: 10),
                TextField(
                  controller: _socksCtrl,
                  decoration: const InputDecoration(
                    labelText: 'Optional Tor SOCKS5 Proxy (host:port)',
                    hintText: '127.0.0.1:9050',
                    prefixIcon: Icon(Icons.vpn_lock_outlined),
                  ),
                ),
                const SizedBox(height: 8),
              ],
            ),
          ),
          const SizedBox(height: 14),
          FilledButton.icon(
            key: const Key('onboarding-submit'),
            style: FilledButton.styleFrom(
              minimumSize: const Size.fromHeight(52),
            ),
            onPressed: _busy
                ? null
                : () async {
                    setState(() => _busy = true);
                    try {
                      if (_mode == 0) {
                        await _handleUnlock();
                      } else if (_mode == 1) {
                        await _handleCreate();
                      } else {
                        await _handleRestore();
                      }
                    } finally {
                      if (mounted) setState(() => _busy = false);
                    }
                  },
            icon: _busy
                ? const SizedBox(
                    width: 18,
                    height: 18,
                    child: CircularProgressIndicator(
                      strokeWidth: 2,
                      color: Colors.white,
                    ),
                  )
                : Icon(
                    _mode == 0
                        ? Icons.lock_open
                        : _mode == 1
                            ? Icons.shield
                            : Icons.restore,
                  ),
            label: Text(
              _mode == 0
                  ? 'Unlock Encrypted Vault'
                  : _mode == 1
                      ? 'Create Encrypted MCW1 Wallet'
                      : 'Restore & Seal Vault',
            ),
          ),
          const SizedBox(height: 14),
          Text(
            'Experimental software — test on Signet/Stagenet first and back up your 24-word recovery phrase offline.',
            textAlign: TextAlign.center,
            style: Theme.of(context).textTheme.bodySmall?.copyWith(
                  color: Theme.of(context)
                      .textTheme
                      .bodySmall
                      ?.color
                      ?.withValues(alpha: 0.72),
                ),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    return Scaffold(
      appBar: AppBar(
        title: const Row(
          children: [
            MastercoinEmblem(size: 26),
            SizedBox(width: 10),
            Text(
              'Mastercoin',
              style: TextStyle(fontWeight: FontWeight.w700, letterSpacing: 0.2),
            ),
          ],
        ),
        actions: [
          IconButton(
            tooltip: 'Toggle Dark/Light Theme',
            icon: Icon(ctrl.darkMode ? Icons.light_mode : Icons.dark_mode),
            onPressed: ctrl.toggleTheme,
          ),
        ],
      ),
      body: LayoutBuilder(
        builder: (context, constraints) {
          final isWide = constraints.maxWidth >= 860;
          if (isWide) {
            return Center(
              child: SingleChildScrollView(
                padding:
                    const EdgeInsets.symmetric(horizontal: 36, vertical: 24),
                child: ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 960),
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.center,
                    children: [
                      Expanded(
                        flex: 5,
                        child: _buildHeroShowcase(ctrl, isWide: true),
                      ),
                      const SizedBox(width: 28),
                      Expanded(
                        flex: 5,
                        child: _buildVaultForm(ctrl),
                      ),
                    ],
                  ),
                ),
              ),
            );
          }

          return Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 480),
              child: ListView(
                padding: const EdgeInsets.fromLTRB(18, 8, 18, 28),
                children: [
                  _buildHeroShowcase(ctrl, isWide: false),
                  const SizedBox(height: 14),
                  _buildVaultForm(ctrl),
                ],
              ),
            ),
          );
        },
      ),
    );
  }
}
