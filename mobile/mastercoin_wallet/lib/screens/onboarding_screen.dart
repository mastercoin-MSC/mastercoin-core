import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../state/wallet_controller.dart';
import '../theme/mastercoin_theme.dart';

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

  @override
  void initState() {
    super.initState();
    _mode = widget.controller.hasSavedVault ? 0 : 1;
  }

  @override
  void dispose() {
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
          title: const Text('Back Up Your 24-Word Recovery Phrase'),
          content: SingleChildScrollView(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                const Text(
                  'Write down these 24 words offline in order. They restore your wallet across macOS, Windows, Linux, iOS, and Android. '
                  'Your encrypted MCW1 vault is also sealed on this device.',
                ),
                const SizedBox(height: 12),
                if (words.isNotEmpty)
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: [
                      for (var i = 0; i < words.length; i++)
                        Chip(
                          label: Text(
                            '${i + 1}. ${words[i]}',
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 12,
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
                const SizedBox(height: 8),
                Text(
                  'Seed Fingerprint: ${created.session.seedFingerprint}',
                  style: const TextStyle(fontSize: 12),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(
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
              child: const Text('Copy 24-Word Phrase'),
            ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('I Saved It Offline'),
            ),
          ],
        ),
      );
    }
  }

  Future<void> _handleUnlock() async {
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

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    return Scaffold(
      appBar: AppBar(
        title: const Text('Mastercoin'),
        actions: [
          IconButton(
            tooltip: 'Toggle Dark/Light Theme',
            icon: Icon(ctrl.darkMode ? Icons.light_mode : Icons.dark_mode),
            onPressed: ctrl.toggleTheme,
          ),
        ],
      ),
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 480),
          child: ListView(
            padding: const EdgeInsets.all(20),
            children: [
              Container(
                padding: const EdgeInsets.all(20),
                decoration: BoxDecoration(
                  gradient: const LinearGradient(
                    colors: [
                      MastercoinColors.primaryBlue,
                      MastercoinColors.deepBlue,
                    ],
                  ),
                  borderRadius: BorderRadius.circular(16),
                ),
                child: const Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'MASTERCOIN LIGHT WALLET',
                      style: TextStyle(
                        color: Colors.white70,
                        fontSize: 12,
                        letterSpacing: 1.4,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    SizedBox(height: 6),
                    Text(
                      '0 GB Chain · Hybrid PQ · Quantum-Safe',
                      style: TextStyle(
                        color: Colors.white,
                        fontSize: 20,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                    SizedBox(height: 6),
                    Text(
                      'Universal msc1... Shielded PQ + PQ Subaddresses + MCW1 Vault + QSB Cloud-GPU Delegate',
                      style: TextStyle(color: Colors.white70, fontSize: 13),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 16),
              SegmentedButton<int>(
                segments: [
                  if (ctrl.hasSavedVault)
                    const ButtonSegment(value: 0, label: Text('Unlock')),
                  const ButtonSegment(value: 1, label: Text('Create')),
                  const ButtonSegment(value: 2, label: Text('Restore')),
                ],
                selected: {_mode},
                onSelectionChanged: (s) => setState(() => _mode = s.first),
              ),
              const SizedBox(height: 16),
              if (ctrl.lastError != null)
                Card(
                  color: MastercoinColors.dangerRed.withValues(alpha: 0.18),
                  child: Padding(
                    padding: const EdgeInsets.all(12),
                    child: Text(ctrl.lastError!),
                  ),
                ),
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
                  ),
                ),
                const SizedBox(height: 12),
              ],
              TextField(
                key: const Key('vault-passphrase'),
                controller: _passCtrl,
                obscureText: true,
                autocorrect: false,
                enableSuggestions: false,
                decoration: InputDecoration(
                  labelText: _mode == 0
                      ? 'Vault Passphrase'
                      : _mode == 1
                          ? 'New Vault Passphrase (min 8 chars)'
                          : 'Passphrase (unlocks MCW1 or seals restored vault)',
                ),
              ),
              if (_mode == 1) ...[
                const SizedBox(height: 12),
                TextField(
                  key: const Key('vault-passphrase-confirm'),
                  controller: _confirmPassCtrl,
                  obscureText: true,
                  decoration: const InputDecoration(
                    labelText: 'Confirm Vault Passphrase',
                  ),
                ),
              ],
              const SizedBox(height: 12),
              ExpansionTile(
                title: const Text('Network & Tor Settings (0 GB Light Mode)'),
                children: [
                  Padding(
                    padding: const EdgeInsets.only(bottom: 12),
                    child: TextField(
                      controller: _poolCtrl,
                      decoration: const InputDecoration(
                        labelText: 'Shielded Pool Endpoint (host:port or .onion:port)',
                      ),
                    ),
                  ),
                  Padding(
                    padding: const EdgeInsets.only(bottom: 12),
                    child: TextField(
                      controller: _socksCtrl,
                      decoration: const InputDecoration(
                        labelText: 'Optional Tor SOCKS5 Proxy (e.g. 127.0.0.1:9050)',
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 16),
              if (_mode == 0 && ctrl.biometricUnlockEnabled) ...[
                FilledButton.icon(
                  key: const Key('onboarding-biometric-unlock'),
                  icon: Icon(ctrl.biometricsInfo.biometryType == 'faceId'
                      ? Icons.face
                      : Icons.fingerprint),
                  label: Text('Unlock with ${ctrl.biometricsInfo.displayLabel}'),
                  onPressed: _handleBiometricUnlock,
                ),
                const SizedBox(height: 10),
              ],
              FilledButton.icon(
                key: const Key('onboarding-submit'),
                icon: Icon(_mode == 0
                    ? Icons.lock_open
                    : _mode == 1
                        ? Icons.shield
                        : Icons.restore),
                label: Text(_mode == 0
                    ? 'Unlock Encrypted Vault'
                    : _mode == 1
                        ? 'Create Encrypted MCW1 Wallet'
                        : 'Restore Shielded Wallet'),
                onPressed: _mode == 0
                    ? _handleUnlock
                    : _mode == 1
                        ? _handleCreate
                        : _handleRestore,
              ),
              const SizedBox(height: 14),
              const Text(
                'Experimental software — test on Signet/Stagenet first and back up your 24-word recovery phrase offline.',
                textAlign: TextAlign.center,
                style: TextStyle(fontSize: 11, color: Colors.grey),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
