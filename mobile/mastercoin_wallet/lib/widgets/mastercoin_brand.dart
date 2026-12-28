import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../theme/mastercoin_theme.dart';

/// Crisp Retina vector rendering of the official Mastercoin M+O dimensional
/// coin emblem (`src/qt/res/src/mastercoin-dimensional.svg`).
class MastercoinEmblem extends StatelessWidget {
  final double size;
  final bool glow;

  const MastercoinEmblem({
    super.key,
    this.size = 64,
    this.glow = false,
  });

  @override
  Widget build(BuildContext context) {
    final painter = SizedBox(
      width: size,
      height: size,
      child: CustomPaint(
        painter: _MastercoinEmblemPainter(),
      ),
    );
    if (!glow) return painter;
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        shape: BoxShape.circle,
        boxShadow: [
          BoxShadow(
            color: MastercoinColors.brightCyan.withValues(alpha: 0.34),
            blurRadius: size * 0.48,
            spreadRadius: size * 0.04,
          ),
          BoxShadow(
            color: MastercoinColors.primaryBlue.withValues(alpha: 0.42),
            blurRadius: size * 0.24,
            offset: Offset(0, size * 0.08),
          ),
        ],
      ),
      child: painter,
    );
  }
}

class _MastercoinEmblemPainter extends CustomPainter {
  @override
  void paint(Canvas canvas, Size size) {
    final s = size.shortestSide / 512.0;
    canvas.save();
    canvas.scale(s, s);

    const center = Offset(256, 256);

    // 1. Primary sapphire-to-deep-cobalt radial coin fill.
    final coinPaint = Paint()
      ..shader = const RadialGradient(
        center: Alignment(-0.36, -0.52),
        radius: 0.92,
        colors: [
          Color(0xFF0FA8EE),
          Color(0xFF0066AC),
          Color(0xFF00285E),
        ],
        stops: [0.0, 0.48, 1.0],
      ).createShader(Rect.fromCircle(center: center, radius: 244));
    canvas.drawCircle(center, 244, coinPaint);

    // 2. Subtle metallic rim bevel.
    final rimPaint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 5
      ..shader = const LinearGradient(
        begin: Alignment.topLeft,
        end: Alignment.bottomRight,
        colors: [
          Color(0x996DD5FA),
          Color(0x18FFFFFF),
          Color(0x88001233),
        ],
      ).createShader(const Rect.fromLTWH(0, 0, 512, 512));
    canvas.drawCircle(center, 241, rimPaint);

    // 3. Concentric inner white ring.
    final whitePaint = Paint()
      ..shader = const LinearGradient(
        begin: Alignment.topCenter,
        end: Alignment.bottomCenter,
        colors: [Color(0xFFFFFFFF), Color(0xFFE6F3FC)],
      ).createShader(const Rect.fromLTWH(0, 60, 512, 392));

    final ringPaint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 11
      ..shader = whitePaint.shader;
    canvas.drawCircle(center, 211, ringPaint);

    // 4. Iconic Mastercoin M wings framing the circular negative-space arc
    //    around the central O orb (matching mastercoin-dimensional.svg).
    final orbCenter = const Offset(256, 286);
    const arcR = 84.0;

    // Exact SVG arc endpoints for left & right M wings.
    final leftWing = Path()
      ..moveTo(206, 134)
      ..lineTo(104, 336)
      ..lineTo(178.68, 318.82)
      ..arcTo(
        Rect.fromCircle(center: orbCenter, radius: arcR),
        math.atan2(318.82 - 286.0, 178.68 - 256.0),
        _sweepClockwise(
          math.atan2(318.82 - 286.0, 178.68 - 256.0),
          math.atan2(203.84 - 286.0, 238.54 - 256.0),
        ),
        false,
      )
      ..close();

    final rightWing = Path()
      ..moveTo(306, 134)
      ..lineTo(273.46, 203.84)
      ..arcTo(
        Rect.fromCircle(center: orbCenter, radius: arcR),
        math.atan2(203.84 - 286.0, 273.46 - 256.0),
        _sweepClockwise(
          math.atan2(203.84 - 286.0, 273.46 - 256.0),
          math.atan2(318.82 - 286.0, 333.32 - 256.0),
        ),
        false,
      )
      ..lineTo(408, 336)
      ..close();

    // Soft drop shadow behind emblem.
    final shadowPaint = Paint()
      ..color = const Color(0x45001230)
      ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 5);
    canvas.save();
    canvas.translate(0, 4);
    canvas.drawPath(leftWing, shadowPaint);
    canvas.drawPath(rightWing, shadowPaint);
    canvas.drawCircle(orbCenter, 61, shadowPaint);
    canvas.restore();

    canvas.drawPath(leftWing, whitePaint);
    canvas.drawPath(rightWing, whitePaint);
    canvas.drawCircle(orbCenter, 61, whitePaint);

    canvas.restore();
  }

  double _sweepClockwise(double start, double end) {
    var diff = end - start;
    while (diff < 0) {
      diff += 2 * math.pi;
    }
    return diff;
  }

  @override
  bool shouldRepaint(covariant CustomPainter oldDelegate) => false;
}

/// Elevated glass-inspired card with subtle hairline border and depth.
class GlassCard extends StatelessWidget {
  final Widget child;
  final EdgeInsetsGeometry padding;
  final Color? accentColor;
  final BorderRadius? borderRadius;

  const GlassCard({
    super.key,
    required this.child,
    this.padding = const EdgeInsets.all(18),
    this.accentColor,
    this.borderRadius,
  });

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final radius = borderRadius ?? BorderRadius.circular(18);
    final borderCol = accentColor != null
        ? accentColor!.withValues(alpha: isDark ? 0.36 : 0.28)
        : isDark
            ? MastercoinColors.brightCyan.withValues(alpha: 0.14)
            : MastercoinColors.primaryBlue.withValues(alpha: 0.14);

    return Container(
      margin: const EdgeInsets.symmetric(vertical: 6),
      decoration: BoxDecoration(
        borderRadius: radius,
        gradient: isDark
            ? const LinearGradient(
                begin: Alignment.topLeft,
                end: Alignment.bottomRight,
                colors: [
                  Color(0xFF102036),
                  Color(0xFF0A1525),
                ],
              )
            : const LinearGradient(
                begin: Alignment.topLeft,
                end: Alignment.bottomRight,
                colors: [
                  Color(0xFFFFFFFF),
                  Color(0xFFF6FAFE),
                ],
              ),
        border: Border.all(color: borderCol, width: 1),
        boxShadow: [
          BoxShadow(
            color: isDark
                ? Colors.black.withValues(alpha: 0.28)
                : MastercoinColors.deepBlue.withValues(alpha: 0.06),
            blurRadius: isDark ? 20 : 14,
            offset: const Offset(0, 6),
          ),
        ],
      ),
      child: Padding(padding: padding, child: child),
    );
  }
}

/// Compact pill status badge with glowing live dot.
class StatusPill extends StatelessWidget {
  final String label;
  final Color color;
  final IconData? icon;

  const StatusPill({
    super.key,
    required this.label,
    required this.color,
    this.icon,
  });

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
      decoration: BoxDecoration(
        color: color.withValues(alpha: isDark ? 0.16 : 0.12),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: color.withValues(alpha: 0.34), width: 1),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (icon != null) ...[
            Icon(icon, size: 13, color: color),
            const SizedBox(width: 5),
          ] else ...[
            Container(
              width: 7,
              height: 7,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                color: color,
                boxShadow: [
                  BoxShadow(
                    color: color.withValues(alpha: 0.6),
                    blurRadius: 6,
                  ),
                ],
              ),
            ),
            const SizedBox(width: 6),
          ],
          Flexible(
            child: Text(
              label,
              overflow: TextOverflow.ellipsis,
              maxLines: 1,
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w600,
                letterSpacing: 0.2,
                color: isDark ? Colors.white.withValues(alpha: 0.92) : color,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// Apple Wallet / Phantom-style circular tactile quick action button.
class ActionOrbButton extends StatelessWidget {
  final IconData icon;
  final String label;
  final Color accent;
  final VoidCallback? onTap;

  const ActionOrbButton({
    super.key,
    required this.icon,
    required this.label,
    this.accent = MastercoinColors.brightCyan,
    this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final enabled = onTap != null;
    return InkWell(
      onTap: enabled
          ? () {
              HapticFeedback.lightImpact();
              onTap!();
            }
          : null,
      borderRadius: BorderRadius.circular(18),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 4),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            AnimatedContainer(
              duration: const Duration(milliseconds: 160),
              width: 48,
              height: 48,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                gradient: LinearGradient(
                  begin: Alignment.topLeft,
                  end: Alignment.bottomRight,
                  colors: [
                    accent.withValues(alpha: isDark ? 0.26 : 0.16),
                    accent.withValues(alpha: isDark ? 0.12 : 0.08),
                  ],
                ),
                border: Border.all(
                  color: accent.withValues(alpha: isDark ? 0.42 : 0.30),
                ),
              ),
              child: Icon(
                icon,
                color: enabled
                    ? (isDark ? Colors.white : accent)
                    : Colors.white38,
                size: 22,
              ),
            ),
            const SizedBox(height: 6),
            Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w600,
                color: isDark ? Colors.white.withValues(alpha: 0.88) : null,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Real-time vault passphrase entropy strength indicator.
class PassphraseStrengthBar extends StatelessWidget {
  final String passphrase;

  const PassphraseStrengthBar({super.key, required this.passphrase});

  int _score(String value) {
    if (value.isEmpty) return 0;
    var pts = 0;
    if (value.length >= 8) pts++;
    if (value.length >= 12) pts++;
    if (value.length >= 16) pts++;
    final hasUpper = value.contains(RegExp(r'[A-Z]'));
    final hasLower = value.contains(RegExp(r'[a-z]'));
    final hasDigit = value.contains(RegExp(r'[0-9]'));
    final hasSym = value.contains(RegExp(r'[^A-Za-z0-9]'));
    final classes =
        (hasUpper ? 1 : 0) + (hasLower ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSym ? 1 : 0);
    if (classes >= 3 && value.length >= 10) pts++;
    return pts.clamp(0, 4);
  }

  @override
  Widget build(BuildContext context) {
    if (passphrase.isEmpty) return const SizedBox.shrink();
    final score = _score(passphrase);
    final (label, color) = switch (score) {
      <= 1 => ('Too Short / Weak', MastercoinColors.dangerRed),
      2 => ('Fair', MastercoinColors.warningAmber),
      3 => ('Strong', MastercoinColors.brightCyan),
      _ => ('Quantum-Grade Vault Passphrase', MastercoinColors.shieldedEmerald),
    };

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const SizedBox(height: 8),
        Row(
          children: [
            for (var i = 0; i < 4; i++) ...[
              Expanded(
                child: AnimatedContainer(
                  duration: const Duration(milliseconds: 180),
                  height: 4,
                  decoration: BoxDecoration(
                    borderRadius: BorderRadius.circular(99),
                    color: i < score
                        ? color
                        : Colors.white.withValues(alpha: 0.10),
                  ),
                ),
              ),
              if (i < 3) const SizedBox(width: 6),
            ],
          ],
        ),
        const SizedBox(height: 5),
        Text(
          label,
          style: TextStyle(
            fontSize: 11.5,
            fontWeight: FontWeight.w600,
            color: color,
          ),
        ),
      ],
    );
  }
}

/// Crisp circular coin badge for MSC, BTC, USDT, or custom properties.
class AssetCoinBadge extends StatelessWidget {
  final int assetId;
  final String symbol;
  final double size;

  const AssetCoinBadge({
    super.key,
    required this.assetId,
    required this.symbol,
    this.size = 40,
  });

  @override
  Widget build(BuildContext context) {
    if (assetId == 1 || symbol.toUpperCase() == 'MSC') {
      return MastercoinEmblem(size: size);
    }
    final (bg1, bg2, glyph) = switch (assetId) {
      0 => (const Color(0xFFF7931A), const Color(0xFFC26906), '₿'),
      31 => (const Color(0xFF26A17B), const Color(0xFF146E53), '₮'),
      _ => (
          MastercoinColors.primaryBlue,
          MastercoinColors.deepBlue,
          symbol.isNotEmpty ? symbol.substring(0, 1).toUpperCase() : '#',
        ),
    };
    return Container(
      width: size,
      height: size,
      alignment: Alignment.center,
      decoration: BoxDecoration(
        shape: BoxShape.circle,
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [bg1, bg2],
        ),
        boxShadow: [
          BoxShadow(
            color: bg1.withValues(alpha: 0.28),
            blurRadius: 10,
            offset: const Offset(0, 3),
          ),
        ],
      ),
      child: Text(
        glyph,
        style: TextStyle(
          color: Colors.white,
          fontSize: size * 0.48,
          fontWeight: FontWeight.w800,
        ),
      ),
    );
  }
}
