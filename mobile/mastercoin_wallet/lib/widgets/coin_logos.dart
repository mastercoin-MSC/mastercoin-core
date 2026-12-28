import 'dart:math' as math;

import 'package:flutter/material.dart';

import 'mastercoin_brand.dart';

/// Crisp Retina vector coin badges using each asset's familiar stock logo
/// unified by a shared dimensional coin finish (top-left lighting sheen,
/// specular rim bevel, and brand ambient shadow matching `MastercoinEmblem`).
class CoinLogoBadge extends StatelessWidget {
  final String code;
  final double size;

  const CoinLogoBadge({
    super.key,
    required this.code,
    this.size = 34,
  });

  @override
  Widget build(BuildContext context) {
    final upper = code.trim().toUpperCase();
    if (upper == 'MSC') {
      return MastercoinEmblem(size: size);
    }

    final shadowColor = switch (upper) {
      'BTC' => const Color(0xFFF7931A),
      'XMR' => const Color(0xFFFF6600),
      'USDT' || 'USDT_ARB' => const Color(0xFF26A17B),
      'ETH' => const Color(0xFF627EEA),
      'LTC' => const Color(0xFF345D9D),
      'ZEC' => const Color(0xFFF4B728),
      _ => const Color(0xFF0A84C6),
    };

    final coin = Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        shape: BoxShape.circle,
        boxShadow: [
          BoxShadow(
            color: shadowColor.withValues(alpha: 0.30),
            blurRadius: size * 0.28,
            offset: Offset(0, size * 0.08),
          ),
        ],
      ),
      child: CustomPaint(
        size: Size(size, size),
        painter: _StockCoinPainter(upper),
      ),
    );

    if (upper != 'USDT_ARB') {
      return coin;
    }

    final subSize = size * 0.42;
    return SizedBox(
      width: size,
      height: size,
      child: Stack(
        clipBehavior: Clip.none,
        children: [
          coin,
          Positioned(
            right: -size * 0.06,
            bottom: -size * 0.04,
            child: Container(
              width: subSize,
              height: subSize,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                color: const Color(0xFF213147),
                border: Border.all(
                  color: const Color(0xFF0A1424),
                  width: math.max(1.2, size * 0.045),
                ),
              ),
              child: CustomPaint(
                size: Size(subSize, subSize),
                painter: _ArbitrumMiniPainter(),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// Official Monero stock vector emblem (`#FF6600` upper + white `M` ribbon + `#4C4C4C` base).
class MoneroEmblem extends StatelessWidget {
  final double size;
  const MoneroEmblem({super.key, this.size = 34});

  @override
  Widget build(BuildContext context) => CoinLogoBadge(code: 'XMR', size: size);
}

class _StockCoinPainter extends CustomPainter {
  final String code;
  const _StockCoinPainter(this.code);

  @override
  void paint(Canvas canvas, Size size) {
    final scale = size.shortestSide / 256.0;
    canvas.save();
    canvas.scale(scale, scale);

    final clipCircle = Path()..addOval(const Rect.fromLTWH(0, 0, 256, 256));
    canvas.clipPath(clipCircle);

    switch (code) {
      case 'BTC':
        _paintBitcoin(canvas);
        break;
      case 'XMR':
        _paintMonero(canvas);
        break;
      case 'USDT':
      case 'USDT_ARB':
        _paintTether(canvas);
        break;
      case 'ETH':
        _paintEthereum(canvas);
        break;
      case 'LTC':
        _paintLitecoin(canvas);
        break;
      case 'ZEC':
        _paintZcash(canvas);
        break;
      default:
        _paintFallback(canvas, code);
        break;
    }

    _paintUniformCoinFinish(canvas);
    canvas.restore();
  }

  void _paintRadialCoinBase(Canvas canvas, List<Color> colors) {
    final paint = Paint()
      ..shader = RadialGradient(
        center: const Alignment(-0.36, -0.50),
        radius: 0.94,
        colors: colors,
        stops: const [0.0, 0.48, 1.0],
      ).createShader(const Rect.fromLTWH(0, 0, 256, 256));
    canvas.drawRect(const Rect.fromLTWH(0, 0, 256, 256), paint);
  }

  /// Subtle shared dimensional coin sheen + specular rim bevel across all badges.
  void _paintUniformCoinFinish(Canvas canvas) {
    final sheenPaint = Paint()
      ..shader = RadialGradient(
        center: const Alignment(-0.45, -0.55),
        radius: 0.85,
        colors: [
          Colors.white.withValues(alpha: 0.20),
          Colors.white.withValues(alpha: 0.0),
        ],
      ).createShader(const Rect.fromLTWH(0, 0, 256, 256));
    canvas.drawRect(const Rect.fromLTWH(0, 0, 256, 256), sheenPaint);

    final rimPaint = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 4.5
      ..shader = const LinearGradient(
        begin: Alignment.topLeft,
        end: Alignment.bottomRight,
        colors: [
          Color(0x66FFFFFF),
          Color(0x0EFFFFFF),
          Color(0x55000000),
        ],
      ).createShader(const Rect.fromLTWH(0, 0, 256, 256));
    canvas.drawCircle(const Offset(128, 128), 125.5, rimPaint);
  }

  void _paintBitcoin(Canvas canvas) {
    _paintRadialCoinBase(
      canvas,
      const [Color(0xFFFFA933), Color(0xFFF7931A), Color(0xFFD47408)],
    );

    canvas.save();
    canvas.translate(128, 128);
    canvas.rotate(14 * math.pi / 180);
    canvas.translate(-128, -128);

    final white = Paint()..color = Colors.white;

    // Top & bottom vertical stems
    canvas.drawRect(const Rect.fromLTWH(104, 46, 14, 164), white);
    canvas.drawRect(const Rect.fromLTWH(132, 46, 14, 164), white);

    // Main Bitcoin B body with clean even-odd counter holes
    final bPath = Path()..fillType = PathFillType.evenOdd;
    // Outer silhouette
    bPath.moveTo(74, 68);
    bPath.lineTo(142, 68);
    bPath.cubicTo(168, 68, 178, 82, 178, 98);
    bPath.cubicTo(178, 112, 168, 122, 155, 125);
    bPath.cubicTo(174, 128, 185, 140, 185, 157);
    bPath.cubicTo(185, 178, 169, 188, 143, 188);
    bPath.lineTo(74, 188);
    bPath.lineTo(74, 173);
    bPath.lineTo(86, 173);
    bPath.lineTo(86, 83);
    bPath.lineTo(74, 83);
    bPath.close();

    // Upper bowl counter
    bPath.moveTo(112, 86);
    bPath.lineTo(137, 86);
    bPath.cubicTo(149, 86, 155, 92, 155, 101);
    bPath.cubicTo(155, 111, 149, 117, 137, 117);
    bPath.lineTo(112, 117);
    bPath.close();

    // Lower bowl counter
    bPath.moveTo(112, 134);
    bPath.lineTo(141, 134);
    bPath.cubicTo(155, 134, 162, 141, 162, 152);
    bPath.cubicTo(162, 163, 155, 170, 141, 170);
    bPath.lineTo(112, 170);
    bPath.close();

    canvas.drawPath(bPath, white);
    canvas.restore();
  }

  void _paintMonero(Canvas canvas) {
    // Pure white base circle forms the uniform 24-unit white 'M' ribbon.
    canvas.drawRect(
      const Rect.fromLTWH(0, 0, 256, 256),
      Paint()..color = Colors.white,
    );

    final orangePath = Path()
      ..moveTo(0, 0)
      ..lineTo(256, 0)
      ..lineTo(256, 152)
      ..lineTo(205, 152)
      ..lineTo(205, 62)
      ..lineTo(128, 139)
      ..lineTo(51, 62)
      ..lineTo(51, 152)
      ..lineTo(0, 152)
      ..close();
    canvas.drawPath(orangePath, Paint()..color = const Color(0xFFFF6600));

    final charcoalPath = Path()
      ..moveTo(0, 176)
      ..lineTo(75, 176)
      ..lineTo(75, 120)
      ..lineTo(128, 173)
      ..lineTo(181, 120)
      ..lineTo(181, 176)
      ..lineTo(256, 176)
      ..lineTo(256, 256)
      ..lineTo(0, 256)
      ..close();
    canvas.drawPath(charcoalPath, Paint()..color = const Color(0xFF4C4C4C));
  }

  void _paintTether(Canvas canvas) {
    _paintRadialCoinBase(
      canvas,
      const [Color(0xFF34B88E), Color(0xFF26A17B), Color(0xFF177557)],
    );

    final white = Paint()..color = Colors.white;
    // Top crossbar
    canvas.drawRect(const Rect.fromLTWH(64, 62, 128, 28), white);
    // Upper stem
    canvas.drawRect(const Rect.fromLTWH(113, 88, 30, 34), white);
    // Lower stem
    canvas.drawRect(const Rect.fromLTWH(113, 136, 30, 62), white);

    // Signature horizontal oval ring
    final ringPath = Path()
      ..fillType = PathFillType.evenOdd
      ..addOval(
        Rect.fromCenter(center: const Offset(128, 128), width: 158, height: 36),
      )
      ..addOval(
        Rect.fromCenter(center: const Offset(128, 125), width: 122, height: 20),
      );
    canvas.drawPath(ringPath, white);
  }

  void _paintEthereum(Canvas canvas) {
    _paintRadialCoinBase(
      canvas,
      const [Color(0xFF7C96F5), Color(0xFF627EEA), Color(0xFF3E56BA)],
    );

    const top = Offset(128, 38);
    const left = Offset(72, 131);
    const right = Offset(184, 131);
    const midInner = Offset(128, 106);
    const midBottom = Offset(128, 164);
    const lowLeft = Offset(72, 143);
    const lowRight = Offset(184, 143);
    const lowMid = Offset(128, 176);
    const bottom = Offset(128, 218);

    void facet(List<Offset> pts, double alpha) {
      final p = Path()..addPolygon(pts, true);
      canvas.drawPath(p, Paint()..color = Colors.white.withValues(alpha: alpha));
    }

    // Upper 4 facets
    facet([top, left, midInner], 0.60);
    facet([top, midInner, right], 1.00);
    facet([left, midBottom, midInner], 0.80);
    facet([midInner, midBottom, right], 0.45);

    // Lower 2 facets
    facet([lowLeft, bottom, lowMid], 0.60);
    facet([lowMid, bottom, lowRight], 1.00);
  }

  void _paintLitecoin(Canvas canvas) {
    _paintRadialCoinBase(
      canvas,
      const [Color(0xFF4A76BA), Color(0xFF345D9D), Color(0xFF1F3E70)],
    );

    final white = Paint()..color = Colors.white;
    final lPath = Path()
      ..moveTo(112, 58)
      ..lineTo(142, 58)
      ..lineTo(114, 168)
      ..lineTo(178, 168)
      ..lineTo(171, 196)
      ..lineTo(78, 196)
      ..close();
    canvas.drawPath(lPath, white);

    final slashPath = Path()
      ..moveTo(80, 128)
      ..lineTo(156, 100)
      ..lineTo(161, 118)
      ..lineTo(85, 146)
      ..close();
    canvas.drawPath(slashPath, white);
  }

  void _paintZcash(Canvas canvas) {
    _paintRadialCoinBase(
      canvas,
      const [Color(0xFFFFD057), Color(0xFFF4B728), Color(0xFFC68B0B)],
    );

    final white = Paint()..color = Colors.white;
    // Top & bottom stems
    canvas.drawRect(const Rect.fromLTWH(116, 44, 24, 28), white);
    canvas.drawRect(const Rect.fromLTWH(116, 184, 24, 28), white);

    final zPath = Path()
      ..moveTo(74, 70)
      ..lineTo(182, 70)
      ..lineTo(182, 96)
      ..lineTo(112, 160)
      ..lineTo(182, 160)
      ..lineTo(182, 186)
      ..lineTo(74, 186)
      ..lineTo(74, 160)
      ..lineTo(144, 96)
      ..lineTo(74, 96)
      ..close();
    canvas.drawPath(zPath, white);
  }

  void _paintFallback(Canvas canvas, String label) {
    _paintRadialCoinBase(
      canvas,
      const [Color(0xFF0FA8EE), Color(0xFF0A84C6), Color(0xFF063B70)],
    );
    final ch = label.isNotEmpty ? label.substring(0, 1) : '#';
    final tp = TextPainter(
      text: TextSpan(
        text: ch,
        style: const TextStyle(
          color: Colors.white,
          fontSize: 120,
          fontWeight: FontWeight.w800,
        ),
      ),
      textDirection: TextDirection.ltr,
    )..layout();
    tp.paint(canvas, Offset(128 - tp.width / 2, 128 - tp.height / 2));
  }

  @override
  bool shouldRepaint(covariant _StockCoinPainter oldDelegate) =>
      oldDelegate.code != code;
}

class _ArbitrumMiniPainter extends CustomPainter {
  @override
  void paint(Canvas canvas, Size size) {
    final s = size.shortestSide / 64.0;
    canvas.save();
    canvas.scale(s, s);
    canvas.clipPath(Path()..addOval(const Rect.fromLTWH(0, 0, 64, 64)));

    // Arbitrum blue & white angled 'A' stripes
    final blueStripe = Path()
      ..moveTo(31, 14)
      ..lineTo(40, 14)
      ..lineTo(52, 48)
      ..lineTo(43, 48)
      ..close();
    canvas.drawPath(blueStripe, Paint()..color = const Color(0xFF12AAFF));

    final whiteLeft = Path()
      ..moveTo(26, 14)
      ..lineTo(34, 14)
      ..lineTo(22, 48)
      ..lineTo(14, 48)
      ..close();
    canvas.drawPath(whiteLeft, Paint()..color = Colors.white);

    final whiteBar = Path()
      ..moveTo(22, 36)
      ..lineTo(39, 36)
      ..lineTo(42, 43)
      ..lineTo(20, 43)
      ..close();
    canvas.drawPath(whiteBar, Paint()..color = Colors.white);

    canvas.restore();
  }

  @override
  bool shouldRepaint(covariant CustomPainter oldDelegate) => false;
}
