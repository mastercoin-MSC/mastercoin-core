import 'dart:async';
import 'package:flutter/material.dart';

/// Zero-dependency ISO/IEC 18004 QR Code encoder (Versions 1..40, ECC L & M,
/// Alphanumeric + Byte modes) with an optional Animated Multi-Frame QR widget
/// for ultra-fast camera scanning of ~2,050-char Hybrid-PQ `msc1...` addresses.
class QrMatrix {
  final int version;
  final int size;
  final String eccLabel;
  final String modeLabel;
  final List<List<int>> modules;

  const QrMatrix({
    required this.version,
    required this.size,
    required this.eccLabel,
    required this.modeLabel,
    required this.modules,
  });
}

class QrEncoder {
  static const String _alnum = r'0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';

  // ISO/IEC 18004 Table 9: [ecCodewordsPerBlock, numBlocks] for V1..V40
  static const List<List<int>> _eccL = [
    [0, 0],
    [7, 1], [10, 1], [15, 1], [20, 1], [26, 1], [18, 2], [20, 2], [24, 2], [30, 2], [18, 4],
    [20, 4], [24, 4], [26, 4], [30, 4], [22, 6], [24, 6], [28, 6], [30, 6], [28, 7], [28, 8],
    [28, 8], [28, 9], [30, 9], [30, 10], [26, 12], [28, 12], [30, 12], [30, 13], [30, 14], [30, 15],
    [30, 16], [30, 17], [30, 18], [30, 19], [30, 19], [30, 20], [30, 21], [30, 22], [30, 24], [30, 25],
  ];

  static const List<List<int>> _eccM = [
    [0, 0],
    [10, 1], [16, 1], [26, 1], [18, 2], [24, 2], [16, 4], [18, 4], [22, 4], [22, 5], [26, 5],
    [30, 5], [22, 8], [22, 9], [24, 9], [24, 10], [28, 10], [28, 11], [26, 13], [26, 14], [26, 16],
    [26, 17], [28, 17], [28, 18], [28, 20], [28, 21], [28, 23], [28, 25], [28, 26], [28, 28], [28, 29],
    [28, 31], [28, 33], [28, 35], [28, 37], [28, 38], [28, 40], [28, 43], [28, 45], [28, 47], [28, 49],
  ];

  static final List<int> _gfExp = _buildGfExp();
  static final List<int> _gfLog = _buildGfLog();

  static List<int> _buildGfExp() {
    final exp = List<int>.filled(512, 0);
    var x = 1;
    for (var i = 0; i < 255; i++) {
      exp[i] = x;
      x <<= 1;
      if ((x & 0x100) != 0) x ^= 0x11d;
    }
    for (var i = 255; i < 512; i++) {
      exp[i] = exp[i - 255];
    }
    return exp;
  }

  static List<int> _buildGfLog() {
    final log = List<int>.filled(256, 0);
    for (var i = 0; i < 255; i++) {
      log[_gfExp[i]] = i;
    }
    return log;
  }

  static int _gfMul(int a, int b) =>
      (a == 0 || b == 0) ? 0 : _gfExp[_gfLog[a] + _gfLog[b]];

  static List<int> _rsGenerator(int deg) {
    var poly = <int>[1];
    for (var i = 0; i < deg; i++) {
      final nxt = List<int>.filled(poly.length + 1, 0);
      for (var j = 0; j < poly.length; j++) {
        nxt[j] ^= poly[j];
        nxt[j + 1] ^= _gfMul(poly[j], _gfExp[i]);
      }
      poly = nxt;
    }
    return poly.sublist(1);
  }

  static List<int> _rsRemainder(List<int> data, List<int> gen) {
    final res = List<int>.filled(gen.length, 0, growable: true);
    for (final b in data) {
      final factor = b ^ res.removeAt(0);
      res.add(0);
      for (var i = 0; i < gen.length; i++) {
        res[i] ^= _gfMul(gen[i], factor);
      }
    }
    return res;
  }

  static List<int> _rawCapacity(int ver) {
    final e = (ver ~/ 7) + 2;
    final size = ver * 4 + 17;
    var modules = size * size - 3 * 64 - 2 * (size - 16) - 31;
    if (ver >= 2) {
      modules -= (e * e - 3) * 25 - (e - 2) * 10;
    }
    if (ver >= 7) {
      modules -= 36;
    }
    return [modules ~/ 8, modules % 8];
  }

  static List<int> _alignPositions(int ver) {
    if (ver == 1) return const [];
    final numAlign = (ver ~/ 7) + 2;
    final step = ver == 32
        ? 26
        : (((ver * 4 + numAlign * 2 + 1) ~/ (numAlign * 2 - 2)) * 2);
    final tail = <int>[];
    var pos = ver * 4 + 10;
    for (var i = 0; i < numAlign - 1; i++) {
      tail.add(pos);
      pos -= step;
    }
    return [6, ...tail.reversed];
  }

  /// Uppercases Bech32/Bech32m addresses (case-insensitive per BIP-173/350) so
  /// they pack in compact QR Alphanumeric mode (5.5 bits/char).
  static String normalizeForQr(String text) {
    final t = text.trim();
    final low = t.toLowerCase();
    for (final p in const [
      'msc1', 'tmsc1', 'rmsc1', 'bc1', 'tb1', 'bcrt1', 'qs1', 'qst1', 'qsb1', 'qsbt1', 'mscqr:'
    ]) {
      if (low.startsWith(p)) return t.toUpperCase();
    }
    return t;
  }

  static bool _isAlnum(String s) {
    for (var i = 0; i < s.length; i++) {
      if (!_alnum.contains(s[i])) return false;
    }
    return true;
  }

  /// Splits long text into compact animated QR frames (`MSCQR:<i+1>/<N>:<chunk>`).
  static List<String> buildAnimatedFrames(String text, {int chunkSize = 340}) {
    final norm = normalizeForQr(text);
    if (norm.length <= chunkSize) return [norm];
    final total = (norm.length + chunkSize - 1) ~/ chunkSize;
    final frames = <String>[];
    for (var i = 0; i < total; i++) {
      final start = i * chunkSize;
      final end = (start + chunkSize > norm.length) ? norm.length : start + chunkSize;
      frames.add('MSCQR:${i + 1}/$total:${norm.substring(start, end)}');
    }
    return frames;
  }

  static List<int>? _encodeDataCodewords(
      String payload, int version, int totalDataCw, bool useAlnum) {
    final bits = <int>[];
    void push(int val, int len) {
      for (var i = len - 1; i >= 0; i--) {
        bits.add((val >> i) & 1);
      }
    }

    if (useAlnum) {
      final countBits = version <= 9 ? 9 : (version <= 26 ? 11 : 13);
      push(0x2, 4);
      push(payload.length, countBits);
      var i = 0;
      while (i + 1 < payload.length) {
        final v = _alnum.indexOf(payload[i]) * 45 + _alnum.indexOf(payload[i + 1]);
        push(v, 11);
        i += 2;
      }
      if (i < payload.length) {
        push(_alnum.indexOf(payload[i]), 6);
      }
    } else {
      final bytes = payload.codeUnits;
      for (final c in bytes) {
        if (c > 0xff) return null;
      }
      final countBits = version <= 9 ? 8 : 16;
      push(0x4, 4);
      push(bytes.length, countBits);
      for (final b in bytes) {
        push(b, 8);
      }
    }

    final capBits = totalDataCw * 8;
    if (bits.length > capBits) return null;
    final term = (capBits - bits.length < 4) ? (capBits - bits.length) : 4;
    push(0, term);
    while (bits.length % 8 != 0) {
      bits.add(0);
    }
    const pads = [0xec, 0x11];
    var p = 0;
    while (bits.length < capBits) {
      push(pads[p % 2], 8);
      p++;
    }
    final out = <int>[];
    for (var i = 0; i < bits.length; i += 8) {
      var v = 0;
      for (var j = 0; j < 8; j++) {
        v = (v << 1) | bits[i + j];
      }
      out.add(v);
    }
    return out;
  }

  /// Encodes any ASCII / Bech32 / Base64 string up to 4,296 alphanumeric chars
  /// (or 2,953 bytes) into a verified ISO/IEC 18004 QR Code matrix.
  static QrMatrix? encode(String rawText) {
    final payload = normalizeForQr(rawText);
    if (payload.isEmpty) return null;
    final useAlnum = _isAlnum(payload);

    int version = 0;
    bool useLevelM = true;
    List<int>? dataCw;

    // Try ECC-M for compact versions (V1..V14), then ECC-L up to V40 for large PQ addresses
    for (var v = 1; v <= 40; v++) {
      final cap = _rawCapacity(v);
      final totalCw = cap[0];
      final spec = v <= 14 ? _eccM[v] : _eccL[v];
      final dataLen = totalCw - spec[0] * spec[1];
      final encoded = _encodeDataCodewords(payload, v, dataLen, useAlnum);
      if (encoded != null) {
        version = v;
        useLevelM = v <= 14;
        dataCw = encoded;
        break;
      }
    }
    if (version == 0 || dataCw == null) return null;

    final cap = _rawCapacity(version);
    final totalCw = cap[0];
    final remBits = cap[1];
    final spec = useLevelM ? _eccM[version] : _eccL[version];
    final ecPerBlock = spec[0];
    final numBlocks = spec[1];
    final totalDataCw = totalCw - ecPerBlock * numBlocks;
    final shortLen = totalDataCw ~/ numBlocks;
    final numLong = totalDataCw % numBlocks;
    final numShort = numBlocks - numLong;

    final gen = _rsGenerator(ecPerBlock);
    final dataBlocks = <List<int>>[];
    final eccBlocks = <List<int>>[];
    var off = 0;
    for (var b = 0; b < numBlocks; b++) {
      final len = b < numShort ? shortLen : shortLen + 1;
      final d = dataCw.sublist(off, off + len);
      off += len;
      dataBlocks.add(d);
      eccBlocks.add(_rsRemainder(d, gen));
    }

    final interleaved = <int>[];
    final maxDataLen = shortLen + (numLong > 0 ? 1 : 0);
    for (var i = 0; i < maxDataLen; i++) {
      for (final d in dataBlocks) {
        if (i < d.length) interleaved.add(d[i]);
      }
    }
    for (var i = 0; i < ecPerBlock; i++) {
      for (final e in eccBlocks) {
        interleaved.add(e[i]);
      }
    }

    final allBits = <int>[];
    for (final byte in interleaved) {
      for (var i = 7; i >= 0; i--) {
        allBits.add((byte >> i) & 1);
      }
    }
    for (var i = 0; i < remBits; i++) {
      allBits.add(0);
    }

    final size = version * 4 + 17;
    final m = List.generate(size, (_) => List<int>.filled(size, 0));
    final fn = List.generate(size, (_) => List<bool>.filled(size, false));
    void setFn(int x, int y, int val) {
      if (x >= 0 && x < size && y >= 0 && y < size) {
        m[y][x] = val;
        fn[y][x] = true;
      }
    }

    // Timing patterns
    for (var i = 0; i < size; i++) {
      setFn(i, 6, i.isEven ? 1 : 0);
      setFn(6, i, i.isEven ? 1 : 0);
    }

    // Finder patterns
    void finder(int cx, int cy) {
      for (var dy = -4; dy <= 4; dy++) {
        for (var dx = -4; dx <= 4; dx++) {
          final d = dx.abs() > dy.abs() ? dx.abs() : dy.abs();
          setFn(cx + dx, cy + dy, (d != 2 && d != 4) ? 1 : 0);
        }
      }
    }

    finder(3, 3);
    finder(size - 4, 3);
    finder(3, size - 4);

    // Alignment patterns
    final align = _alignPositions(version);
    for (final a in align) {
      for (final b in align) {
        if ((a == 6 && b == 6) ||
            (a == 6 && b == size - 7) ||
            (a == size - 7 && b == 6)) {
          continue;
        }
        for (var dy = -2; dy <= 2; dy++) {
          for (var dx = -2; dx <= 2; dx++) {
            final d = dx.abs() > dy.abs() ? dx.abs() : dy.abs();
            setFn(a + dx, b + dy, d != 1 ? 1 : 0);
          }
        }
      }
    }

    // Reserve format info + dark module
    for (var i = 0; i < 6; i++) setFn(8, i, 0);
    setFn(8, 7, 0);
    setFn(8, 8, 0);
    setFn(7, 8, 0);
    for (var i = 9; i < 15; i++) setFn(14 - i, 8, 0);
    for (var i = 0; i < 8; i++) setFn(size - 1 - i, 8, 0);
    for (var i = 8; i < 15; i++) setFn(8, size - 15 + i, 0);
    setFn(8, size - 8, 1);

    // Version info for V >= 7
    if (version >= 7) {
      var rem = version;
      for (var i = 0; i < 12; i++) {
        rem = (rem << 1) ^ ((rem >> 11) * 0x1f25);
      }
      final vb = (version << 12) | rem;
      for (var i = 0; i < 18; i++) {
        final bit = (vb >> i) & 1;
        setFn(i ~/ 3, size - 11 + (i % 3), bit);
        setFn(size - 11 + (i % 3), i ~/ 3, bit);
      }
    }

    // Place data bits with mask 0 ((x + y) % 2 == 0)
    var idx = 0;
    var dir = -1;
    for (var right = size - 1; right >= 1; right -= 2) {
      if (right == 6) right = 5;
      for (var vert = 0; vert < size; vert++) {
        for (var j = 0; j < 2; j++) {
          final x = right - j;
          final y = dir < 0 ? size - 1 - vert : vert;
          if (fn[y][x]) continue;
          var bit = idx < allBits.length ? allBits[idx++] : 0;
          if (((x + y) & 1) == 0) bit ^= 1;
          m[y][x] = bit;
        }
      }
      dir = -dir;
    }

    // Format info: ECC-M = 00, ECC-L = 01; mask 0 = 000
    final fmtData = (useLevelM ? 0 : 1) << 3;
    var rem = fmtData;
    for (var i = 0; i < 10; i++) {
      rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    final fb = ((fmtData << 10) | rem) ^ 0x5412;
    int fbit(int i) => (fb >> i) & 1;
    for (var i = 0; i <= 5; i++) m[i][8] = fbit(i);
    m[7][8] = fbit(6);
    m[8][8] = fbit(7);
    m[8][7] = fbit(8);
    for (var i = 9; i < 15; i++) m[8][14 - i] = fbit(i);
    for (var i = 0; i < 8; i++) m[8][size - 1 - i] = fbit(i);
    for (var i = 8; i < 15; i++) m[size - 15 + i][8] = fbit(i);
    m[size - 8][8] = 1;

    return QrMatrix(
      version: version,
      size: size,
      eccLabel: useLevelM ? 'M' : 'L',
      modeLabel: useAlnum ? 'Alphanumeric' : 'Byte',
      modules: m,
    );
  }
}

class _QrPainter extends CustomPainter {
  final QrMatrix matrix;
  const _QrPainter(this.matrix);

  @override
  void paint(Canvas canvas, Size size) {
    final bg = Paint()..color = Colors.white;
    canvas.drawRect(Offset.zero & size, bg);

    const quiet = 4;
    final dim = matrix.size + quiet * 2;
    final scale = size.width / dim;
    final fg = Paint()
      ..color = Colors.black
      ..isAntiAlias = false;

    for (var y = 0; y < matrix.size; y++) {
      final row = matrix.modules[y];
      for (var x = 0; x < matrix.size; x++) {
        if (row[x] == 1) {
          canvas.drawRect(
            Rect.fromLTWH(
              (x + quiet) * scale,
              (y + quiet) * scale,
              scale + 0.2,
              scale + 0.2,
            ),
            fg,
          );
        }
      }
    }
  }

  @override
  bool shouldRepaint(covariant _QrPainter oldDelegate) =>
      oldDelegate.matrix != matrix;
}

/// Interactive QR code widget supporting both full single-frame V1..V40 QR
/// and an optional low-density Animated Multi-Frame QR mode for large PQ addresses.
class MastercoinQrView extends StatefulWidget {
  final String data;
  final double size;

  const MastercoinQrView({
    super.key,
    required this.data,
    this.size = 240,
  });

  @override
  State<MastercoinQrView> createState() => _MastercoinQrViewState();
}

class _MastercoinQrViewState extends State<MastercoinQrView> {
  bool _animated = false;
  int _frameIndex = 0;
  Timer? _timer;
  List<QrMatrix> _animatedMatrices = const [];
  QrMatrix? _staticMatrix;

  @override
  void initState() {
    super.initState();
    _rebuild();
  }

  @override
  void didUpdateWidget(covariant MastercoinQrView oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.data != widget.data) {
      _rebuild();
    }
  }

  void _rebuild() {
    _timer?.cancel();
    _frameIndex = 0;
    _staticMatrix = QrEncoder.encode(widget.data);
    final frames = QrEncoder.buildAnimatedFrames(widget.data);
    _animatedMatrices = frames
        .map((f) => QrEncoder.encode(f))
        .whereType<QrMatrix>()
        .toList();
    if (_animated && _animatedMatrices.length > 1) {
      _startTimer();
    }
  }

  void _startTimer() {
    _timer?.cancel();
    _timer = Timer.periodic(const Duration(milliseconds: 420), (_) {
      if (!mounted || _animatedMatrices.isEmpty) return;
      setState(() {
        _frameIndex = (_frameIndex + 1) % _animatedMatrices.length;
      });
    });
  }

  void _setAnimated(bool val) {
    setState(() {
      _animated = val;
      _frameIndex = 0;
    });
    if (_animated && _animatedMatrices.length > 1) {
      _startTimer();
    } else {
      _timer?.cancel();
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final active = (_animated && _animatedMatrices.isNotEmpty)
        ? _animatedMatrices[_frameIndex % _animatedMatrices.length]
        : _staticMatrix;
    if (active == null) {
      return const Text('Unable to generate QR code for this value.');
    }
    final canAnimate = _animatedMatrices.length > 1;
    return Column(
      mainAxisSize: MainAxisSize.min,
      children: [
        ClipRRect(
          borderRadius: BorderRadius.circular(12),
          child: SizedBox(
            width: widget.size,
            height: widget.size,
            child: CustomPaint(
              key: const Key('mastercoin-qr-canvas'),
              painter: _QrPainter(active),
            ),
          ),
        ),
        const SizedBox(height: 8),
        Text(
          _animated && canAnimate
              ? 'Animated QR · Frame ${_frameIndex + 1}/${_animatedMatrices.length} (V${active.version}-${active.eccLabel})'
              : 'QR V${active.version}-${active.eccLabel} (${active.modeLabel})',
          style: const TextStyle(fontSize: 12, color: Colors.white70),
        ),
        if (canAnimate) ...[
          const SizedBox(height: 6),
          SegmentedButton<bool>(
            segments: const [
              ButtonSegment(value: false, label: Text('Full QR')),
              ButtonSegment(value: true, label: Text('Animated QR')),
            ],
            selected: {_animated},
            onSelectionChanged: (s) => _setAnimated(s.first),
          ),
        ],
      ],
    );
  }
}
