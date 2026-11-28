import 'package:material_ui/material_ui.dart';
import 'package:qr/qr.dart';

/// Pure-Dart QR code widget rendered via [CustomPainter] with zero legacy
/// `flutter/material.dart` plugin coupling.
class VippQrCodeView extends StatelessWidget {
  final String data;
  final double size;

  const VippQrCodeView({
    super.key,
    required this.data,
    this.size = 230,
  });

  @override
  Widget build(BuildContext context) {
    final qrCode = QrCode.fromData(
      data: data,
      errorCorrectLevel: QrErrorCorrectLevel.M,
    );
    final qrImage = QrImage(qrCode);

    return Container(
      width: size,
      height: size,
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: Colors.white,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: const Color(0xFFE2E8F0), width: 1.5),
      ),
      child: CustomPaint(
        painter: _QrMatrixPainter(qrImage),
      ),
    );
  }
}

class _QrMatrixPainter extends CustomPainter {
  final QrImage qrImage;

  const _QrMatrixPainter(this.qrImage);

  @override
  void paint(Canvas canvas, Size size) {
    final count = qrImage.moduleCount;
    if (count == 0) return;

    final cellSize = size.width / count;
    final darkPaint = Paint()
      ..color = const Color(0xFF0F172A)
      ..style = PaintingStyle.fill;

    for (var row = 0; row < count; row++) {
      for (var col = 0; col < count; col++) {
        if (qrImage.isDark(row, col)) {
          final rect = Rect.fromLTWH(
            col * cellSize,
            row * cellSize,
            cellSize + 0.35,
            cellSize + 0.35,
          );
          canvas.drawRect(rect, darkPaint);
        }
      }
    }
  }

  @override
  bool shouldRepaint(covariant _QrMatrixPainter oldDelegate) {
    return oldDelegate.qrImage != qrImage;
  }
}

