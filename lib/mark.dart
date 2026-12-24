import 'package:flutter/painting.dart';

/// The Subnetra mark: an eye (netra) watching three hosts on one network.
/// [size] is the canvas width, [width] the width of the mark.
void paintMark(Canvas canvas, double size, double width, Color color) {
  canvas.save();
  canvas.translate(size / 2, size / 2);
  canvas.scale(width / 600);
  final fill = Paint()..color = color;
  final line = Paint()
    ..color = color
    ..style = PaintingStyle.stroke
    ..strokeWidth = 40;

  // Eye: lens outline and pupil.
  canvas.drawPath(
    Path()
      ..moveTo(-280, -90)
      ..quadraticBezierTo(0, -400, 280, -90)
      ..quadraticBezierTo(0, 220, -280, -90)
      ..close(),
    line..strokeJoin = StrokeJoin.miter,
  );
  canvas.drawCircle(const Offset(0, -90), 72, fill);

  // Network: a trunk, a bus and three square hosts.
  canvas.drawPath(
    Path()
      ..moveTo(0, 65)
      ..lineTo(0, 240)
      ..moveTo(-220, 240)
      ..lineTo(-220, 160)
      ..lineTo(220, 160)
      ..lineTo(220, 240),
    line,
  );
  for (final x in [-220.0, 0.0, 220.0]) {
    canvas.drawRect(
      Rect.fromCenter(center: Offset(x, 265), width: 100, height: 100),
      fill,
    );
  }
  canvas.restore();
}
