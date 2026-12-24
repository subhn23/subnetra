// Regenerates the launcher icons: flutter test tool/make_icons_test.dart
import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/painting.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:subnetra/mark.dart';

const teal = Color(0xFF00796B);
const white = Color(0xFFFFFFFF);
const res = 'android/app/src/main/res';

Future<void> png(
  String path,
  int size,
  void Function(Canvas, double) draw,
) async {
  final rec = ui.PictureRecorder();
  draw(Canvas(rec)..scale(size / 1024), 1024);
  final image = await rec.endRecording().toImage(size, size);
  final data = await image.toByteData(format: ui.ImageByteFormat.png);
  File(path)
    ..createSync(recursive: true)
    ..writeAsBytesSync(data!.buffer.asUint8List());
}

void main() {
  testWidgets('write icons', (t) async {
    await t.runAsync(() async {
      const densities = {
        'mdpi': 1.0,
        'hdpi': 1.5,
        'xhdpi': 2.0,
        'xxhdpi': 3.0,
        'xxxhdpi': 4.0,
      };
      for (final MapEntry(:key, :value) in densities.entries) {
        // Android 7 and older.
        await png('$res/mipmap-$key/ic_launcher.png', (48 * value).round(), (
          c,
          w,
        ) {
          c.drawCircle(Offset(w / 2, w / 2), w * .46, Paint()..color = teal);
          paintMark(c, w, 580, white);
        });
        // Android 8+: the launcher masks the background itself.
        await png(
          '$res/mipmap-$key/ic_launcher_foreground.png',
          (108 * value).round(),
          (c, w) => paintMark(c, w, 470, white),
        );
        await png(
          '$res/drawable-$key/ic_alert.png',
          (24 * value).round(),
          (c, w) => paintMark(c, w, 960, white),
        );
      }
      await png('docs/icon.png', 512, (c, w) {
        c.drawRRect(
          RRect.fromLTRBR(100, 100, 924, 924, const Radius.circular(185)),
          Paint()..color = teal,
        );
        paintMark(c, w, 560, white);
      });
    });
  });
}
