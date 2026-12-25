import 'package:flutter/widgets.dart';
import 'package:sutra_ui/sutra_ui.dart';

/// Buttons side by side, with equal width and height.
class ButtonRow extends StatelessWidget {
  const ButtonRow({super.key, required this.children});

  final List<Widget> children;

  @override
  Widget build(BuildContext context) => IntrinsicHeight(
    child: Row(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: SuSpace.s2,
      children: [for (final child in children) Expanded(child: child)],
    ),
  );
}
