import 'package:flutter/widgets.dart';
import 'package:sutra_ui/sutra_ui.dart';

typedef Choice<T> = ({T value, String title, String? subtitle});

/// A drop-down list in a dialog, so a long one scrolls and never runs off a
/// small screen. Null if dismissed.
Future<T?> pickFrom<T>(
  BuildContext context, {
  required String title,
  required List<Choice<T>> choices,
  T? selected,
}) => showSuDialog<T>(
  context,
  builder: (context) => SuDialog(
    title: title,
    child: ConstrainedBox(
      constraints: BoxConstraints(
        maxHeight: MediaQuery.sizeOf(context).height * 0.5,
      ),
      child: ListView(
        shrinkWrap: true,
        children: [
          for (final choice in choices)
            SuListTile(
              title: choice.title,
              subtitle: choice.subtitle,
              selected: choice.value == selected,
              onTap: () => Navigator.of(context).pop(choice.value),
            ),
        ],
      ),
    ),
  ),
);
