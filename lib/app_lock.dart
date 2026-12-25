import 'package:flutter/widgets.dart';
import 'package:sutra_ui/sutra_ui.dart';

import 'extras_channel.dart';

/// Asks for the phone's own unlock before showing anything, when the user has
/// turned that on, and again after time away.
class LockGate extends StatefulWidget {
  const LockGate({super.key, required this.locked, required this.child});

  /// Whether the lock is on as the app starts.
  final bool locked;
  final Widget child;

  /// Short trips, such as to the share sheet, do not lock.
  static const grace = Duration(seconds: 30);

  @override
  State<LockGate> createState() => _LockGateState();
}

class _LockGateState extends State<LockGate> with WidgetsBindingObserver {
  late bool _open = !widget.locked;
  DateTime? _left;
  bool _covering = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.paused) {
      _left ??= DateTime.now();
    } else if (state == AppLifecycleState.resumed) {
      final left = _left;
      _left = null;
      if (left != null && DateTime.now().difference(left) > LockGate.grace) {
        _cover();
      }
    }
  }

  /// Puts the lock screen over whatever is open, pages and dialogs included.
  Future<void> _cover() async {
    if (_covering || !_open || !await lockEnabled() || !mounted) return;
    _covering = true;
    await Navigator.of(context).push<void>(
      PageRouteBuilder(
        pageBuilder: (context, _, _) => PopScope(
          canPop: false,
          child: LockScreen(onUnlocked: () => Navigator.of(context).pop()),
        ),
      ),
    );
    _covering = false;
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => _open
      ? widget.child
      : LockScreen(onUnlocked: () => setState(() => _open = true));
}

class LockScreen extends StatefulWidget {
  const LockScreen({super.key, required this.onUnlocked});
  final VoidCallback onUnlocked;

  @override
  State<LockScreen> createState() => _LockScreenState();
}

class _LockScreenState extends State<LockScreen> {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _ask());
  }

  Future<void> _ask() async {
    if (await unlock() && mounted) widget.onUnlocked();
  }

  @override
  Widget build(BuildContext context) => ColoredBox(
    color: SuTheme.of(context).background,
    child: Center(
      child: SuButton(
        label: 'Unlock Subnetra',
        icon: LucideIcons.lock,
        onPressed: _ask,
      ),
    ),
  );
}
