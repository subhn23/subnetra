# AGENTS.md

Guidance for AI coding agents working on Subnetra.

## Platforms

Subnetra is an Android app first. Linux desktop is a second target, added so the
app can be demoed on a PC. Web is not supported.

## Rule: Linux features must not break Android

Every Linux-specific feature has to leave Android behaviour exactly as it was.

- Put Linux-only code in `lib/linux_*.dart`. Keep Android code in `android/`
  and behind its platform channels. Do not move or rewrite one to suit the other.
- Reach Linux code only through a `Platform.isLinux` check, or from the
  `MissingPluginException` fallback of an Android channel call. On any other
  platform the result must be the same as before the change: `null`, an empty
  list or the old value.
- Never throw on Android. Missing files such as `/proc/net/*` and a missing
  tool must give an empty result, not an error. Wrap file and process access.
- Do not add Android permissions, native dependencies or bundled assets for a
  Linux feature, and do not grow the APK. Read data from the Linux system at
  run time instead.
- Parse in pure Dart functions that take text and return values, so tests run on
  any platform. Test them with fixtures. Only the thin function that reads the
  file or runs the tool is Linux-only.
- Shared code (`scanner.dart`, `discovery.dart`, `inventory.dart`, the UI) stays
  platform-neutral. When a Linux feature needs a change there, keep Android's
  inputs and outputs the same and add a test that proves it.
- Saved data stays readable by older versions: add optional fields only, never
  rename or remove one.

## Before finishing a Linux change

1. `flutter analyze` has no issues.
2. `flutter test` passes, with new tests for the Linux code.
3. `flutter build apk --debug` still builds (needs the Android SDK). Known
   problem on Flutter 3.50.3: the project's Android Gradle Plugin is 9.1.0 but
   Flutter needs 9.1.1 or newer, and the default JDK 27 is too new for Gradle
   (use `JAVA_HOME=/usr/lib/jvm/java-25-openjdk`). Until AGP is bumped, say the
   APK build could not be checked rather than skipping it silently.
4. `flutter build linux --debug` builds.

Flutter rewrites `pubspec.lock` on every run with newer dependency versions. Do
not commit those bumps unless the change is about dependencies.

## Commands

```sh
flutter pub get
flutter analyze
flutter test
flutter run -d linux
flutter build apk --debug
```
