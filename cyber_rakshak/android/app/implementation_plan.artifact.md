# Implementation Plan - Enable Core Library Desugaring

Enable core library desugaring in the Android app to support Java 8+ features required by the `flutter_local_notifications` plugin.

## User Review Required

> [!NOTE]
> This change adds a small overhead to the build process and app size (though minimal) to support Java 8+ APIs on older Android devices. This is a standard requirement for many modern Flutter plugins.

## Proposed Changes

### [app module]

#### [MODIFY] [build.gradle.kts](file:///C:/Users/DNYANESHWARI/AndroidStudioProjects/cyber_rakshak/android/app/build.gradle.kts)
- Set `isCoreLibraryDesugaringEnabled = true` in `compileOptions`.
- Add `coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.0.4")` to the `dependencies` block.

## Verification Plan

### Automated Tests
1. Run `flutter build apk --debug` to verify that the AAR metadata check passes and the app builds correctly.

### Manual Verification
- None required beyond a successful build.
