# Implementation Plan - Cyber Security Update Feed

Integrate real-time government cyber security updates (CERT-In) directly into the app's notification panel with background fetching and local push notifications.

## User Review Required

> [!IMPORTANT]
> The app will perform periodic background checks (every 1-3 hours) for new advisories. This might slightly impact battery life, but ensures immediate security alerts.

> [!WARNING]
> Background tasks on Android can be restrictive. Users may need to disable battery optimization for the app to ensure consistent updates when the app is closed.

## Proposed Changes

### Dependencies (`pubspec.yaml`)
- Add `http`, `webfeed_plus`, `flutter_local_notifications`, and `workmanager`.

### Android Configuration (`AndroidManifest.xml`)
- Add `RECEIVE_BOOT_COMPLETED`, `WAKE_LOCK`, and `SCHEDULE_EXACT_ALARM` permissions.
- Add necessary `service` and `receiver` tags for Workmanager and Local Notifications.

### Core Logic & Services
- **[NEW] `lib/cyber_feed_service.dart`**: Handles fetching and parsing the CERT-In RSS feed.
- **[NEW] `lib/background_service.dart`**: Contains the Workmanager callback dispatcher and notification logic.

### UI Integration
- **[MODIFY] `lib/notification_screen.dart`**:
    - Replace hardcoded notifications with a combination of system alerts and dynamic RSS feed items.
    - Implement a `FutureBuilder` to fetch and display the latest advisories.
    - Style advisories with "CERT-In / Govt Advisory" badges and clickable links.

### Main Entry (`main.dart`)
- Initialize `flutter_local_notifications` and `workmanager` during app startup.

## Verification Plan

### Automated Tests
- Run `flutter analyze` to ensure no syntax errors or dependency conflicts.

### Manual Verification
1. Launch the app and navigate to the Notification Screen.
2. Verify that the CERT-In advisories load correctly.
3. Tap an advisory to ensure it opens the correct government link.
4. (Optional) Force run the background task via developer tools to verify push notifications appear.
