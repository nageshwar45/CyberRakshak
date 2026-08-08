# Implementation Plan - Reliable Background Notifications

Enhance the background service to ensure government alerts trigger visible "Pop-up" notifications even when the app is closed.

## User Review Required

> [!IMPORTANT]
> The app will check for new alerts every 2 hours. To ensure these appear as pop-ups, we will set them to "High Priority". The phone must be powered on and connected to the internet for this to work.

## Proposed Changes

### [Background Service]

#### [MODIFY] [background_service.dart](file:///C:/Users/DNYANESHWARI/AndroidStudioProjects/cyber_rakshak/lib/background_service.dart)
- Initialize `FlutterLocalNotificationsPlugin` inside the `callbackDispatcher`. This is crucial because background tasks run in a separate process from the main app.
- Update notification settings to use **High Importance** and **High Priority** to trigger a "Heads-up" (pop-up) notification on Android.
- Ensure the notification channel is created/configured within the background task.

## Verification Plan

### Manual Verification
- I will trigger a test notification (via code adjustment) to confirm the pop-up behavior.
- I will explain how the user can verify it by waiting for the next 2-hour cycle or by manually running the background task via Android's developer options (if applicable).
