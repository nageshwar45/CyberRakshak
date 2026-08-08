# Implementation Plan - Profile Fix & Animated Onboarding

I will fix the redirect issue by implementing real Firebase Signup and enhance the onboarding experience with a premium animated guide.

## User Review Required

> [!IMPORTANT]
> I will implement a **Welcome Dialog** that appears on the first login. It will ask the user if they want to see the tour. This ensures the user is aware of the guide.

## Proposed Changes

### Bug Fixes: Authentication

#### [MODIFY] [signup_screen.dart](file:///C:/Users/DNYANESHWARI/AndroidStudioProjects/cyber_rakshak/lib/signup_screen.dart)
- Replace the mock navigation in `_handleSignUp` with real **`FirebaseAuth.instance.createUserWithEmailAndPassword`**.
- Add Firestore document creation for the new user.
- This ensures `FirebaseAuth.instance.currentUser` is not null, preventing the Profile screen from redirecting to the login page.

### UI: Animated Onboarding Guide

#### [MODIFY] [home_screen.dart](file:///C:/Users/DNYANESHWARI/AndroidStudioProjects/cyber_rakshak/lib/home_screen.dart)
- Refine the first-launch logic. Instead of showing the guide immediately, show a **Welcome Dialog** with a "See How to Use" button.
- Ensure the guide overlay covers the entire screen with a high-end blur/overlay.

#### [MODIFY] [app_guide_overlay.dart](file:///C:/Users/DNYANESHWARI/AndroidStudioProjects/cyber_rakshak/lib/app_guide_overlay.dart)
- Add **`AnimatedSwitcher`** for transitioning between steps.
- Add a **Pulse Animation** to the step icons.
- Implement a **3D-like Card Flip** or **Slide** effect for the text content.

### Header & Cleanup

#### [MODIFY] [home_screen.dart](file:///C:/Users/DNYANESHWARI/AndroidStudioProjects/cyber_rakshak/lib/home_screen.dart)
- Confirm the Link Scan icon is removed and replaced with the Help icon.
- Apply consistent `systemOverlayStyle` to ensure no "black strip" returns.

## Verification Plan

### Automated Tests
- Run `flutter analyze` to verify syntax and imports.

### Manual Verification
- **Signup Test**: Perform a full signup. Navigate to Profile and verify you are **not** redirected back to login.
- **Onboarding Test**: Clear app data and login. Verify the "How to Use" popup appears.
- **Animation Test**: Click through the guide steps and verify the smooth transitions and icon pulsing.
