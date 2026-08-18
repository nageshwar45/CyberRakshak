# Implementation Plan: Update Privacy Policy Content

Update the Privacy Policy information in the application with the new text provided by the user.

## Proposed Changes

### UI Components

#### [MODIFY] [home_screen.dart](file:///C:/Users/DNYANESHWARI/Desktop/roll_cyber/CyberRakshak/cyber_rakshak/lib/home_screen.dart)
- Update the `GenericInfoPage` call for the `privacyPolicy` drawer item.
- Replace the existing `content` string with the new text, formatted with bullet points for readability.

#### [MODIFY] [profile_screen.dart](file:///C:/Users/DNYANESHWARI/Desktop/roll_cyber/CyberRakshak/cyber_rakshak/lib/profile_screen.dart)
- Update the `GenericInfoPage` call in the privacy policy action tile.
- Replace the existing `content` string with the new text, matching the format used in `home_screen.dart`.

## Verification Plan

### Manual Verification
- Open the App Drawer -> **Privacy Policy**: Verify the new text is displayed.
- Open **Profile** -> **Privacy Policy**: Verify the new text is displayed.
