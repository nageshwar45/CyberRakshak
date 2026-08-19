# Implementation Plan: App Drawer Enhancements & Information Updates

This plan covers adding the "Connect With Us" section to the app drawer and updating all informational pages (About Us, Privacy Policy, Terms & Conditions, Help & Support) with user-provided content.

## User Review Required

> [!IMPORTANT]
> - I will be using `flutter_markdown` to render the content of informational pages. This will automatically handle the requested bullet points and bold text (like the support email).
> - The "Connect With Us" section will feature small Instagram and Google (email) icons that open selection menus for the specific contacts provided.

## Proposed Changes

### UI Components

#### [MODIFY] [generic_info_page.dart](file:///C:/Users/DNYANESHWARI/Desktop/roll_cyber/CyberRakshak/cyber_rakshak/lib/generic_info_page.dart)
- Import `package:flutter_markdown/flutter_markdown.dart`.
- Replace the `Text` widget for `content` with `MarkdownBody` to support rich text formatting.

#### [MODIFY] [home_screen.dart](file:///C:/Users/DNYANESHWARI/Desktop/roll_cyber/CyberRakshak/cyber_rakshak/lib/home_screen.dart)
- Import `package:url_launcher/url_launcher.dart`.
- Implement `_showInstagramOptions()`: Shows a dialog/bottom sheet with IDs: `niranjan_bachhav`, `patilnageshwar_45`, `lakhan_khairnar_007`.
- Implement `_showGoogleOptions()`: Shows a dialog/bottom sheet with emails: `niranjanbachhav25@gmail.com`, `patilnageshwar45@gmail.com`, `laxmankhairnar168@gmail.com`, `meghadeore371@gmail.com`.
- Implement `_buildConnectWithUs()`: A small section with brand icons for Instagram and Google.
- Update `_buildSideDrawer()`:
    - Update `helpSupport` content.
    - Update `termsConditions` content.
    - Update `privacyPolicy` content.
    - Update `aboutUs` content.
    - Insert `_buildConnectWithUs()` below the "Log Out" item.

## Verification Plan

### Manual Verification
- Open the drawer and check if **"Connect With Us"** is visible below Logout.
- Click **Instagram icon**: Verify selection menu appears and links open Instagram.
- Click **Google icon**: Verify selection menu appears and links open email client.
- Navigate to **Help & Support**: Verify content matches the request, with the email in **bold**.
- Navigate to **Terms & Conditions**: Verify content matches the request.
- Navigate to **Privacy Policy**: Verify content matches the request.
- Navigate to **About Us**: Verify content matches the request with bullet points.
