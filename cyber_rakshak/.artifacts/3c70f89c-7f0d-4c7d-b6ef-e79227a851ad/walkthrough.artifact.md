# Walkthrough: Updated Help & Support Content

I have updated the **Help & Support** section in the app drawer with the comprehensive instructions and troubleshooting steps you provided. I also enhanced the UI to support bold text formatting for the support email.

## Changes Made

### UI Enhancements
- **[lib/generic_info_page.dart](file:///C:/Users/DNYANESHWARI/Desktop/roll_cyber/CyberRakshak/cyber_rakshak/lib/generic_info_page.dart)**:
    - Replaced the simple `Text` widget with `RichText` to support bold formatting using `**text**` syntax.
    - Added a simple text parser to handle this formatting dynamically.

### Content Updates
- **[lib/home_screen.dart](file:///C:/Users/DNYANESHWARI/Desktop/roll_cyber/CyberRakshak/cyber_rakshak/lib/home_screen.dart)**:
    - Updated the `helpSupport` section with the new text including:
        - **APK & URL Scan** instructions.
        - **Login, Upload, & Notification** troubleshooting.
        - **AI Chatbot** information and disclaimer.
        - **Report a Problem** guidelines.
        - **Contact Support** with the email address formatted as bold: **cyberrakshak.support@gmail.com**.

## Verification Results

### Visual Review
- The "Help & Support" page now shows the detailed points with bullet points.
- The support email at the bottom appears in **bold**, making it stand out as requested.
- The layout remains responsive and fits well within the themed information cards.

### Functionality
- The "Back" button and navigation flows remain fully functional.
