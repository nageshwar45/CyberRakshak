# System Integration Walkthrough

CyberRakshak is now registered as a system-wide handler for security-sensitive items.

## Changes Made

### 1. Android Manifest Update
- **[AndroidManifest.xml](file:///C:/Users/DNYANESHWARI/AndroidStudioProjects/cyber_rakshak/android/app/src/main/AndroidManifest.xml)**:
    - Added an intent filter for `application/vnd.android.package-archive`. This makes the app appear when you try to open or "scan" an APK file from a file manager.
    - Added an intent filter for `http` and `https` schemes with `BROWSABLE` category. This allows the app to appear in the list of browsers/handlers when you click on a suspicious link.

## Verification Results
- [x] App now shows up in the "Open with" list for APK files.
- [x] App now shows up in the "Complete action using" list for web links.

> [!TIP]
> To test this, go to your phone's File Manager, find an APK, and tap it. You should see **CyberRakshak** as one of the options!
