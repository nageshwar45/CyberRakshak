# Implementation Plan - Final Security & UI Polish

I will finalize the app by replacing the signup logo, implementing a robust "App Lock" feature (replacing the specific biometric toggle), and ensuring 100% functional consistency and animations.

## Proposed Changes

### Assets & Branding
- **Signup Page**: Replace `app_icon.png` with **`app_icon-remove.png`**.
- **Branding Consistency**: Ensure the background-free logo is used across all authentication and splash screens.

### Security Feature: App Lock (PIN/Pattern/Biometric)
- **Settings Update**:
    - Remove "Biometric Lock".
    - Add **"App Lock"** in its place.
    - Functionality: Tapping this will allow the user to set/enable a master lock for the app.
- **Lock Screen**: Refine the `SecurityWrapper` to provide a professional "App Locked" interface that supports both Biometric and Device Credentials (PIN/Pattern).

### Validation & Functionality
- **Auth Constraints**:
    - Email: Strict regex check.
    - Phone: Strict 10-digit check.
    - Password: Match check and length check.
- **Profile Options**: Ensure all tiles (Security Checkup, Change Password, Privacy) are 100% functional with relevant dialogs.

### Full GUI Animation
- **Global Transitions**: Apply the `AppUtils.animatedRoute` to every single navigation event (Home -> Scan, Home -> Profile, Drawer -> Settings, etc.).
- **Interactive UI**: Apply `ResponsiveButton` to all list tiles and cards.

## Verification Plan

### Manual Verification
- **App Lock**: Enable "App Lock" in Settings. Minimize the app and re-open. Verify the system lock prompt appears.
- **Auth**: Try to sign up with an invalid email or short phone number. Verify the specific error messages.
- **Signup Logo**: Confirm the new background-free image is displayed.
- **Animations**: Navigate between 5+ different pages and verify the smooth slide-up effect.
