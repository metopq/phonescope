# PhoneScope Android Companion (`v2.0.1`)

Optional, **explicit-consent** Android companion application for synchronizing live GPS coordinates, accuracy, speed, bearing, altitude, battery level, and network status with a self-hosted PhoneScope `v2.0.1` server.

## Security & Consent Architecture
- **Explicit Opt-In Required:** Sharing cannot start until the device owner checks the consent confirmation box and grants Android `ACCESS_FINE_LOCATION` permission.
- **Persistent Foreground Notification:** Active location sharing always displays an ongoing notification with a one-tap **Stop Sharing** action. No covert or hidden background tracking is implemented.
- **Immediate Revocation:** Stopping sharing on the device halts GPS collection immediately. Revoking the device from the PhoneScope dashboard causes `/api/v1/location/ingest` to return `HTTP 403`, which automatically stops the Android foreground service.
- **HTTPS-Only by Default:** `android:usesCleartextTraffic="false"` enforces TLS in production deployments.

## Setup & Build (Android Studio / Gradle)
1. Open `android_companion/` in Android Studio Hedgehog+ (JDK 17, Android SDK 34).
2. In the PhoneScope dashboard (**Live Location Intelligence**), register an authorized device with `consent_granted = true` and copy the generated `device_id` and `device_token`.
3. Install the companion APK on the authorized Android device.
4. Enter your PhoneScope server HTTPS URL, `device_id`, and `device_token`, check the consent box, and tap **Start Authorized Sharing**.
5. Tap **Stop Sharing Immediately** (or revoke from the PhoneScope dashboard) to end the session at any time.
