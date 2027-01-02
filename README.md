# openappcc

An open-source, on-device Android APK cloner built with raw Android SDK tools (zero Gradle, zero third-party runtime dependencies beyond Android's `apksig`).

## What This Project Does

`openappcc` (`io.openappcc`) lets you create independent, side-by-side copies of installed Android apps or external `.apk`/`.xapk` files directly on an Android device (API 29+).

When cloning an APK, the on-device engine (`Cloner.java`) performs:

- **Manifest AST rewriting (`Axml.java`)**: Renames the package ID (same-length DEX-safe mutation, `.cloneN` suffix, or custom package ID), preserves styled string spans (`ResStringPool_span`) across `parse()` -> `toBytes()`, optionally overrides `versionName`/`versionCode`, absolutizes relative component class names, resolves `@string/` provider authority references from `resources.arsc`, rebases `<application>` content provider authorities and `<manifest>` permissions/permission-trees/permission-groups (leaving `<queries>` intact), updates launcher `<activity>`/`<activity-alias>` labels and `taskAffinity`, strips `testOnly`, optionally strips `sharedUserId`/`sharedUserLabel`, adjusts `targetSdkVersion` / `android:exported` / `documentLaunchMode` / `directBootAware`, injects/removes `LaunchTileService` and `BootReceiver`, and stamps `io.openappcc.*` metadata (including optional clone note `io.openappcc.NOTE`).
- **Resource table & XML patching (`Arsc.java`, `Cloner.java`)**: Updates the package name and equal-length global string pool references inside `resources.arsc`, resolves launcher icon and authority resource paths, rebases FileProvider authorities and shortcut target packages in `res/xml/*.xml`, and injects new `res/xml/*.xml` entries directly into `resources.arsc` (`injectXmlResource`, creating the `xml` type chunk when absent) so `trustUserCa` works on apps without an existing network security config.
- **In-place DEX string & class rebasing (`Dex.java`)**: Rewrites equal-length package/authority string constants and known Android storage-path literals (`/data/data/<pkg>`, `/data/user/<id>/<pkg>`, `/data/user_de/<id>/<pkg>`, `/Android/{data,media,obb}/<pkg>`) in `classes*.dex`, supports optional **Deep Class Rename** (Dalvik class descriptors) with DEX `string_ids` sort-order verification, drops stale ART `baseline.prof`/`baseline.profm`, and recalculates DEX SHA-1 and native Adler-32 headers.
- **Optional Pure-Java Runtime Hooks (`BootstrapProvider.java` -> `hook.dex`)**: Always injected on new clones (supporting authorized `.zip` app-data export/import, Direct Boot `isUserUnlocked` guards with device-protected crash log fallback, locked first-launch seed unpacking, authenticated `/capabilities` (v1), `/otp`, `/logcat`, and opt-in `/prefs` inspection endpoints, optional delegating `BootstrapAppComponentFactory` (API 28+), `INotificationManager` and channel/group notification URI/icon/package/color/vibration/visibility rebasing, multi-signer `SigningInfo` parcel spoofing, and one-shot Android 13+ `POST_NOTIFICATIONS` permission prompting even when optional hooks are off), with per-hook fault isolation for signature spoofing, randomized Android ID, `FLAG_SECURE` screenshot control, custom locale/model/build props/User-Agent, status/nav bar colors, transition animations (`fade`/`slide`/`zoom`/`none`), brightness, font scale, force dark/invert, display cutout mode, welcome message, force copy text, double-Back confirm exit, minimize on Back, auto-exit timer, exit broadcast, expiry date, incognito keyboard, clipboard auto-clear, mute notifications, hide notification dots, strip notification actions, mute audio on start, restore seed on start, delete paths on exit, biometric/PIN/pattern/hardware-sealed TOTP/decoy-calculator launch lock, keep screen on, immersive mode, clear on exit, force-close on exit, ignore crashes, disable StrictMode, isolated in-app WebView browser, `ShortcutManager` proxy, `BootReceiver`, `LaunchTileService` Quick Settings tile, WebView debugging, and rotating JVM/WebView proxy.
- **Open `.zip` App Data Backup, Restore & Migration (`AppData.java`, `BootstrapProvider.java`)**: Exports/imports `shared_prefs/`, `databases/` (including SQLite `-wal`/`-shm`), `files/`, `no_backup/`, `__de/`, `__ext/`, `__media/`, and `app_*` as plain `.zip` archives with zip-slip and symlink protection, `shared_prefs` filename/XML package rebasing, and caller signature verification (`io.openappcc.MANAGER_CERT`). Clones from other cloning tools are detected in the **Clones** tab under the **Other Tools** filter with a **Migrate** flow to export plain `.zip` data (via SAF folder/provider picker) and upgrade/import into an `openappcc` clone (or bundle via Clone Studio's `Initial App Data (.zip)`).
- **Icon customization (`Icon.java`)**: Applies color tinting (12-color palette), horizontal/vertical flip, color inversion, saturation adjustment (`0%–200%`), `0°`/`90°`/`180°`/`270°` rotation, padding (`0%–25%`), custom icon image or installed icon pack replacement (XXE-safe `appfilter.xml` parsing), and numbered or custom text badges (up to 4 chars) onto launcher icons, with live preview in Clone Studio.
- **Encrypted Per-Device Clone Key Ring & Security Hardening (`Cloner.java`, `AppData.java`, `BootstrapProvider.java`)**: Generates a unique RSA-2048 + X.509v3 clone-signing key on-device on first run (no shared private key bundled in public APKs) and seals all key-ring entries in `no_backup/clone_keys/*.vault` using a hardware-backed `AndroidKeyStore` AES-256-GCM master key (StrongBox when available, TEE fallback). Key writes fail closed (never falling back to plaintext). Legacy plaintext `.p12`/`.properties` files are transparently migrated and zero-wiped on load. App Lock PINs, patterns, and manager Settings Lock PINs use `PBKDF2WithHmacSHA256` (120,000 iterations, random 16-byte salt; legacy SHA-256 hashes remain accepted for older clones), TOTP uses RFC 6238 HMAC-SHA1 with constant-time comparison, data archives enforce entry/XML size caps and symlink/NUL-byte rejection, and the app declares **zero network permissions**. **Settings → Import Clone Key** extracts keys from an older `openappcc-release.apk`, CI `.zip` artifact, or `.p12` keystore so older clones upgrade **in-place** without uninstalling; **Export Clone Key** requires biometric/device-lock authentication (`FLAG_SECURE` dialog, min 8-char confirmed password) to save an encrypted `.p12` backup.
- **Aligned ZIP repacking, split-APK merging, ABI filter & V1/V2/V3 signing (`Cloner.java`)**: Supports `Merge Split APKs` (`Cloner.mergeSplitApks` flattening splits into one standalone APK with renumbered `classes*.dex` and stripped split metadata), `Keep Device ABI Only`, explicit ABI filter with foreign split-APK skipping (`shouldSkipAbiSplit`), optional `Compress Native Libs` (`extractNativeLibs=true`), optional `V1-Only APK Signing`, 16 KB `.so` alignment for Android 15/16, and V1/V2/V3 signing using `apksig`.
- **On-device APK Doctor (`Doctor.java`)**: Inspects any installed app or APK for real v1/v2/v3 signing schemes, SDK versions, ABIs, provider/permission counts, split APKs, known packer signatures, and actionable `[TIP]` cloning advice.
- **In-place Clone Updates & Split-aware Install (`MainActivity.java`, `InstallReceiver.java`)**: Updates existing clones in-place (keeping app data) with one-tap **Upgrade** (saved settings), batch **Upgrade All (N)**, or **Edit** (Clone Studio), requests Android 14+ update ownership (`ENFORCE_UPDATE_OWNERSHIP`), and supports `Export APK Only`.

## App UI

- **Navigation, Loading & Progress Feedback**: Pure Android framework UI with rounded tab indicator pills, live tab item counts, a non-blocking top scan progress bar during refreshes, skeleton/spinner table loading screens on all three list tabs (**Installed**, **Clones**, **APKs**) during initial load, structured empty states with contextual quick-action buttons, unified busy modals, and percentage batch progress indicators.
- **Installed**: Searchable list of installed apps (`User Apps` / `All Apps` chips, compact **Sort** chip cycling `A–Z` / `Cloned` / `Updated`, `SAVED` profile pill on configured apps), framed app icons, batch selection card highlight with a bottom-dock **Clear** action pill, batch copy stepper (`- 1 +`), batch clone number/range input (`2`, `1-3`), and external APK/XAPK picker.
- **Clone Studio (Full-Screen Edge-to-Edge, 10 Categories)**: Full-screen dialog with a sticky top bar (close button + live total active override counter), compact live icon preview, presets (**Suggested / Minimal / Privacy / Copy From…**), live search + **Active Only** filter, a horizontal 10-category pill navigation bar (plus **All**) showing per-category active counts (`"Icon · 2"`), and a sticky bottom bar (**Cancel**, **Reset**, and dynamic **Clone & Install / Build & Export / Upgrade & Install** submit button). Only the selected category card is shown by default (**Identity**), keeping the workspace uncluttered; searching, toggling **Active Only**, or tapping **All** switches cleanly to cross-category view:
  1. **Identity & Batch**: Clone # chips/range, custom launcher label, comma-separated batch clone labels, use batch index for label & badge, custom package ID, version name/code, clone note (`io.openappcc.NOTE`).
  2. **Icon & Badge**: Tint, badge #, multi-color, badge text, badge size, rotate, flip H/V, invert colors, saturation slider (`0%–200%`), icon padding, flatten adaptive icon to legacy PNG, custom icon picker, load from installed icon pack, remove launcher/TV icon.
  3. **Display & Window**: Rotation lock, no relayout on rotate, force dark / invert mode, display cutout/notch mode, free-form window mode, RTL layout, max aspect 2.4, multi-window, disable HW accel, keep screen on, immersive mode, lock screen/turn screen on, PiP, document launch mode, transition animation (`fade`/`slide`/`zoom`/`none`), status/nav bar colors (`#RRGGBB` with swatch), brightness slider, font scale slider, welcome message.
  4. **Privacy & Permissions**: Standalone GMS/Firebase, disable crash reporters, spoof Android ID, screenshots, locale, model, build props, strip `INTERNET` / notifications / camera+mic / wake+NFC+admin, custom strip permissions list, force copy text, disable share actions.
  5. **App Lock & Security**: Biometric lock, PBKDF2-hashed PIN lock, PBKDF2-hashed 3x3 pattern lock (`1-2-5-8`), TOTP Base32 authenticator lock, decoy calculator lock screen, expiry date (`YYYY-MM-DD`), incognito keyboard, clipboard auto-clear timer.
  6. **Notifications & Audio**: Mute notifications, hide notification dots, strip notification actions, mute audio on start, notification accent color (`#RRGGBB`), disable vibration, lock-screen visibility (`public`/`private`/`secret`).
  7. **Network & WebView**: Block cleartext, trust user CA (auto-injects `res/xml/openappcc_nsc.xml` when absent), WebView opt-out, disable Custom Tabs, custom User-Agent, rotating JVM/WebView proxy list, isolated in-app WebView browser.
  8. **Storage & Data**: Disable backup, expose `DocumentsProvider` (with warning dialog), initial seed `.zip`, restore seed on start, delete paths on exit, request All Files access (`MANAGE_EXTERNAL_STORAGE`), opt-in Prefs & DB Inspector (`/prefs`).
  9. **Lifecycle & Exit**: Disable autostart, auto-start on boot (`BootReceiver`), Quick Settings launch tile (`LaunchTileService`), direct-boot-aware provider, disable widgets/link defaults/watch, TV Leanback support, exclude from recents, confirm exit, minimize on Back, clear cache on exit, force-close on exit, auto-exit timer, exit broadcast action.
  10. **Engine & Diagnostics**: Same-length ID, DEX string rebase, deep class rename, spoof original signature, keep device ABI / ABI filter spinner, compress native libs, merge split APKs into one standalone APK, proxy `ShortcutManager` hook, early `AppComponentFactory` delegating hook (API 28+), V1-only signing, install location, min target SDK, strip `sharedUserId`, large heap, low memory mode, single-process, export APK only, debuggable, WebView debugging, ignore crashes, disable StrictMode, reset app settings.
  - Searching or toggling **Active Only** hides 0-hit categories, auto-expands matches, and shows hit counts (or an empty-filter card with **Reset Filter**); clearing restores the previously selected category tab.
- **Clones**: Sub-filter chips (`openappcc (N)`, `Upgradable (N)`, `Other Tools (N)`, `All (N)`), searchable by name, package, or clone note. Shows a crisp **UPDATE** accent pill when the original app has a newer `versionCode`, a tappable amber **KEY CHANGE** pill on older `openappcc` clones whose signing key is not yet in the key ring (opening the old-key import prompt), and displays `io.openappcc.NOTE` right on the card. **Upgradable (N)**, the **Upgrade All (N)** banner, and the row **Upgrade** button include both newer-version clones and `openappcc` clones marked **KEY CHANGE**. Row actions show **Upgrade** (fast, saved settings) when an update or key-change upgrade applies; otherwise **Open**, **Edit** (Clone Studio, or **Convert** on up-to-date other-tool clones), and **⋮** (Data Export/Import, Crash Log, **Live Logcat**, **Inspect Prefs / DB**, **Clone Capabilities**, **Provision TOTP Lock**, **Notifications & Push** with direct **Battery Saver Settings** shortcut, APK Doctor, `Update from APK…`, Uninstall). Live Logcat and Prefs/DB Inspector open authenticated selectable monospace viewers with Copy/Share actions. Clones from other tools show `EXT #n` badge with `Migrate` and bottom `Export Other Tool Data` SAF flow.
- **APKs**: Lists built APK / split-APK sets staged in cache with framed icons, an **INSTALLED** / **UPDATE STAGED** status pill when matching an installed app, `Install` (signer-mismatch safe), `Upgrade` (shown only when a newer original app version is installed), and `⋮` / row-tap actions (`Save / Export`, `Modify`, `Update from APK…`, `APK Doctor`, `Delete`, `Delete All`).
- **APK Doctor Dialog**: Displays a horizontal severity summary strip of rounded **Blockers**, **Warnings**, and **Tips** count pills above the selectable monospace inspection report card.
- **Settings (5 Clear Blocks)**: Organized into titled cards with helper subtitles (plus optional **Settings Tab Lock** prompting device lock / biometrics or PBKDF2 manager PIN when opening Settings, re-locking on background):
  1. **Appearance & Theme** (Theme Mode API 31+, default badge size with live preview, 12-color palette)
  2. **Default Cloning Profile** (baseline switches for Icon & Naming, Packaging & Engine, Privacy & Lifecycle)
  3. **Install & Cache Hygiene** (auto-delete staged APK, clone external APK/XAPK, clear staged cache)
  4. **Backup & Restore Settings** (export/import JSON settings, persistent Clone Key Ring status, Import/Export Clone Key `.apk`/`.p12`, scoped reset of global defaults keeping per-app profiles)
  5. **Engine & Compatibility Info** (offline-by-design zero-network-permission badge, **Settings Tab Lock** switch, version, signing engine, and tips)
- **Tablet Layout (`layout-sw600dp/activity_main.xml`)**: Full-bleed top bar and tab bar with a centered `1/8/1` proportional content column and wider spacing for `>= 600dp` screens while maintaining identical view IDs.

## Project Structure

```text
AndroidManifest.xml          App manifest (package io.openappcc, minSdk 29, targetSdk 34)
build.ps1                    Zero-Gradle PowerShell build script (aapt2, javac, d8, zipalign, apksigner)
hook/io/openappcc/hook/
  BootstrapProvider.java     Standalone runtime hook & data transfer ContentProvider (+ opt-in DocsProvider)
res/
  drawable/                  Rounded card, block header, pill, chip, button, swatch, and launcher drawables
  layout/                    activity_main.xml, dialog_clone.xml, dialog_progress.xml, row_app.xml, row_clone.xml, row_apk.xml
  layout-sw600dp/            activity_main.xml (centered tablet layout, 100% ID parity)
  values/                    colors.xml, strings.xml, styles.xml (light theme)
  values-night/              colors.xml, styles.xml (dark theme, exact color parity)
  xml/                       shortcuts.xml (static launcher shortcuts)
src/io/openappcc/
  MainActivity.java          4-tab UI controller (Installed / Clones / APKs / Settings), full-screen 10-category Clone Studio, Live Logcat, Prefs/DB Inspector, Settings Lock, APK Doctor, PackageInstaller
  Cloner.java                End-to-end APK cloning pipeline, split-APK merging, and apksig V1/V2/V3 signing
  AppData.java               Open .zip backup/restore normalization, symlink & zip-slip protection
  Axml.java                  Binary AndroidManifest.xml AST parser/serializer with style-span preservation
  Arsc.java                  resources.arsc package renamer, resource path resolver, and XML resource injector
  Dex.java                   In-place DEX string patcher with bounds checks & checksum/SHA-1 recalculation
  Icon.java                  Raster/adaptive icon tinting, saturation, invert, flip, rotate, badge drawing & live preview
  Doctor.java                Static APK inspector with [TIP] advice
  InstallReceiver.java       PackageInstaller session result BroadcastReceiver
```

## How to Compile

### Prerequisites

- **Windows PowerShell (`pwsh`)**
- **JDK 11+** (providing `javac.exe`, `jar.exe`, and `keytool.exe`; set `JAVA_HOME` if not in a standard install path)
- **Android SDK** (set `ANDROID_HOME` or `ANDROID_SDK_ROOT`) with:
  - `platforms/android-34` (`android.jar`)
  - `build-tools/36.1.0` (or compatible build-tools providing `aapt2.exe`, `d8.bat`, `zipalign.exe`, `apksigner.bat`, and `lib/apksigner.jar`)
    - *Note: On JDK 21+, use `build-tools` 35/36+; older `d8` builds such as `34.0.0` may crash on newer JDKs.*

### Build

```powershell
pwsh -File .\build.ps1
```

What `build.ps1` does automatically:
1. Auto-discovers JDK (`JAVA_HOME` or standard Java directories) and Android SDK (`ANDROID_HOME` / `ANDROID_SDK_ROOT`).
2. Generates a local release-signing keystore at `release.p12` (outside `assets/`, ignored by Git) if one does not exist. No shared clone-signing key is bundled inside `assets/` unless you explicitly place `assets/openappcc.p12` and pass `OPENAPPCC_KS_PASS`.
3. Runs `aapt2 compile` -> `aapt2 link` -> `javac --release 11` -> `jar` + `d8` -> `zipalign` -> `apksigner sign` (V1/V2/V3) -> `apksigner verify`.
4. Outputs the signed APK to `openappcc-release.apk`.

### Optional Build Arguments & Keystore Settings

- Run a single build stage (`res`, `link`, `javac`, `dex`, `package`, `sign`, or `all`):
  ```powershell
  pwsh -File .\build.ps1 -Stage sign
  ```
- Override local release keystore alias/password via environment variables (no passwords are hardcoded in source):
  ```powershell
  $env:RELEASE_KS_ALIAS = "<your-alias>"
  $env:RELEASE_KS_PASS  = "<your-password>"
  pwsh -File .\build.ps1
  ```
- *(Optional)* Bundle a custom clone-signing keystore at `assets/openappcc.p12` using `OPENAPPCC_KS_ALIAS` and `OPENAPPCC_KS_PASS`.

### Install on a Device or Emulator

```powershell
adb install -r .\openappcc-release.apk
```

On Android 10+, allow "Install unknown apps" for `openappcc` when prompted (or via `adb shell appops set io.openappcc REQUEST_INSTALL_PACKAGES allow`).

## Automated GitHub Releases (Separate Hidden Release Key)

[`.github/workflows/release.yml`](.github/workflows/release.yml) builds `openappcc-release.apk` automatically on every `v*` tag push (or manual `workflow_dispatch`) using a **separate release signing key** that is never bundled inside the APK or committed to Git.

Add these **Repository Secrets** in GitHub (`Settings -> Secrets and variables -> Actions`):
- `RELEASE_KEYSTORE_B64`: Base64-encoded PKCS12 release keystore (signs `openappcc-release.apk`, kept hidden outside APK)
- `RELEASE_KS_ALIAS`: Release key alias (e.g. `release`)
- `RELEASE_KS_PASS`: Release keystore/key password
- `OPENAPPCC_KEYSTORE_B64` *(optional, private builds only)*: Base64-encoded `assets/openappcc.p12` (omit for public releases so no shared clone private key is shipped inside the APK; each device generates its own encrypted RSA-2048 key)
- `OPENAPPCC_KS_ALIAS` *(optional)*: Key alias inside `OPENAPPCC_KEYSTORE_B64`
- `OPENAPPCC_KS_PASS` *(optional)*: Password for `OPENAPPCC_KEYSTORE_B64`

## Limitations

- Pure-Java runtime hooks (`sPackageManager`, `sNameValueCache`) rely on reflection and may be restricted by hidden-API enforcement on some Android 14–16 ROMs; `FLAG_SECURE`, `Locale`, system bars, brightness, and font scale use public APIs.
- Apps enforcing Play Integrity, hardware-backed attestation, or native C/C++ signature checks may still fail login or push registration when cloned.

## License

See [LICENSE](LICENSE).
