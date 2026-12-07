# Releasing

Pushing a tag `vX.Y.Z` runs `.github/workflows/release.yml`: tests, then the Windows
executables and the Android APK, then a GitHub Release with both and their checksums.

## One-time: an Android signing key

Android only installs an update over an existing app if both were signed with the same key.
Make one key, back it up somewhere safe, and never commit it.

```powershell
keytool -genkeypair -v -keystore revenant-release.jks -alias revenant `
  -keyalg RSA -keysize 4096 -validity 10000
```

`keytool` ships with Android Studio: `"C:\Program Files\Android\Android Studio\jbr\bin\keytool.exe"`.

Add four repository secrets (GitHub → Settings → Secrets and variables → Actions):

| Secret | Value |
|---|---|
| `ANDROID_KEYSTORE_B64` | `[Convert]::ToBase64String([IO.File]::ReadAllBytes("revenant-release.jks"))` |
| `ANDROID_KEYSTORE_PASSWORD` | the keystore password |
| `ANDROID_KEY_ALIAS` | `revenant` |
| `ANDROID_KEY_PASSWORD` | the key password |

Without them the workflow still runs but publishes a debug-signed APK, with a warning.

To build a signed APK locally instead, create `android/keystore.properties` (git-ignored):

```
storeFile=../revenant-release.jks
storePassword=...
keyAlias=revenant
keyPassword=...
```

`storeFile` is relative to `android/`.

## Each release

1. Bump the version in three places: `agent/revenant/agent.py` (`VERSION`),
   `agent/pyproject.toml`, and `android/app/build.gradle.kts` (`versionName`, and
   `versionCode` by one).
2. Commit, tag and push:

   ```powershell
   git commit -am "Release 0.5.0"
   git tag v0.5.0
   git push; git push --tags
   ```

3. Watch the Actions tab. When it finishes, the release page has `revenant-windows.zip`,
   `revenant.apk` and `SHA256SUMS.txt`.

## Before tagging

- `python tests/e2e.py` passes.
- The Android app builds in Android Studio and pairs with a fresh agent.
- `revenant.exe pair`, `autostart on` and a reboot work from the zip on a clean user account.
- `docs/THREAT_MODEL.md` covers anything new the release adds.
