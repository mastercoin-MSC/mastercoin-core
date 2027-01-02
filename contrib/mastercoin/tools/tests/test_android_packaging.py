"""Unit and security verification for native Android Mastercoin wallet packaging."""

from __future__ import annotations

import re
import shutil
import subprocess
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
ANDROID = ROOT / "mobile" / "mastercoin_wallet" / "android"
APP = ANDROID / "app"
MAIN = APP / "src" / "main"
MANIFEST = MAIN / "AndroidManifest.xml"
MAIN_ACTIVITY = (
    MAIN / "kotlin" / "org" / "mastercoin" / "mastercoin_wallet" / "MainActivity.kt"
)
BUILD_GRADLE = APP / "build.gradle.kts"
PROGUARD_RULES = APP / "proguard-rules.pro"
BACKUP_RULES = MAIN / "res" / "xml" / "backup_rules.xml"
DATA_EXTRACTION_RULES = MAIN / "res" / "xml" / "data_extraction_rules.xml"
SHORTCUTS = MAIN / "res" / "xml" / "shortcuts.xml"
STRINGS = MAIN / "res" / "values" / "strings.xml"
ADAPTIVE_ICON = MAIN / "res" / "mipmap-anydpi-v26" / "ic_launcher.xml"
ICON_BACKGROUND = MAIN / "res" / "drawable" / "ic_launcher_background.xml"
ICON_FOREGROUND = MAIN / "res" / "drawable" / "ic_launcher_foreground.xml"
ICON_MONOCHROME = MAIN / "res" / "drawable" / "ic_launcher_monochrome.xml"
LAUNCH_BACKGROUND = MAIN / "res" / "drawable" / "launch_background.xml"
LAUNCH_BACKGROUND_V21 = MAIN / "res" / "drawable-v21" / "launch_background.xml"
STYLES = MAIN / "res" / "values" / "styles.xml"
STYLES_NIGHT = MAIN / "res" / "values-night" / "styles.xml"
RELEASE_SCRIPT = ROOT / "mobile" / "mastercoin_wallet" / "scripts" / "build_android_release.sh"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

XML_FILES = [
    MANIFEST,
    BACKUP_RULES,
    DATA_EXTRACTION_RULES,
    SHORTCUTS,
    STRINGS,
    ADAPTIVE_ICON,
    ICON_BACKGROUND,
    ICON_FOREGROUND,
    ICON_MONOCHROME,
    LAUNCH_BACKGROUND,
    LAUNCH_BACKGROUND_V21,
    STYLES,
    STYLES_NIGHT,
]


def android_attr(elem: ET.Element, name: str) -> str | None:
    return elem.get(f"{ANDROID_NS}{name}")


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class AndroidXmlWellFormednessTests(unittest.TestCase):
    def test_all_android_xml_files_parse(self) -> None:
        self.assertEqual(len(XML_FILES), 13)
        for path in XML_FILES:
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                self.assertTrue(path.is_file(), f"missing Android XML file: {path}")
                parsed = ET.parse(path)
                self.assertIsNotNone(parsed.getroot().tag)


class AndroidManifestSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = ET.parse(MANIFEST).getroot()
        self.application = self.root.find("application")
        self.assertIsNotNone(self.application)

    def test_branded_identity_and_backup_security(self) -> None:
        app = self.application
        assert app is not None
        self.assertEqual(android_attr(app, "label"), "Mastercoin")
        self.assertEqual(android_attr(app, "allowBackup"), "false")
        self.assertEqual(android_attr(app, "usesCleartextTraffic"), "false")
        self.assertEqual(android_attr(app, "fullBackupContent"), "@xml/backup_rules")
        self.assertEqual(android_attr(app, "dataExtractionRules"), "@xml/data_extraction_rules")
        self.assertEqual(android_attr(app, "icon"), "@mipmap/ic_launcher")
        self.assertNotIn('android:label="mastercoin_wallet"', read_text(MANIFEST))

    def test_deep_link_schemes_and_launcher_shortcuts(self) -> None:
        app = self.application
        assert app is not None
        activity = app.find("activity")
        self.assertIsNotNone(activity)
        assert activity is not None
        self.assertEqual(android_attr(activity, "name"), ".MainActivity")

        shortcut_meta = [
            meta
            for meta in activity.findall("meta-data")
            if android_attr(meta, "name") == "android.app.shortcuts"
        ]
        self.assertEqual(len(shortcut_meta), 1)
        self.assertEqual(android_attr(shortcut_meta[0], "resource"), "@xml/shortcuts")

        deep_link_schemes: set[str] = set()
        for intent_filter in activity.findall("intent-filter"):
            actions = {
                android_attr(action, "name") for action in intent_filter.findall("action")
            }
            categories = {
                android_attr(category, "name")
                for category in intent_filter.findall("category")
            }
            schemes = {
                android_attr(data, "scheme") for data in intent_filter.findall("data")
            }
            schemes.discard(None)
            if "android.intent.action.VIEW" in actions and schemes:
                self.assertIn("android.intent.category.DEFAULT", categories)
                self.assertIn("android.intent.category.BROWSABLE", categories)
                deep_link_schemes.update(s for s in schemes if s is not None)
        self.assertEqual(deep_link_schemes, {"mastercoin", "bitcoin"})


class BackupExclusionTests(unittest.TestCase):
    def test_backup_rules_exclude_vault_and_all_files(self) -> None:
        root = ET.parse(BACKUP_RULES).getroot()
        self.assertEqual(root.tag, "full-backup-content")
        excludes = {(e.get("domain"), e.get("path")) for e in root.findall("exclude")}
        self.assertIn(("sharedpref", "mastercoin_secure_vault.xml"), excludes)
        self.assertIn(("sharedpref", "."), excludes)
        self.assertIn(("file", "."), excludes)
        self.assertIn("mastercoin_secure_vault", read_text(BACKUP_RULES))

    def test_data_extraction_rules_cover_cloud_and_device_transfer(self) -> None:
        root = ET.parse(DATA_EXTRACTION_RULES).getroot()
        self.assertEqual(root.tag, "data-extraction-rules")
        for section_name in ("cloud-backup", "device-transfer"):
            with self.subTest(section=section_name):
                section = root.find(section_name)
                self.assertIsNotNone(section)
                assert section is not None
                excludes = {(e.get("domain"), e.get("path")) for e in section.findall("exclude")}
                self.assertIn(("sharedpref", "mastercoin_secure_vault.xml"), excludes)
                self.assertIn(("sharedpref", "."), excludes)
                self.assertIn(("file", "."), excludes)


class ShortcutsAndStringsTests(unittest.TestCase):
    def test_static_shortcuts_send_and_receive_shielded(self) -> None:
        root = ET.parse(SHORTCUTS).getroot()
        self.assertEqual(root.tag, "shortcuts")
        shortcuts = root.findall("shortcut")
        self.assertEqual(len(shortcuts), 2)
        uris = set()
        for shortcut in shortcuts:
            self.assertEqual(android_attr(shortcut, "enabled"), "true")
            intent = shortcut.find("intent")
            self.assertIsNotNone(intent)
            assert intent is not None
            self.assertEqual(android_attr(intent, "action"), "android.intent.action.VIEW")
            self.assertEqual(
                android_attr(intent, "targetPackage"), "org.mastercoin.mastercoin_wallet"
            )
            uris.add(android_attr(intent, "data"))
        self.assertEqual(uris, {"mastercoin://action/send", "mastercoin://action/receive"})

    def test_strings_name_mastercoin_and_shortcut_labels(self) -> None:
        root = ET.parse(STRINGS).getroot()
        values = {elem.get("name"): (elem.text or "") for elem in root.findall("string")}
        self.assertEqual(values.get("app_name"), "Mastercoin")
        self.assertEqual(values.get("shortcut_send_short_label"), "Send Payment")
        self.assertEqual(values.get("shortcut_receive_short_label"), "Receive Shielded")


class AdaptiveIconTests(unittest.TestCase):
    def test_adaptive_icon_has_background_foreground_and_monochrome(self) -> None:
        root = ET.parse(ADAPTIVE_ICON).getroot()
        self.assertEqual(root.tag, "adaptive-icon")
        layers = {child.tag: android_attr(child, "drawable") for child in root}
        self.assertEqual(layers.get("background"), "@drawable/ic_launcher_background")
        self.assertEqual(layers.get("foreground"), "@drawable/ic_launcher_foreground")
        self.assertEqual(layers.get("monochrome"), "@drawable/ic_launcher_monochrome")

    def test_sapphire_background_and_vector_emblems(self) -> None:
        background = read_text(ICON_BACKGROUND)
        self.assertIn("#016FA2", background)
        self.assertIn("#084987", background)
        for path in (ICON_FOREGROUND, ICON_MONOCHROME):
            with self.subTest(path=path.name):
                root = ET.parse(path).getroot()
                self.assertEqual(root.tag, "vector")
                self.assertEqual(android_attr(root, "viewportWidth"), "108")
                self.assertEqual(android_attr(root, "viewportHeight"), "108")
                self.assertGreaterEqual(len(root.findall("path")), 1)
        self.assertIn('android:fillColor="#FFFFFFFF"', read_text(ICON_FOREGROUND))


class SplashThemeTests(unittest.TestCase):
    def test_launch_backgrounds_are_branded_with_centered_emblem(self) -> None:
        for path in (LAUNCH_BACKGROUND, LAUNCH_BACKGROUND_V21):
            with self.subTest(path=path.as_posix()):
                text = read_text(path)
                self.assertIn("#084987", text)
                self.assertIn("#091320", text)
                self.assertIn("@drawable/ic_launcher_foreground", text)
                self.assertIn('android:gravity="center"', text)
                self.assertNotIn("@android:color/white", text)
                self.assertNotIn("?android:colorBackground", text)

    def test_light_and_night_styles_match_branded_system_bars(self) -> None:
        light = read_text(STYLES)
        night = read_text(STYLES_NIGHT)
        for text in (light, night):
            self.assertIn("@drawable/launch_background", text)
            self.assertIn('name="android:statusBarColor"', text)
            self.assertIn('name="android:navigationBarColor"', text)
        self.assertIn("#084987", light)
        self.assertIn("#091320", night)
        self.assertNotIn("@android:color/white", light)
        self.assertNotIn("@android:color/white", night)


class MainActivityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = read_text(MAIN_ACTIVITY)

    def test_flag_secure_and_strongbox_keystore_with_tee_fallback(self) -> None:
        self.assertIn("WindowManager.LayoutParams.FLAG_SECURE", self.src)
        self.assertIn("setIsStrongBoxBacked(true)", self.src)
        self.assertIn("Build.VERSION.SDK_INT >= Build.VERSION_CODES.P", self.src)
        self.assertIn("StrongBoxUnavailableException", self.src)
        self.assertIn("ProviderException", self.src)
        self.assertIn("isStrongBoxBacked", self.src)
        self.assertIn('"AndroidKeyStore"', self.src)
        self.assertIn("AES/GCM/NoPadding", self.src)

    def test_secure_vault_backward_compatible_and_biometric_key_isolated(self) -> None:
        self.assertIn('"org.mastercoin.wallet/secure_vault"', self.src)
        self.assertIn('setOf("mcw_base64", "contacts_json")', self.src)
        self.assertIn("allowedKeys", self.src)
        self.assertIn('"biometric_unlock_passphrase"', self.src)
        allowed_line = next(
            line for line in self.src.splitlines() if "allowedKeys" in line
        )
        self.assertNotIn("biometric_unlock_passphrase", allowed_line)
        self.assertGreaterEqual(self.src.count("Arrays.fill"), 2)
        self.assertIn("updateAAD", self.src)

    def test_dual_native_channels_and_all_bridge_methods(self) -> None:
        self.assertIn('"org.mastercoin.wallet/native"', self.src)
        self.assertIn('"org.mastercoin.wallet/apple_native"', self.src)
        for method in (
            "biometricsInfo",
            "authenticateBiometrics",
            "saveBiometricPassphrase",
            "readBiometricPassphrase",
            "hasBiometricPassphrase",
            "clearBiometricPassphrase",
            "copySecure",
            "getInitialUri",
            "hapticFeedback",
            "scanQrCode",
        ):
            with self.subTest(method=method):
                self.assertIn(f'"{method}"', self.src)
        self.assertIn('"scanQrCode" -> result.success(null)', self.src)

    def test_biometrics_info_shape_and_framework_prompt(self) -> None:
        for key in ("available", "biometryType", "hasCameraQr", "hasStrongBox", "platform"):
            with self.subTest(key=key):
                self.assertIn(f'"{key}" to', self.src)
        self.assertIn('"biometric"', self.src)
        self.assertIn('"none"', self.src)
        self.assertIn('"android"', self.src)
        self.assertIn("android.hardware.biometrics.BiometricPrompt", self.src)
        self.assertIn("BiometricManager", self.src)
        self.assertIn("PackageManager.FEATURE_FINGERPRINT", self.src)
        self.assertIn("PackageManager.FEATURE_FACE", self.src)
        self.assertIn('"Use Passphrase"', self.src)
        self.assertIn("onAuthenticationSucceeded", self.src)

    def test_read_biometric_passphrase_requires_prompt(self) -> None:
        block = self.src.split('"readBiometricPassphrase"', 1)[1].split(
            '"hasBiometricPassphrase"', 1
        )[0]
        self.assertIn("promptBiometrics", block)
        self.assertIn("readEncrypted(biometricPassphraseKey)", block)
        self.assertLess(block.index("promptBiometrics"), block.index("readEncrypted"))
        self.assertIn("replySuccess(result, null)", block)

    def test_sensitive_auto_clearing_clipboard_and_haptics(self) -> None:
        self.assertIn("ClipDescription.EXTRA_IS_SENSITIVE", self.src)
        self.assertIn("Build.VERSION_CODES.TIRAMISU", self.src)
        self.assertIn("Handler(Looper.getMainLooper())", self.src)
        self.assertIn("coerceIn(5, 300)", self.src)
        self.assertIn("clearPrimaryClip()", self.src)
        self.assertIn("ClipboardManager", self.src)
        self.assertIn("currentText == text", self.src)
        for constant in ("CONFIRM", "REJECT", "CLOCK_TICK", "KEYBOARD_TAP"):
            with self.subTest(constant=constant):
                self.assertIn(f"HapticFeedbackConstants.{constant}", self.src)
        self.assertIn("performHapticFeedback", self.src)

    def test_deep_link_sanitization_and_live_delivery(self) -> None:
        self.assertIn("onNewIntent", self.src)
        self.assertIn("pendingInitialUri", self.src)
        self.assertIn('invokeMethod("onIncomingUri", uri)', self.src)
        self.assertIn("intent.dataString", self.src)
        self.assertIn("2048", self.src)
        self.assertIn("raw.length > maxUriLength", self.src)
        self.assertIn("0x00..0x1F", self.src)
        self.assertIn("0x7F", self.src)
        self.assertIn('"mastercoin:"', self.src)
        self.assertIn('"bitcoin:"', self.src)

    def test_no_raw_diagnostics_or_third_party_imports(self) -> None:
        for forbidden in ("e.message", "ex.message", ".message", "printStackTrace"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, self.src)
        self.assertNotIn("androidx.", self.src)
        self.assertNotIn("android.support", self.src)
        import_lines = [
            line.strip() for line in self.src.splitlines() if line.strip().startswith("import ")
        ]
        allowed_prefixes = (
            "import android.",
            "import io.flutter.",
            "import java.",
            "import javax.",
        )
        for line in import_lines:
            with self.subTest(import_line=line):
                self.assertTrue(
                    line.startswith(allowed_prefixes),
                    f"non-framework import in MainActivity.kt: {line}",
                )


class GradleSigningAndProguardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.gradle = read_text(BUILD_GRADLE)

    def test_optional_release_signing_from_environment_with_debug_fallback(self) -> None:
        for var in (
            "MASTERCOIN_ANDROID_KEYSTORE",
            "MASTERCOIN_ANDROID_KEYSTORE_PASSWORD",
            "MASTERCOIN_ANDROID_KEY_ALIAS",
            "MASTERCOIN_ANDROID_KEY_PASSWORD",
        ):
            with self.subTest(var=var):
                self.assertIn(var, self.gradle)
        self.assertIn("System.getenv", self.gradle)
        self.assertIn('create("release")', self.gradle)
        self.assertIn('signingConfigs.getByName("release")', self.gradle)
        self.assertIn('signingConfigs.getByName("debug")', self.gradle)
        self.assertIn("hasReleaseSigning", self.gradle)

    def test_r8_proguard_configured_and_rules_present(self) -> None:
        self.assertIn(
            'getDefaultProguardFile("proguard-android-optimize.txt")', self.gradle
        )
        self.assertIn('"proguard-rules.pro"', self.gradle)
        self.assertIn("proguardFiles", self.gradle)
        self.assertTrue(PROGUARD_RULES.is_file())
        rules = read_text(PROGUARD_RULES)
        self.assertIn("org.mastercoin.mastercoin_wallet.**", rules)
        self.assertIn("io.flutter", rules)
        self.assertIn("native <methods>", rules)

    def test_zero_added_third_party_gradle_dependencies(self) -> None:
        self.assertNotIn("dependencies {", self.gradle)
        self.assertNotIn("implementation(", self.gradle)
        self.assertNotIn("api(", self.gradle)
        self.assertNotIn("androidx.biometric", self.gradle)
        self.assertNotIn("com.google.android.play", self.gradle)
        self.assertNotIn("projects.", self.gradle)
        coordinates = re.findall(r'"[a-zA-Z0-9_.]+:[a-zA-Z0-9_.-]+:[0-9][^"]*"', self.gradle)
        self.assertEqual(coordinates, [])


class AndroidReleaseScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.script = read_text(RELEASE_SCRIPT)

    def test_script_exists_with_strict_mode_and_all_flags(self) -> None:
        self.assertTrue(RELEASE_SCRIPT.is_file())
        self.assertTrue(self.script.startswith("#!/usr/bin/env bash"))
        self.assertIn("set -euo pipefail", self.script)
        for flag in ("--apk", "--aab", "--all", "--skip-ffi", "--out-dir", "--help"):
            with self.subTest(flag=flag):
                self.assertIn(flag, self.script)

    def test_reproducible_ffi_build_dynamic_deps_and_flutter_release(self) -> None:
        self.assertRegex(self.script, r"cargo build --locked --release")
        self.assertIn("-p mastercoin-mobile-ffi", self.script)
        for triple, abi in (
            ("aarch64-linux-android", "arm64-v8a"),
            ("armv7-linux-androideabi", "armeabi-v7a"),
            ("x86_64-linux-android", "x86_64"),
        ):
            with self.subTest(triple=triple, abi=abi):
                self.assertIn(triple, self.script)
                self.assertIn(abi, self.script)
        self.assertIn("jniLibs", self.script)
        self.assertIn("readelf", self.script)
        self.assertIn("llvm-readobj", self.script)
        for lib in ("libc.so", "libm.so", "libdl.so", "liblog.so"):
            with self.subTest(lib=lib):
                self.assertIn(lib, self.script)
        self.assertIn("flutter build apk --release", self.script)
        self.assertIn("flutter build appbundle --release", self.script)
        self.assertIn("SHA256SUMS", self.script)

    def test_script_passes_bash_syntax_check(self) -> None:
        bash = shutil.which("bash")
        if bash is None:
            self.skipTest("bash is not available")
        result = subprocess.run(
            [bash, "-n"],
            input=RELEASE_SCRIPT.read_bytes(),
            capture_output=True,
        )
        self.assertEqual(
            result.returncode,
            0,
            result.stderr.decode("utf-8", errors="replace"),
        )


if __name__ == "__main__":
    unittest.main()
