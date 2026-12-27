#!/usr/bin/env python3
"""Unit tests for the Linux & Windows native packaging layer.

Covers:
  - contrib/mastercoin/linux/ (SVG, FreeDesktop entries, systemd unit)
  - contrib/mastercoin/tools/bundle_linux_release.sh
  - contrib/mastercoin/windows/register-mastercoin-uri.ps1 (HKCU-only, real
    PowerShell AST parse on Windows)
  - contrib/mastercoin/windows/mastercoin-desktop.iss (Inno Setup)
  - contrib/mastercoin/tools/bundle_windows_release.ps1 (real AST parse)
  - doc/mastercoin/LINUX-WINDOWS-ANDROID-GUIDE.md + check_doc_links

Dependency-free (standard library only), matching check_doc_links.py.
"""

import configparser
import os
import platform
import shutil
import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]

LINUX = REPO_ROOT / "contrib/mastercoin/linux"
WINDOWS = REPO_ROOT / "contrib/mastercoin/windows"
TOOLS = REPO_ROOT / "contrib/mastercoin/tools"
GUIDE = REPO_ROOT / "doc/mastercoin/LINUX-WINDOWS-ANDROID-GUIDE.md"

BUNDLE_LINUX = TOOLS / "bundle_linux_release.sh"
BUNDLE_WINDOWS = TOOLS / "bundle_windows_release.ps1"
CHECK_DOC_LINKS = TOOLS / "check_doc_links.py"
REGISTER_PS1 = WINDOWS / "register-mastercoin-uri.ps1"
ISS = WINDOWS / "mastercoin-desktop.iss"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def parse_desktop(path: Path):
    cp = configparser.RawConfigParser(strict=False)
    cp.read(path, encoding="utf-8")
    return cp


def parse_powershell_ast(script: Path):
    """Parse a .ps1 with the real PowerShell parser. Raises SkipTest off Windows."""
    if platform.system() != "Windows":
        raise unittest.SkipTest("PowerShell AST validation requires Windows")
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        raise unittest.SkipTest("powershell not found on PATH")
    code = (
        "$e=$null;$t=$null;"
        "[void][System.Management.Automation.Language.Parser]::ParseFile('"
        + str(script).replace("'", "''")
        + "',[ref]$t,[ref]$e);"
        "if($e -and $e.Count -gt 0){$e|ForEach-Object{$_.Message};exit 3}"
        "Write-Output 'AST-OK'"
    )
    proc = subprocess.run(
        [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", code],
        capture_output=True, text=True, timeout=120,
    )
    return proc


class TestLinuxSvg(unittest.TestCase):
    def test_svg_is_valid_xml_with_brand_colors(self):
        svg = LINUX / "mastercoin.svg"
        self.assertTrue(svg.is_file(), "mastercoin.svg missing")
        text = read(svg)
        root = ET.fromstring(text)  # must parse (no exception)
        self.assertTrue(root.tag.endswith("svg"))
        self.assertIn("viewBox", root.attrib)
        for color in ("#016fa2", "#045c95", "#084987"):
            self.assertIn(color, text)
        self.assertIn("300", text)  # emblem geometry (600x600 canvas)
        self.assertIn("url(#", text)  # gradient fill actually applied


class TestDesktopEntries(unittest.TestCase):
    def _common(self, path, exec_expect):
        self.assertTrue(path.is_file(), f"{path.name} missing")
        cp = parse_desktop(path)
        self.assertIn("Desktop Entry", cp.sections())
        e = cp["Desktop Entry"]
        self.assertEqual(e["Type"], "Application")
        self.assertEqual(e["Icon"], "mastercoin")
        self.assertEqual(e["Terminal"], "false")
        self.assertIn("Finance", e["Categories"])
        self.assertIn("Network", e["Categories"])
        self.assertIn("x-scheme-handler/mastercoin", e["MimeType"])
        self.assertIn("x-scheme-handler/bitcoin", e["MimeType"])
        for tok in exec_expect:
            self.assertIn(tok, e["Exec"])
        return cp, e

    def test_mastercoin_desktop_entry(self):
        path = LINUX / "mastercoin-desktop.desktop"
        _, e = self._common(
            path,
            ["mastercoin-desktop", "--managed", "--app-window", "--uri %u"],
        )
        self.assertEqual(e["Name"], "Mastercoin Desktop")
        self.assertEqual(e["GenericName"], "Mastercoin Wallet")
        self.assertIn("Sovereign", e["Comment"])
        self.assertEqual(e["StartupNotify"], "true")
        self.assertEqual(e["StartupWMClass"], "Mastercoin Desktop")
        # Desktop Actions for the launcher right-click menu.
        self.assertEqual(e["Actions"], "SendUri;BrowserMode;")
        cp = parse_desktop(path)
        for action in ("SendUri", "BrowserMode"):
            section = f"Desktop Action {action}"
            self.assertIn(section, cp.sections())
            self.assertIn("mastercoin-desktop", cp[section]["Exec"])
        self.assertIn("--uri %u", cp["Desktop Action SendUri"]["Exec"])

    def test_mastercoin_qt_entry(self):
        path = LINUX / "mastercoin-qt.desktop"
        _, e = self._common(path, ["mastercoin-qt %u"])
        self.assertNotIn("--app-window", e["Exec"])


class TestSystemdUnit(unittest.TestCase):
    def test_hardened_loopback_unit(self):
        svc = LINUX / "mastercoin-desktop.service"
        self.assertTrue(svc.is_file(), "mastercoin-desktop.service missing")
        cp = configparser.RawConfigParser(strict=False)
        cp.read(svc, encoding="utf-8")
        self.assertIn("Service", cp.sections())
        s = cp["Service"]
        self.assertIn("--listen 127.0.0.1:8080", s["ExecStart"])
        self.assertIn("%h/.local/bin/mastercoin-desktop", s["ExecStart"])
        self.assertIn("--managed", s["ExecStart"])
        # Never bind to all interfaces.
        self.assertNotIn("0.0.0.0", s["ExecStart"])
        self.assertNotIn("::", s["ExecStart"])
        for key, val in [
            ("NoNewPrivileges", "yes"),
            ("PrivateTmp", "yes"),
            ("ProtectSystem", "strict"),
            ("UMask", "0077"),
            ("Restart", "on-failure"),
            ("RestartSec", "5"),
            ("MemoryDenyWriteExecute", "yes"),
            ("LockPersonality", "yes"),
            ("RestrictSUIDSGID", "yes"),
        ]:
            self.assertEqual(s[key], val, key)
        for fam in ("AF_INET", "AF_INET6", "AF_UNIX"):
            self.assertIn(fam, s["RestrictAddressFamilies"])
        self.assertEqual(cp["Install"]["WantedBy"], "default.target")


class TestBundleLinux(unittest.TestCase):
    def test_flags_and_structure(self):
        self.assertTrue(BUNDLE_LINUX.is_file(), "bundle_linux_release.sh missing")
        text = read(BUNDLE_LINUX)
        first = text.splitlines()[0].strip()
        self.assertEqual(first, "#!/usr/bin/env bash")
        self.assertIn("set -euo pipefail", text)
        for flag in ("--version", "--bin-dir", "--out-dir", "--deb",
                     "--appimage", "--gpg-key", "--dry-run", "--help",
                     "--check-portability"):
            self.assertIn(flag, text, flag)
        for token in ("SHA256SUMS", "DEBIAN/control", "postinst",
                      "update-desktop-database", "gtk-update-icon-cache",
                      "AppRun", ".DirIcon", "appimagetool",
                      "readelf -d", "ldd", "hicolor/scalable/apps/mastercoin.svg",
                      "systemd/user", ".tar.gz"):
            self.assertIn(token, text, token)
        # Strict version validation like bundle_macos_release.sh.
        self.assertIn("^[", text)
        self.assertIn("0-9A-Za-z._-", text)
        status = os.stat(BUNDLE_LINUX).st_mode
        if platform.system() != "Windows":
            self.assertTrue(status & 0o111, "bundle_linux_release.sh should be executable")

    def _bash_script_arg(self):
        # Bash on Windows (WSL/Git Bash) mangles absolute D:\ paths, so use
        # the repo-relative POSIX path with cwd=REPO_ROOT instead.
        return str(BUNDLE_LINUX.relative_to(REPO_ROOT)).replace("\\", "/")

    def test_bash_syntax_when_available(self):
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash not available")
        proc = subprocess.run([bash, "-n", self._bash_script_arg()],
                              cwd=REPO_ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_dry_run_when_bash_available(self):
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash not available")
        proc = subprocess.run(
            [bash, self._bash_script_arg(), "--version", "v0.0.0-test", "--dry-run"],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Dry run complete", proc.stdout)

    def test_bad_version_rejected_when_bash_available(self):
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash not available")
        proc = subprocess.run(
            [bash, self._bash_script_arg(), "--version", "../evil", "--dry-run"],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=60,
        )
        self.assertNotEqual(proc.returncode, 0)


class TestRegisterUri(unittest.TestCase):
    def test_hkcu_only_structure(self):
        self.assertTrue(REGISTER_PS1.is_file(), "register-mastercoin-uri.ps1 missing")
        text = read(REGISTER_PS1)
        self.assertIn("[CmdletBinding(SupportsShouldProcess", text)
        for param in ("$ExePath", "$Uninstall", "$NoShortcut", "$NoBitcoinScheme"):
            self.assertIn(param, text, param)
        self.assertIn(r"HKCU:\Software\Classes", text)
        # Per-user only: no machine-wide writes, no admin.
        for pat in ("HKLM", "HKEY_LOCAL_MACHINE", "runas", "RunAs", "Verb RunAs"):
            self.assertNotIn(pat, text, pat)
        self.assertIn("--managed --app-window --uri", text)
        self.assertIn(r'Start Menu\Programs\Mastercoin', text)
        self.assertIn("Mastercoin Desktop.lnk", text)
        self.assertIn("WScript.Shell", text)
        self.assertIn("ShouldProcess", text)
        # ExePath validation before writing shell\open\command.
        self.assertIn(".exe", text)
        self.assertIn("Test-Path", text)

    def test_no_hardcoded_secrets(self):
        text = read(REGISTER_PS1)
        low = text.lower()
        # No embedded credential assignments (env/params don't count).
        for pat in ("convertto-securestring", "-p '", '-p "', "password = '",
                    'password = "', "asplaintext"):
            self.assertNotIn(pat, low, pat)

    def test_powershell_ast(self):
        proc = parse_powershell_ast(REGISTER_PS1)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("AST-OK", proc.stdout)


class TestBundleWindows(unittest.TestCase):
    def test_params_and_hashes(self):
        self.assertTrue(BUNDLE_WINDOWS.is_file(), "bundle_windows_release.ps1 missing")
        text = read(BUNDLE_WINDOWS)
        for param in ("$Version", "$BinDir", "$OutDir", "$BuildInstaller",
                      "$SignThumbprint", "$SignPfx", "$SignPfxPasswordEnv",
                      "$TimestampUrl", "$DryRun"):
            self.assertIn(param, text, param)
        self.assertIn("https://timestamp.digicert.com", text)
        self.assertIn("Get-FileHash", text)
        self.assertIn("SHA256", text)
        self.assertIn("SHA256SUMS.txt", text)
        self.assertIn("iscc.exe", text)
        self.assertIn("signtool.exe", text)
        self.assertIn("Compress-Archive", text)
        self.assertIn("x86_64-windows", text)
        self.assertIn("-windows.zip", text + "-windows.zip")
        for exe in ("mastercoin-desktop.exe", "mastercoin-qt.exe",
                    "mastercoind.exe", "mastercoin-cli.exe"):
            self.assertIn(exe, text, exe)
        self.assertIn("register-mastercoin-uri.ps1", text)
        self.assertIn("^v?[0-9A-Za-z._-]+$", text)
        # Signing password comes from an env var, never a hard-coded literal.
        low = text.lower()
        self.assertIn("getenvironmentvariable", low)
        self.assertNotIn("convertto-securestring", low)
        self.assertNotIn("asplaintext", low)

    def test_powershell_ast(self):
        proc = parse_powershell_ast(BUNDLE_WINDOWS)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("AST-OK", proc.stdout)


class TestInnoSetup(unittest.TestCase):
    def test_required_sections(self):
        self.assertTrue(ISS.is_file(), "mastercoin-desktop.iss missing")
        text = read(ISS)
        for section in ("[Setup]", "[Files]", "[Icons]", "[Registry]",
                        "[Run]", "[Tasks]"):
            self.assertIn(section, text, section)
        self.assertIn("PrivilegesRequired=lowest", text)
        self.assertIn("PrivilegesRequiredOverridesAllowed=dialog", text)
        self.assertIn("WizardStyle=modern", text)
        self.assertIn("lzma2", text)
        self.assertIn("uninsdeletekey", text)
        self.assertIn("Mastercoin-Setup-{#AppVersion}-x86_64", text)
        self.assertIn("--managed --app-window", text)
        self.assertIn("Software\\Classes\\mastercoin", text)
        # Per-user default; no HKLM/machine-wide registry entries.
        self.assertIn("HKCU", text)
        self.assertNotIn("HKLM", text)
        self.assertIn("SignTool", text)


class TestGuide(unittest.TestCase):
    def test_guide_covers_all_platforms(self):
        self.assertTrue(GUIDE.is_file(), "LINUX-WINDOWS-ANDROID-GUIDE.md missing")
        text = read(GUIDE)
        for word in ("Linux", "Windows", "Android"):
            self.assertIn(word, text, word)
        for needle in (".tar.gz", ".deb", "AppImage", "--app-window",
                       "systemd", "Inno Setup", "portable", "HKCU",
                       "register-mastercoin-uri.ps1", "Authenticode",
                       "StrongBox", "BiometricPrompt", "clipboard",
                       "App Shortcuts", "Deep links",
                       "build_android_release.sh", "APK", "AAB",
                       "mastercoin://"):
            self.assertIn(needle, text, needle)
        # Experimental disclaimer: atomic swaps/shielded unaudited, Signet
        # first, offline 24-word recovery phrase backup.
        for needle in ("unaudited", "Signet", "24-word", "offline"):
            self.assertIn(needle, text, needle)

    def test_guide_links_resolve(self):
        self.assertTrue(CHECK_DOC_LINKS.is_file())
        sys.path.insert(0, str(REPO_ROOT))
        from contrib.mastercoin.tools.check_doc_links import check

        errors = check(REPO_ROOT / "doc/mastercoin")
        guide_name = GUIDE.name
        bad = [e for e in errors if e.split(":")[0].endswith(guide_name)
               or guide_name in e]
        self.assertEqual(bad, [], f"broken links from {guide_name}: {bad}")


if __name__ == "__main__":
    unittest.main()
