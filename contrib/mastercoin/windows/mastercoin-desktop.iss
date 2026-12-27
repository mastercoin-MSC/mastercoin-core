; Mastercoin Desktop - Inno Setup 6 installer (per-user, zero Admin by default)
;
; Build:
;   iscc.exe /DAppVersion=24.1.0 /DSourceDir=C:\path\to\staged\bin /Odist windows\mastercoin-desktop.iss
; Produces Mastercoin-Setup-<version>-x86_64.exe.
;
; Authenticode signing (optional): define /SSignToolName=... and configure the
; [Setup] SignTool hook, or sign the produced installer afterwards with
; bundle_windows_release.ps1 -SignThumbprint / -SignPfx.

#ifndef AppVersion
  #define AppVersion "dev"
#endif
#ifndef SourceDir
  #define SourceDir "."
#endif

#define AppName "Mastercoin Desktop"
#define AppPublisher "Mastercoin Contributors"
#define AppUrl "https://github.com/mastercoin-MSC/mastercoin-core"
#define AppExeName "mastercoin-desktop.exe"

[Setup]
AppId={{8F3A2B1C-4D5E-4A6B-9C7D-1E2F3A4B5C6D}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppUrl}
AppSupportURL={#AppUrl}
AppUpdatesURL={#AppUrl}
VersionInfoVersion={#AppVersion}.0
DefaultDirName={localappdata}\Programs\Mastercoin
DefaultGroupName=Mastercoin
AllowNoIcons=yes
LicenseFile={#SourceDir}\COPYING
OutputBaseFilename=Mastercoin-Setup-{#AppVersion}-x86_64
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayName={#AppName} {#AppVersion}
SetupIconFile=
; Optional Authenticode signing hook - uncomment and configure when signing
; in CI/restricted release environments (iscc /SSignToolName=...):
;SignTool=SignToolName $f
CloseApplications=yes
RestartApplications=no
DisableDirPage=no
DisableProgramGroupPage=no
ShowLanguageDialog=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "registeruri"; Description: "Register mastercoin:// payment links for this user"; GroupDescription: "Windows integration:"; Flags: checkedonce

[Files]
Source: "{#SourceDir}\mastercoin-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\mastercoin-qt.exe"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#SourceDir}\mastercoind.exe"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#SourceDir}\mastercoin-cli.exe"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#SourceDir}\register-mastercoin-uri.ps1"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#SourceDir}\README.md"; DestDir: "{app}"; Flags: ignoreversion isreadme skipifsourcedoesntexist
Source: "{#SourceDir}\COPYING"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\SECURITY.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Parameters: "--managed --app-window"; Comment: "Sovereign, Private & Quantum-Safe Mastercoin Wallet"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Parameters: "--managed --app-window"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Classes\mastercoin"; ValueType: string; ValueName: ""; ValueData: "URL:Mastercoin Protocol"; Flags: uninsdeletekey; Tasks: registeruri
Root: HKCU; Subkey: "Software\Classes\mastercoin"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""; Flags: uninsdeletevalue; Tasks: registeruri
Root: HKCU; Subkey: "Software\Classes\mastercoin\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\{#AppExeName},0"; Flags: uninsdeletekey; Tasks: registeruri
Root: HKCU; Subkey: "Software\Classes\mastercoin\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExeName}"" --managed --app-window --uri ""%1"""; Flags: uninsdeletekey; Tasks: registeruri

[UninstallDelete]
Type: files; Name: "{app}\register-mastercoin-uri.ps1"

[Run]
Filename: "{app}\{#AppExeName}"; Parameters: "--managed --app-window"; Description: "Launch {#AppName}"; Flags: nowait postinstall skipifsilent
