; DiskLight Inno Setup 6 script (per-user install, no admin password required)
; Build with: iscc installer\DiskLight.iss

#define MyAppName      "DiskLight"
#define MyAppVersion   "0.1-beta"
#define MyAppPublisher "Cobalt-40"
#define MyAppURL       "https://github.com/Cobalt-40/DiskLight"
#define MyAppSupport   "https://github.com/Cobalt-40/DiskLight/issues"
#define MyAppExeName   "DiskLight.exe"

[Setup]
AppId={{8D6E41D4-8E7B-4F4A-9B3C-3C7E5A1F0B40}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppSupport}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=DiskLight-v0.1-beta-win64-setup
SetupIconFile=..\res\DiskLight.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Current-user install only (no scary UAC prompt required to install)
PrivilegesRequired=lowest

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\build\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Comment: "Safe, offline, reversible disk cleaner for Windows"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

; Intentionally does NOT delete %LOCALAPPDATA%\DiskLight\Quarantine on uninstall
; so users never lose restorable files accidentally.
