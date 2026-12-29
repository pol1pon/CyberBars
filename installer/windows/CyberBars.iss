; CyberBars Windows Installer (Inno Setup 6)
#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\..\publish\win-x64"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\publish\installers"
#endif
#ifndef RuntimeId
  #define RuntimeId "win-x64"
#endif

[Setup]
AppId={{8F9C3B14-6E2A-4D5F-9A81-2C7E5F4B109A}
AppName=CyberBars
AppVersion={#AppVersion}
AppVerName=CyberBars {#AppVersion}
AppPublisher=CyberBars
AppSupportURL=https://github.com/
DefaultDirName={autopf}\CyberBars
DefaultGroupName=CyberBars
AllowNoIcons=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename=CyberBars-Setup-{#AppVersion}-{#RuntimeId}
SetupIconFile=..\..\assets\cyberbars.ico
UninstallDisplayIcon={app}\CyberBars.exe
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
russian.LaunchApp=Запустить CyberBars после установки
english.LaunchApp=Launch CyberBars after installation
russian.AutoStartTask=Запускать CyberBars автоматически при входе в Windows
english.AutoStartTask=Start CyberBars automatically when Windows starts

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "autostart"; Description: "{cm:AutoStartTask}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\CyberBars"; Filename: "{app}\CyberBars.exe"; IconFilename: "{app}\CyberBars.exe"
Name: "{autodesktop}\CyberBars"; Filename: "{app}\CyberBars.exe"; IconFilename: "{app}\CyberBars.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "CyberBars"; ValueData: """{app}\CyberBars.exe"""; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\CyberBars.exe"; Description: "{cm:LaunchApp}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -NonInteractive -WindowStyle Hidden -Command ""Get-NetFirewallRule -DisplayName 'CyberBars_Block_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue"""; Flags: runhidden; RunOnceId: "ClearCyberBarsFirewall"

[UninstallDelete]
Type: files; Name: "{app}\sing-box-active.json"
Type: files; Name: "{app}\xray-active.json"
