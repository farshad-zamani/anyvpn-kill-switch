; Setup program of AnyVPN Kill Switch. Built by:  .\build.ps1 -Installer
; Running a newer setup over an installed copy updates it and keeps the settings.

#define AppName "AnyVPN Kill Switch"
#define AppExe "AnyVPNKillSwitch.exe"
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SourceExe
  #define SourceExe "..\dist\AnyVPNKillSwitch.exe"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif

[Setup]
; Never change the AppId: it is how a newer setup finds the installed copy.
; The program reads the same key (cmd/anyvpn/setup_windows.go).
AppId={{B6A1E5C4-3C7B-4E2A-9B64-5F0D2A1C8E73}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName}
UninstallDisplayName={#AppName}
UninstallDisplayIcon={app}\{#AppExe}
AppPublisher=CloudTart
AppPublisherURL=https://cloudtart.com
AppSupportURL=https://github.com/farshad-zamani/anyvpn-kill-switch/issues
AppUpdatesURL=https://github.com/farshad-zamani/anyvpn-kill-switch/releases/latest
VersionInfoVersion={#AppVersion}.0
VersionInfoCompany=CloudTart
VersionInfoDescription={#AppName} Setup
VersionInfoProductName={#AppName}
; Only Administrators can change Program Files. The program runs with
; Administrator rights and may start with Windows, so it belongs there.
DefaultDirName={autopf}\{#AppName}
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
LicenseFile=..\LICENSE
OutputDir={#OutputDir}
OutputBaseFilename=AnyVPNKillSwitch-Setup
SetupIconFile=..\cmd\anyvpn\app.ico
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; the running copy is stopped in PrepareToInstall, keeping the Internet closed
CloseApplications=no
SetupMutex=AnyVPNKillSwitchSetup

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "{#AppExe}"; Flags: ignoreversion
; the new program also stops the old one before it is replaced
Source: "{#SourceExe}"; DestName: "avks-setup-helper.exe"; Flags: dontcopy
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
; the program's record of what it changed for protected sites
Root: HKLM64; Subkey: "SOFTWARE\AnyVPN Kill Switch"; Flags: dontcreatekey uninsdeletekeyifempty

[Run]
Filename: "{app}\{#AppExe}"; Description: "Open {#AppName}"; Flags: nowait postinstall skipifsilent runascurrentuser

[UninstallRun]
; removes every firewall filter, also those of protected programs, and the startup task
Filename: "{app}\{#AppExe}"; Parameters: "uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveAll"

[UninstallDelete]
Type: files; Name: "{app}\anyvpn.log"
Type: files; Name: "{app}\anyvpn.log.old"
Type: files; Name: "{app}\anyvpn-crash.log"
Type: files; Name: "{app}\{#AppExe}.old"
Type: files; Name: "{app}\update-*.tmp"
Type: files; Name: "{app}\startup-task.tmp"
Type: files; Name: "{app}\anyvpn-adapters.json"
Type: files; Name: "{app}\anyvpn-adapter-choices.json"

[Code]
const
  StateOn = 10; { setup-query: protection is on }

var
  PreviousState: Integer;

function RunHelper(const Params: String): Integer;
var
  Code: Integer;
begin
  ExtractTemporaryFile('avks-setup-helper.exe');
  if Exec(ExpandConstant('{tmp}\avks-setup-helper.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Result := Code
  else
    Result := 0;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (CurPageID = wpReady) and (RunHelper('setup-query') = StateOn) then
    Result := SuppressibleMsgBox('AnyVPN Kill Switch is protecting right now.' + #13#10#13#10 +
      'It is stopped during the installation and the Internet stays blocked until the new version ' +
      'has verified your address. If it asks, press "Approve address".' + #13#10#13#10 + 'Continue?',
      mbConfirmation, MB_YESNO, IDYES) = IDYES;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  PreviousState := RunHelper('setup-stop "' + ExpandConstant('{app}') + '"');
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Code: Integer;
begin
  if CurStep = ssPostInstall then
    Exec(ExpandConstant('{app}\{#AppExe}'), 'setup-finish ' + IntToStr(PreviousState), '', SW_HIDE,
      ewWaitUntilTerminated, Code);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep <> usPostUninstall then
    exit;
  if FileExists(ExpandConstant('{app}\anyvpn.ini')) and
     (SuppressibleMsgBox('Also remove your settings and the list of accepted addresses?',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES) then
  begin
    DeleteFile(ExpandConstant('{app}\anyvpn.ini'));
    DeleteFile(ExpandConstant('{app}\anyvpn-history.json'));
    DeleteFile(ExpandConstant('{app}\anyvpn-state.json'));
    RemoveDir(ExpandConstant('{app}'));
  end;
end;
