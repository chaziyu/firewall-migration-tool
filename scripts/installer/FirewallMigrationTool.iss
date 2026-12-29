; Inno Setup script for Firewall Migration Tool
; Builds a per-user (or optional all-users) Windows installer from the PyInstaller --onedir output.

#ifndef AppVersion
  #error AppVersion must be supplied by the desktop build
#endif
#ifndef StageDir
  #define StageDir "..\..\installer\dist\FirewallMigrationTool"
#endif
#ifndef OutputDirPath
  #define OutputDirPath "..\..\installer"
#endif
#ifndef AcceptanceBuild
  #define AcceptanceBuild "0"
#endif
#ifndef AppId
#if Str(AcceptanceBuild) == "1"
  #define AppId "{{2D73103D-8AB9-4D7A-95E4-2FE3C069A8F1}"
#else
  #define AppId "{{8F6A2E54-9C1D-4E7A-B3C2-5A4D7E9F1B02}"
#endif
#endif
#ifndef AppDisplayName
#if Str(AcceptanceBuild) == "1"
  #define AppDisplayName "Firewall Migration Tool Acceptance"
#else
  #define AppDisplayName "Firewall Migration Tool"
#endif
#endif

#if Str(AcceptanceBuild) == "1"
  #define AppInstallDir "{localappdata}\Programs\Firewall Migration Tool Acceptance"
#else
  #define AppInstallDir "{autopf}\" + AppDisplayName
#endif

#define AppName AppDisplayName
#define AppPublisher "Firewall Migration Tool"
#define AppExeName "FirewallMigrationTool.exe"
#if Str(AcceptanceBuild) == "1"
  #define ShutdownWindowClass "FirewallMigrationToolAcceptanceMainWindow"
#else
  #define ShutdownWindowClass "FirewallMigrationToolMainWindow"
#endif

[Setup]
; Stable GUID so newer installers upgrade the existing installation in-place.
AppId={#AppId}
AppName={#AppName}
AppVersion={#AppVersion}
VersionInfoVersion={#AppVersion}.0
VersionInfoProductVersion={#AppVersion}.0
VersionInfoTextVersion={#AppVersion}
VersionInfoProductTextVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={#AppInstallDir}
DefaultGroupName={#AppName}
AllowNoIcons=yes
DisableProgramGroupPage=yes
; Allow standard users to install to %LocalAppData%\Programs without admin rights,
; while still offering an "All users" choice when elevated.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
CloseApplications=yes
; Include installed native modules and libraries as a final Restart Manager safety net.
CloseApplicationsFilter=*.exe,*.dll,*.pyd
RestartApplications=no
OutputDir={#OutputDirPath}
#if Str(AcceptanceBuild) == "1"
OutputBaseFilename=FirewallMigrationTool-Acceptance-Setup-{#AppVersion}
#else
OutputBaseFilename=FirewallMigrationTool-Setup-{#AppVersion}
#endif
SetupIconFile=..\..\scripts\assets\app.ico
UninstallDisplayIcon={app}\{#AppExeName}
Compression=lzma2/fast
SolidCompression=no
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
#if Str(AcceptanceBuild) != "1"
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
#endif

[InstallDelete]
; Remove stale bundle directories before installing an updated version.
Type: filesandordirs; Name: "{app}\_internal"
Type: filesandordirs; Name: "{app}\backend"
Type: filesandordirs; Name: "{app}\frontend_dist"

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
#if Str(AcceptanceBuild) != "1"
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExeName}"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon
#endif

[Run]
#if Str(AcceptanceBuild) != "1"
Filename: "{app}\{#AppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(AppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
#endif

[Code]
const
  WebView2ClientGuid = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';
  ProcessQueryAndWait = $00101000;
  ProcessTerminateAccess = $00000001;
  WaitSignaled = 0;
  WaitTimedOut = 258;
  QueryEndSessionMessage = $0011;
  EndSessionMessage = $0016;
  EndSessionCloseApp = 1;

function OpenInstallerProcess(Access: Cardinal; Inherit: Integer; Pid: Cardinal): Cardinal;
  external 'OpenProcess@kernel32.dll stdcall';
function CloseInstallerHandle(Handle: Cardinal): Integer;
  external 'CloseHandle@kernel32.dll stdcall';
function WaitInstallerProcess(Handle: Cardinal; Milliseconds: Cardinal): Cardinal;
  external 'WaitForSingleObject@kernel32.dll stdcall';
function TerminateInstallerProcess(Handle: Cardinal; ExitCode: Cardinal): Integer;
  external 'TerminateProcess@kernel32.dll stdcall';
function QueryInstallerProcessImage(Handle: Cardinal; Flags: Cardinal;
  Buffer: String; var BufferLength: Cardinal): Integer;
  external 'QueryFullProcessImageNameW@kernel32.dll stdcall';
function InstallerWindowPid(Window: HWND; var Pid: Cardinal): Cardinal;
  external 'GetWindowThreadProcessId@user32.dll stdcall';
function QueryInstallerWindow(Window: HWND; Msg: Cardinal; WParam: Cardinal;
  LParam: Integer; Flags, Timeout: Cardinal; var Reply: Cardinal): Integer;
  external 'SendMessageTimeoutW@user32.dll stdcall';
function PostInstallerWindow(Window: HWND; Msg: Cardinal; WParam: Cardinal;
  LParam: Integer): Integer;
  external 'PostMessageW@user32.dll stdcall';

function HasValidWebView2Version(const RootKey: Integer; const SubKeyName: String): Boolean;
var
  Version: String;
begin
  Result := RegQueryStringValue(RootKey, SubKeyName, 'pv', Version) and
            (Version <> '') and
            (Version <> '0.0.0.0');
end;

function IsWebView2Installed(): Boolean;
begin
  Result :=
    HasValidWebView2Version(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\' + WebView2ClientGuid) or
    HasValidWebView2Version(HKLM, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\' + WebView2ClientGuid) or
    HasValidWebView2Version(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\' + WebView2ClientGuid);
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
  if (not IsWebView2Installed()) and (not WizardSilent()) then
  begin
    Result := MsgBox(
      'Microsoft Edge WebView2 Runtime was not detected on this system.' + #13#10 + #13#10 +
      'Firewall Migration Tool requires WebView2 Runtime to run. Do you want to continue the installation anyway?',
      mbConfirmation, MB_YESNO
    ) = IDYES;
  end;
end;

function InstallerProcessImage(Handle: Cardinal): String;
var
  Buffer: String;
  Size: Cardinal;
begin
  Size := 32768;
  SetLength(Buffer, Size);
  Result := '';
  if QueryInstallerProcessImage(Handle, 0, Buffer, Size) <> 0 then
  begin
    SetLength(Buffer, Size);
    Result := Buffer;
  end;
end;

procedure RequestInstalledLauncherExit(Pid: Cardinal);
var
  Window: HWND;
  OwnerPid: Cardinal;
  Reply: Cardinal;
begin
  Window := FindWindowByClassName('{#ShutdownWindowClass}');
  OwnerPid := 0;
  if Window = 0 then
    Exit;
  if InstallerWindowPid(Window, OwnerPid) = 0 then
    Exit;
  if OwnerPid <> Pid then
    Exit;
  Reply := 0;
  if (QueryInstallerWindow(Window, QueryEndSessionMessage, 0,
      EndSessionCloseApp, 2, 1000, Reply) <> 0) and (Reply <> 0) then
  begin
    if PostInstallerWindow(Window, EndSessionMessage, 1, EndSessionCloseApp) <> 0 then
      Log('FMT shutdown: sent installation end-session request to verified launcher.');
  end;
end;

function StopInstalledProcess(Handle: Cardinal; Pid: Cardinal;
  const ExpectedPath: String; IsLauncher: Boolean): Boolean;
var
  WaitResult: Cardinal;
begin
  Result := False;
  if WaitInstallerProcess(Handle, 0) = WaitSignaled then
  begin
    Result := True;
    Exit;
  end;
  if IsLauncher then
  begin
    RequestInstalledLauncherExit(Pid);
    WaitResult := WaitInstallerProcess(Handle, 25000);
  end
  else
    WaitResult := WaitInstallerProcess(Handle, 5000);
  if WaitResult = WaitSignaled then
  begin
    Log('FMT shutdown: process exited gracefully: ' + ExpectedPath);
    Result := True;
    Exit;
  end;
  if WaitResult <> WaitTimedOut then
    Exit;
  { Recheck the path on the same process handle, never terminate by image name or PID alone. }
  if CompareText(InstallerProcessImage(Handle), ExpectedPath) <> 0 then
    Exit;
  Log('FMT shutdown: graceful timeout; terminating verified process: ' + ExpectedPath);
  if TerminateInstallerProcess(Handle, 1067) = 0 then
  begin
    Result := WaitInstallerProcess(Handle, 0) = WaitSignaled;
    Exit;
  end;
  Result := WaitInstallerProcess(Handle, 5000) = WaitSignaled;
end;

function CloseInstalledProcesses(const ExpectedPath: String; IsLauncher: Boolean;
  var Approved: Boolean; VerifyOnly: Boolean): String;
var
  Locator, Service, Processes, Process: Variant;
  I, Count: Integer;
  Pid: Cardinal;
  Handle: Cardinal;
  Image, ReportedPath, FileName: String;
begin
  Result := '';
  FileName := ExtractFileName(ExpectedPath);
  Locator := CreateOleObject('WbemScripting.SWbemLocator');
  Service := Locator.ConnectServer('.', 'root\CIMV2');
  Processes := Service.ExecQuery('SELECT ProcessId, ExecutablePath FROM Win32_Process WHERE Name="' + FileName + '"');
  Count := Processes.Count;
  for I := 0 to Count - 1 do
  begin
    Process := Processes.ItemIndex(I);
    Pid := Process.ProcessId;
    ReportedPath := '';
    if not VarIsNull(Process.ExecutablePath) and not VarIsClear(Process.ExecutablePath) then
      ReportedPath := Process.ExecutablePath;
    if (ReportedPath <> '') and (CompareText(ReportedPath, ExpectedPath) <> 0) then
      Continue;
    Handle := OpenInstallerProcess(ProcessQueryAndWait or ProcessTerminateAccess, 0, Pid);
    if Handle = 0 then
    begin
      if DLLGetLastError = 87 then
        Continue;
      { Access may have been denied or the process may have exited. Do not
        terminate an unverified process. Let Restart Manager check unknown paths. }
      if CompareText(ReportedPath, ExpectedPath) = 0 then
      begin
        Result := 'Setup could not access the running Firewall Migration Tool process. Quit it from the system tray or rerun Setup with matching privileges.';
        Exit;
      end;
      Continue;
    end;
    try
      if WaitInstallerProcess(Handle, 0) = WaitSignaled then
        Continue;
      Image := InstallerProcessImage(Handle);
      if CompareText(Image, ExpectedPath) <> 0 then
      begin
        if (Image = '') and (CompareText(ReportedPath, ExpectedPath) = 0) then
        begin
          Result := 'Setup could not verify the running application process. Quit it before installing.';
          Exit;
        end;
        Continue;
      end;
      if VerifyOnly then
      begin
        Result := 'Firewall Migration Tool is still running. Quit it from the system tray before retrying Setup.';
        Exit;
      end;
      if not Approved then
      begin
        if not WizardSilent() then
        begin
          if MsgBox('Firewall Migration Tool is running. Setup needs to close it before replacing files.' + #13#10 + #13#10 +
            'Any unfinished operation and the current workspace may be lost. Continue?',
            mbConfirmation, MB_YESNO or MB_DEFBUTTON2) <> IDYES then
          begin
            Result := 'Close Firewall Migration Tool before continuing installation.';
            Exit;
          end;
        end;
        Approved := True;
      end;
      if not StopInstalledProcess(Handle, Pid, ExpectedPath, IsLauncher) then
      begin
        Result := 'Setup could not stop Firewall Migration Tool. Quit it before retrying installation.';
        Exit;
      end;
    finally
      CloseInstallerHandle(Handle);
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  LauncherPath, BackendPath: String;
  Approved, VerifyOnly: Boolean;
  I: Integer;
begin
  Result := '';
  LauncherPath := ExpandConstant('{app}\{#AppExeName}');
  BackendPath := ExpandConstant('{app}\backend\fwmigrate-server.exe');
  if not FileExists(LauncherPath) and not FileExists(BackendPath) then
    Exit;
  Approved := False;
  VerifyOnly := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), '/NOCLOSEAPPLICATIONS') = 0 then
      VerifyOnly := True;
  try
    Log('FMT shutdown: checking selected installation before replacing files.');
    Result := CloseInstalledProcesses(LauncherPath, True, Approved, VerifyOnly);
    if Result = '' then
      Result := CloseInstalledProcesses(BackendPath, False, Approved, VerifyOnly);
    { Re-enumerate after stopping both processes; do not proceed if either
      has relaunched. Restart Manager remains enabled for other file locks. }
    if Result = '' then
      Result := CloseInstalledProcesses(LauncherPath, True, Approved, True);
    if Result = '' then
      Result := CloseInstalledProcesses(BackendPath, False, Approved, True);
    if Result = '' then
      Log('FMT shutdown: selected installation process check complete.');
  except
    Log('FMT shutdown: process inspection failed: ' + GetExceptionMessage);
    Result := 'Setup could not verify that Firewall Migration Tool has stopped. Quit the application and retry.';
  end;
end;
