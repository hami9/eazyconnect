[Setup]
AppId={{7E8E6E42-9A55-4B1C-8A0A-E42C12000210}
AppName=EazyConnect
AppVersion=0.4.0
AppPublisher=EazyConnect Contributors
AppPublisherURL=https://github.com/hami9/eazyconnect
DefaultDirName={localappdata}\Programs\EazyConnect
DefaultGroupName=EazyConnect
DisableDirPage=no
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0
VersionInfoVersion=0.4.0
OutputDir=..\installer_out
OutputBaseFilename=EazyConnect-Setup-v0.4.0-windows-x86_64
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern dark
SetupIconFile=eazyconnect.ico
UninstallDisplayIcon={app}\eazyconnect-ui.exe

[Types]
Name: "client"; Description: "Client (other PCs and laptops)"
Name: "server"; Description: "Master (one management PC)"

[Components]
Name: "ui"; Description: "Desktop app and network console"; Types: client server; Flags: fixed
Name: "cli"; Description: "Command-line client"; Types: client; Flags: fixed
Name: "server"; Description: "Master server and updater"; Types: server; Flags: fixed

[Files]
Source: "..\target\release\eazyconnect-ui.exe"; DestDir: "{app}"; Components: ui; Flags: ignoreversion
Source: "..\target\release\eazyconnect-client.exe"; DestDir: "{app}"; Components: cli; Flags: ignoreversion
Source: "..\target\release\eazyconnect-server.exe"; DestDir: "{app}"; Components: server; Flags: ignoreversion
Source: "update-master.ps1"; DestDir: "{app}"; Components: server; Flags: ignoreversion
Source: "start-master.cmd"; DestDir: "{app}"; Components: server; Flags: ignoreversion
Source: "eazyconnect.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "master-setup.txt"; DestDir: "{app}"; Components: server; Flags: ignoreversion

[Icons]
Name: "{group}\EazyConnect"; Filename: "{app}\eazyconnect-ui.exe"; WorkingDir: "{app}"; Components: ui
Name: "{group}\Start EazyConnect Master"; Filename: "{app}\start-master.cmd"; WorkingDir: "{app}"; IconFilename: "{app}\eazyconnect.ico"; Components: server
Name: "{group}\Master Setup Guide"; Filename: "{app}\master-setup.txt"; Components: server
Name: "{autodesktop}\EazyConnect"; Filename: "{app}\eazyconnect-ui.exe"; WorkingDir: "{app}"; Components: ui; Tasks: desktopicon
Name: "{autodesktop}\Start EazyConnect Master"; Filename: "{app}\start-master.cmd"; WorkingDir: "{app}"; IconFilename: "{app}\eazyconnect.ico"; Components: server; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create desktop shortcuts"; GroupDescription: "Shortcuts:"

[Run]
Filename: "{app}\eazyconnect-ui.exe"; Description: "Open EazyConnect"; Flags: nowait postinstall skipifsilent; Components: not server
Filename: "{app}\start-master.cmd"; Description: "Start the local master"; WorkingDir: "{app}"; Flags: shellexec nowait postinstall skipifsilent; Components: server

[Code]
const
  RuntimeKey = 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64';
  RuntimeUrl = 'https://aka.ms/vs/18/release/14.51.36247/VC_redist.x64.exe';
  RuntimeDigest = '843068991daaa1f73ad9f6239bce4d0f6a07a51f18c37ea2a867e9beca71295c';
  RuntimeFile = 'vc_redist.x64.exe';

var
  RuntimeDownload: TDownloadWizardPage;

function RuntimePresent: Boolean;
var
  Installed: Cardinal;
  InstalledVersion: Int64;
begin
  Result :=
    RegQueryDWordValue(HKLM64, RuntimeKey, 'Installed', Installed) and
    (Installed = 1) and
    GetPackedVersion(ExpandConstant('{sys}\vcruntime140.dll'), InstalledVersion) and
    (ComparePackedVersion(InstalledVersion, PackVersionComponents(14, 44, 35207, 0)) >= 0);
end;

procedure InitializeWizard;
begin
  RuntimeDownload := CreateDownloadPage('Microsoft Visual C++ Runtime',
    'Downloading a required Windows runtime from Microsoft.', nil);
  RuntimeDownload.ShowBaseNameInsteadOfUrl := True;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  RuntimePath: String;
  ExitCode: Integer;
begin
  Result := '';
  if not WizardIsComponentSelected('server') and
    FileExists(ExpandConstant('{app}\eazyconnect-server.exe')) then
  begin
    Result := 'A master is already installed in this folder. Choose another folder or uninstall the master before changing roles.';
    exit;
  end;
  if RuntimePresent then
  begin
    Log('The Microsoft Visual C++ x64 runtime is already installed.');
    exit;
  end;

  RuntimeDownload.Clear;
  RuntimeDownload.Add(RuntimeUrl, RuntimeFile, RuntimeDigest);
  RuntimeDownload.Show;
  try
    try
      RuntimeDownload.Download;
    except
      Result := 'Could not download and verify the Microsoft Visual C++ runtime. ' +
        GetExceptionMessage;
      exit;
    end;
  finally
    RuntimeDownload.Hide;
  end;

  RuntimePath := ExpandConstant('{tmp}\') + RuntimeFile;
  if not ShellExec('runas', RuntimePath, '/install /passive /norestart',
    ExpandConstant('{tmp}'), SW_SHOWNORMAL, ewWaitUntilTerminated, ExitCode) then
    Result := 'Could not start the Microsoft Visual C++ runtime installer. ' +
      SysErrorMessage(ExitCode)
  else if (ExitCode = 3010) or (ExitCode = 1641) then
  begin
    NeedsRestart := True;
    Result := 'Restart Windows to finish installing the runtime, then run EazyConnect Setup again.';
  end
  else if not RuntimePresent then
    Result := 'Microsoft Visual C++ runtime installation did not finish. Exit code: ' +
      IntToStr(ExitCode);
end;
