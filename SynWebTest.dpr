program SynWebTest;

uses
  System.SysUtils,
  Vcl.Forms,
  Web.WebReq,
//  AutomationProtocol in '..\DelphiAutomation\AutomationProtocol.pas',
//  AutomationAgent in '..\DelphiAutomation\AutomationAgent.pas',
  SynHTTPWebBrokerBridge in 'SynHTTPWebBrokerBridge.pas',
  SynWebTestModule in 'SynWebTestModule.pas' {wmDemo: TWebModule},
  SynWebTestMain in 'SynWebTestMain.pas';

{$R *.res}

begin
  // /leaks: report leaks also outside the debugger (automated tests)
  ReportMemoryLeaksOnShutdown := (DebugHook <> 0) or FindCmdLineSwitch('leaks');
  if WebRequestHandler <> nil then
    WebRequestHandler.WebModuleClass := TwmDemo;
  Application.Initialize;
  Application.MainFormOnTaskbar := True;
  Application.CreateForm(TfrmSynWeb, frmSynWeb);
//  StartAutomationAgent; // active only with /automation
  Application.Run;
//  StopAutomationAgent;
end.
