unit SynWebTestMain;

(* SynWebTest: WebBroker server (Synapse bridge or Indy bridge, HTTP or HTTPS) and HTTP client /
   load tester in one VCL application. Driven manually or by the automation agent (/automation).

   Client scenarios
     functional  - sequential checks of all endpoints, raw-socket tests (chunked, Expect 100-continue,
                   bad request, oversized header, too large body) and a parallel burst
     hello, json, echo, upload, big, sleep, mix - load test: Threads x Requests

   Results: memLog, SynWebTest.log (next to the exe), SynWebTest.csv (one line per load run),
   lblResult.Caption = 'DONE ...' when a run has finished (use WAITPROP). *)

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.Math, System.Diagnostics, System.SyncObjs,
  System.StrUtils, System.Generics.Collections,
  Winapi.MMSystem, Vcl.Forms, Vcl.Controls, Vcl.StdCtrls, Vcl.ExtCtrls,
  Web.WebReq,
  IdContext, IdCustomHTTPServer, IdHTTPWebBrokerBridge, IdGlobal, TaurusTLS,
  blcksock, httpsend, ssl_openssl3,
  SynHTTPWebBrokerBridge;

type
  TLoadParams = record
    Host: string;
    Port: Integer;
    SSL: Boolean;
    Scenario: string;
    Threads: Integer;
    Requests: Integer;
    Size: Integer;
    SleepMs: Integer;
    MaxBodyMB: Integer;
    function BaseURL: string;
  end;

  TLoadStats = class
  public
    Times: TList<Double>;
    Ok: Integer;
    Err: Integer;
    BytesIn: Int64;
    Errors: TDictionary<string, Integer>;
    constructor Create;
    destructor Destroy; override;
    procedure AddError(const AKind: string);
    procedure Merge(AOther: TLoadStats);
  end;

  // Synapse HTTP client wrapper
  TDemoClient = class
  private
    FHTTP: THTTPSend;
    FBase: string;
  public
    Status: Integer;
    Body: TBytes;
    Err: string;
    constructor Create(const ABase: string);
    destructor Destroy; override;
    function Req(const AMethod, APath: string; const ABody: TBytes = nil; const AContentType: string = '';
      const AExtraHeaders: string = ''): Boolean;
    function Hdr(const AName: string): string;
    function BodyText: string;
  end;

  TClientRunner = class(TThread)
  private
    FP: TLoadParams;
    FPass, FFail, FInfo: Integer;
    FEngine: string;
    procedure Check(const AName: string; ACondition: Boolean; const ADetail: string = '');
    procedure Info(const AName, ADetail: string);
    function RawRequest(const AHead: AnsiString; const ABody: AnsiString; AWaitContinue: Boolean;
      out AResp: AnsiString; out AContinueSeen: Boolean; ATimeout: Integer = 5000): Boolean;
    procedure RunFunctional;
    procedure RunLoad;
    procedure RunUploads;
    procedure RunDos;
    procedure Probe(const AName: string; AThreads, ARequests: Integer; out AOk, AErr: Integer; out AMaxMs: Double);
    function RawSlow(const AHead, ABody: AnsiString; APieces, APauseMs: Integer; out AResp: AnsiString): Boolean;
  protected
    procedure Execute; override;
  public
    constructor Create(const AParams: TLoadParams);
  end;

  TLoadWorker = class(TThread)
  private
    FP: TLoadParams;
    FIndex: Integer;
    FStats: TLoadStats;
    FPayload: TBytes;
    FPattern: TBytes;
    FMultipart: TBytes;
    FMultipartType: string;
    FUploadExpect: string;
    function DoOne(const AKind: string; C: TDemoClient; out AErr: string): Boolean;
  protected
    procedure Execute; override;
  public
    constructor Create(const AParams: TLoadParams; AIndex: Integer);
    destructor Destroy; override;
    property Stats: TLoadStats read FStats;
  end;

  TfrmSynWeb = class(TForm)
  private
    gbServer: TGroupBox;
    cbEngine: TComboBox;
    edtSrvPort: TEdit;
    chkSrvSSL: TCheckBox;
    edtCert: TEdit;
    edtKey: TEdit;
    edtKeyPwd: TEdit;
    edtPool: TEdit;
    edtQueue: TEdit;
    edtMaxBody: TEdit;
    chkLogRequests: TCheckBox;
    btnSrvStart: TButton;
    lblSrvState: TLabel;
    lblSrvStats: TLabel;
    gbClient: TGroupBox;
    edtHost: TEdit;
    edtCliPort: TEdit;
    chkCliSSL: TCheckBox;
    cbScenario: TComboBox;
    edtThreads: TEdit;
    edtRequests: TEdit;
    edtSize: TEdit;
    edtSleep: TEdit;
    btnRun: TButton;
    btnStop: TButton;
    btnClear: TButton;
    btnExit: TButton;
    lblResult: TLabel;
    chkTimerRes: TCheckBox;
    FTimerRes: Boolean;
    memLog: TMemo;
    tmrStats: TTimer;
    FSyn: TSynHTTPWebBrokerBridge;
    FIndy: TIdHTTPWebBrokerBridge;
    FEngineRunning: string;
    function AddLabel(AParent: TWinControl; X, Y: Integer; const AName, ACaption: string): TLabel;
    function AddEdit(AParent: TWinControl; X, Y, W: Integer; const AName, AText: string): TEdit;
    function AddCheck(AParent: TWinControl; X, Y, W: Integer; const AName, ACaption: string): TCheckBox;
    function AddCombo(AParent: TWinControl; X, Y, W: Integer; const AName: string; const AItems: array of string): TComboBox;
    function AddButton(AParent: TWinControl; X, Y, W: Integer; const AName, ACaption: string; AOnClick: TNotifyEvent): TButton;
    procedure BuildUi;
    function ExeDir: string;
    procedure StartServer;
    procedure StopServer;
    procedure btnSrvStartClick(Sender: TObject);
    procedure btnRunClick(Sender: TObject);
    procedure btnStopClick(Sender: TObject);
    procedure btnClearClick(Sender: TObject);
    procedure btnExitClick(Sender: TObject);
    procedure tmrStatsTimer(Sender: TObject);
    procedure FormCloseHandler(Sender: TObject; var Action: TCloseAction);
    // Synapse bridge events (worker threads)
    procedure SynLog(Sender: TObject; const AMsg: string);
    procedure SynRequestDone(Sender: TObject; const AInfo: TSynHTTPRequestInfo);
    // Indy events
    procedure IndyConnect(AContext: TIdContext);
    procedure IndyQuerySSLPort(APort: TIdPort; var VUseSSL: Boolean);
    procedure IndyGetPassword(ASender: TObject; var VPassword: string; const AIsWrite: Boolean; var VOk: Boolean);
  public
    constructor Create(AOwner: TComponent); override;
  end;

var
  frmSynWeb: TfrmSynWeb;

procedure Log(const S: string);

implementation

uses
  Winapi.PsAPI, SynWebTestModule;

var
  GStopLoad: Boolean = False;
  GRunning: Integer = 0;
  GLogRequests: Boolean = False;
  GKeyPassword: string = '';

const
  cCRLF = #13#10;
  cKinds: array[0..4] of string = ('hello', 'json', 'echo', 'big', 'upload');

procedure AppendTextFile(const AFileName, ALine: string);
var
  F: TextFile;
begin
  try
    AssignFile(F, AFileName, CP_UTF8);
    if FileExists(AFileName) then
      Append(F)
    else
      Rewrite(F);
    try
      Writeln(F, ALine);
    finally
      CloseFile(F);
    end;
  except
    // logging must never break the test
  end;
end;

procedure Log(const S: string);
var
  Line: string;
begin
  Line := FormatDateTime('hh:nn:ss.zzz ', Now) + S;
  TThread.Queue(nil,
    procedure
    begin
      if Assigned(frmSynWeb) then
        frmSynWeb.memLog.Lines.Add(Line);
      AppendTextFile(ChangeFileExt(ParamStr(0), '.log'), Line);
    end);
end;

function BuildMultipart(const ANote: string; const AFile: TBytes; out AContentType: string): TBytes;
var
  B, S1, S2: string;
begin
  B := '----SynWebTest' + IntToHex(GetTickCount64 and $FFFFFFFF, 8);
  AContentType := 'multipart/form-data; boundary=' + B;
  S1 := '--' + B + cCRLF + 'Content-Disposition: form-data; name="note"' + cCRLF + cCRLF + ANote + cCRLF +
    '--' + B + cCRLF + 'Content-Disposition: form-data; name="file"; filename="data.bin"' + cCRLF +
    'Content-Type: application/octet-stream' + cCRLF + cCRLF;
  S2 := cCRLF + '--' + B + '--' + cCRLF;
  Result := TEncoding.UTF8.GetBytes(S1) + AFile + TEncoding.UTF8.GetBytes(S2);
end;

function SameBytes(const A, B: TBytes): Boolean;
begin
  Result := (Length(A) = Length(B)) and ((Length(A) = 0) or CompareMem(@A[0], @B[0], Length(A)));
end;

procedure ParseRaw(const R: AnsiString; out AStatus: Integer; out AHead: string; out ABody: AnsiString);
var
  P, Q: Integer;
  Line: string;
begin
  AStatus := 0;
  P := Pos(AnsiString(#13#10#13#10), R);
  if P > 0 then
  begin
    AHead := string(Copy(R, 1, P - 1));
    ABody := Copy(R, P + 4, MaxInt);
  end
  else
  begin
    AHead := string(R);
    ABody := '';
  end;
  // skip interim 100 Continue
  while StartsText('HTTP/1.1 100', AHead) and (P > 0) do
  begin
    Q := Pos(AnsiString(#13#10#13#10), ABody);
    if Q = 0 then
      Break;
    AHead := string(Copy(ABody, 1, Q - 1));
    ABody := Copy(ABody, Q + 4, MaxInt);
  end;
  Line := AHead;
  P := Pos(#13, Line);
  if P > 0 then
    SetLength(Line, P - 1);
  P := Pos(' ', Line);
  if P > 0 then
    AStatus := StrToIntDef(Copy(Line, P + 1, 3), 0);
end;

// multipart builders, binary test data, memory info
{$I SynWebTestUploadHelpers.inc}

{ TLoadParams }

function TLoadParams.BaseURL: string;
begin
  Result := Format('%s://%s:%d', [IfThen(SSL, 'https', 'http'), Host, Port]);
end;

{ TLoadStats }

constructor TLoadStats.Create;
begin
  Times := TList<Double>.Create;
  Errors := TDictionary<string, Integer>.Create;
end;

destructor TLoadStats.Destroy;
begin
  Times.Free;
  Errors.Free;
  inherited;
end;

procedure TLoadStats.AddError(const AKind: string);
var
  N: Integer;
begin
  Inc(Err);
  if not Errors.TryGetValue(AKind, N) then
    N := 0;
  Errors.AddOrSetValue(AKind, N + 1);
end;

procedure TLoadStats.Merge(AOther: TLoadStats);
var
  P: TPair<string, Integer>;
  N: Integer;
begin
  Times.AddRange(AOther.Times);
  Inc(Ok, AOther.Ok);
  Inc(Err, AOther.Err);
  Inc(BytesIn, AOther.BytesIn);
  for P in AOther.Errors do
  begin
    if not Errors.TryGetValue(P.Key, N) then
      N := 0;
    Errors.AddOrSetValue(P.Key, N + P.Value);
  end;
end;

{ TDemoClient }

constructor TDemoClient.Create(const ABase: string);
begin
  FBase := ABase;
  FHTTP := THTTPSend.Create;
end;

destructor TDemoClient.Destroy;
begin
  FHTTP.Free;
  inherited;
end;

function TDemoClient.Req(const AMethod, APath: string; const ABody: TBytes; const AContentType,
  AExtraHeaders: string): Boolean;
begin
  FHTTP.Clear;
  FHTTP.KeepAlive := False;
  FHTTP.Timeout := 30000;
  FHTTP.Protocol := '1.1';
  if AExtraHeaders <> '' then
    FHTTP.Headers.Text := AExtraHeaders;
  if Length(ABody) > 0 then
    FHTTP.Document.WriteBuffer(ABody[0], Length(ABody));
  if AContentType <> '' then
    FHTTP.MimeType := AContentType;
  Result := FHTTP.HTTPMethod(AMethod, FBase + APath);
  Status := FHTTP.ResultCode;
  if Result then
    Err := ''
  else
    Err := Format('IO error %d %s', [FHTTP.Sock.LastError, FHTTP.Sock.LastErrorDesc]);
  SetLength(Body, FHTTP.Document.Size);
  if Length(Body) > 0 then
  begin
    FHTTP.Document.Position := 0;
    FHTTP.Document.ReadBuffer(Body[0], Length(Body));
  end;
end;

function TDemoClient.Hdr(const AName: string): string;
var
  I, P: Integer;
  S: string;
begin
  Result := '';
  for I := 0 to FHTTP.Headers.Count - 1 do
  begin
    S := FHTTP.Headers[I];
    P := Pos(':', S);
    if (P > 1) and SameText(Trim(Copy(S, 1, P - 1)), AName) then
      Exit(Trim(Copy(S, P + 1, MaxInt)));
  end;
end;

function TDemoClient.BodyText: string;
begin
  try
    Result := TEncoding.UTF8.GetString(Body);
  except
    on EEncodingError do
      Result := TEncoding.ANSI.GetString(Body);
  end;
end;

{ TLoadWorker }

constructor TLoadWorker.Create(const AParams: TLoadParams; AIndex: Integer);
var
  Note: string;
begin
  FP := AParams;
  FIndex := AIndex;
  FStats := TLoadStats.Create;
  FPayload := DemoPatternBytes(Max(FP.Size, 1));
  FPattern := FPayload;
  Note := 'worker ' + IntToStr(AIndex);
  FMultipart := BuildMultipart(Note, FPayload, FMultipartType);
  FUploadExpect := Format('files=1;note=%s;field=file;name=data.bin;size=%d;md5=%s',
    [Note, Length(FPayload), MD5Hex(FPayload)]);
  inherited Create(False);
end;

destructor TLoadWorker.Destroy;
begin
  FStats.Free;
  inherited;
end;

function TLoadWorker.DoOne(const AKind: string; C: TDemoClient; out AErr: string): Boolean;
var
  Ok: Boolean;
begin
  AErr := '';
  if AKind = 'hello' then
    Ok := C.Req('GET', '/hello')
  else if AKind = 'json' then
    Ok := C.Req('GET', '/json?n=' + IntToStr(Max(1, FP.Size div 50)))
  else if AKind = 'echo' then
    Ok := C.Req('POST', '/echo', FPayload, 'application/octet-stream')
  else if AKind = 'upload' then
    Ok := C.Req('POST', '/upload', FMultipart, FMultipartType)
  else if AKind = 'big' then
    Ok := C.Req('GET', '/big?size=' + IntToStr(Length(FPattern)))
  else
    Ok := C.Req('GET', '/sleep?ms=' + IntToStr(FP.SleepMs));
  if not Ok then
  begin
    AErr := 'io: ' + C.Err;
    Exit(False);
  end;
  if C.Status <> 200 then
  begin
    AErr := 'http ' + IntToStr(C.Status);
    Exit(False);
  end;
  if AKind = 'hello' then
    Result := C.BodyText = 'Hello'
  else if AKind = 'json' then
    Result := (Length(C.Body) > 2) and (C.Body[0] = Ord('[')) and (C.Body[High(C.Body)] = Ord(']'))
  else if AKind = 'echo' then
    Result := SameBytes(C.Body, FPayload)
  else if AKind = 'upload' then
    Result := C.BodyText = FUploadExpect
  else if AKind = 'big' then
    Result := SameBytes(C.Body, FPattern)
  else
    Result := StartsText('slept', C.BodyText);
  if not Result then
    AErr := 'content ' + AKind;
end;

procedure TLoadWorker.Execute;
var
  C: TDemoClient;
  I: Integer;
  Kind, E: string;
  SW: TStopwatch;
begin
  NameThreadForDebugging('LoadWorker' + IntToStr(FIndex));
  C := TDemoClient.Create(FP.BaseURL);
  try
    for I := 0 to FP.Requests - 1 do
    begin
      if GStopLoad then
        Break;
      if FP.Scenario = 'mix' then
        Kind := cKinds[(I + FIndex) mod Length(cKinds)]
      else
        Kind := FP.Scenario;
      SW := TStopwatch.StartNew;
      if DoOne(Kind, C, E) then
      begin
        FStats.Times.Add(SW.Elapsed.TotalMilliseconds);
        Inc(FStats.Ok);
        Inc(FStats.BytesIn, Length(C.Body));
      end
      else
        FStats.AddError(E);
    end;
  finally
    C.Free;
  end;
end;

{ TClientRunner }

constructor TClientRunner.Create(const AParams: TLoadParams);
begin
  FP := AParams;
  FreeOnTerminate := True;
  inherited Create(False);
end;

procedure TClientRunner.Check(const AName: string; ACondition: Boolean; const ADetail: string);
begin
  if ACondition then
  begin
    Inc(FPass);
    Log('  OK    ' + AName);
  end
  else
  begin
    Inc(FFail);
    Log('  FAIL  ' + AName + IfThen(ADetail <> '', ' -> ' + ADetail, ''));
  end;
end;

procedure TClientRunner.Info(const AName, ADetail: string);
begin
  Inc(FInfo);
  Log('  INFO  ' + AName + ': ' + ADetail);
end;

function TClientRunner.RawRequest(const AHead: AnsiString; const ABody: AnsiString; AWaitContinue: Boolean;
  out AResp: AnsiString; out AContinueSeen: Boolean; ATimeout: Integer): Boolean;
var
  S: TTCPBlockSocket;
  P: AnsiString;
begin
  Result := False;
  AResp := '';
  AContinueSeen := False;
  S := TTCPBlockSocket.Create;
  try
    S.ConnectionTimeout := 5000;
    S.Connect(FP.Host, IntToStr(FP.Port));
    if S.LastError <> 0 then
      Exit;
    if FP.SSL then
    begin
      S.SSLDoConnect;
      if S.LastError <> 0 then
        Exit;
    end;
    S.SendString(AHead);
    if AWaitContinue then
    begin
      P := S.RecvTerminated(3000, #13#10#13#10);
      AContinueSeen := (S.LastError = 0) and (Pos(AnsiString(' 100 '), P) > 0);
      if (S.LastError = 0) and not AContinueSeen then
        AResp := P + #13#10#13#10; // final response came instead of 100
    end;
    if (ABody <> '') and (AResp = '') then
      S.SendString(ABody);
    repeat
      P := S.RecvPacket(ATimeout);
      if S.LastError <> 0 then
        Break;
      AResp := AResp + P;
    until False;
    Result := AResp <> '';
  finally
    S.Free;
  end;
end;

procedure TClientRunner.RunFunctional;
var
  C: TDemoClient;
  B, B2: TBytes;
  CT, S, Head: string;
  R, RawBody: AnsiString;
  St: Integer;
  Cont: Boolean;
  IsSyn: Boolean;
  Burst: TObjectList<TLoadWorker>;
  PB: TLoadParams;
  I, BurstOk, BurstErr: Integer;
  SW: TStopwatch;
begin
  C := TDemoClient.Create(FP.BaseURL);
  try
    C.Req('GET', '/engine');
    FEngine := C.BodyText;
    IsSyn := StartsText('Synapse', FEngine);
    Log(Format('=== Functional test %s (engine %s)', [FP.BaseURL, FEngine]));

    C.Req('GET', '/hello');
    Check('GET /hello', (C.Status = 200) and (C.BodyText = 'Hello') and (C.Hdr('Content-Length') = '5'),
      Format('%d "%s" CL=%s %s', [C.Status, C.BodyText, C.Hdr('Content-Length'), C.Err]));
    Info('Connection / Server', C.Hdr('Connection') + ' / ' + C.Hdr('Server'));

    C.Req('HEAD', '/hello');
    Check('HEAD /hello', (C.Status = 200) and (Length(C.Body) = 0), Format('%d len=%d', [C.Status, Length(C.Body)]));

    C.Req('GET', '/json?n=100');
    S := C.BodyText;
    Check('GET /json?n=100', (C.Status = 200) and StartsText('[{"id":1,', S) and EndsText('"value":300}]', S)
      and ContainsText(C.Hdr('Content-Type'), 'application/json'), Format('%d %s', [C.Status, C.Hdr('Content-Type')]));

    B := DemoPatternBytes(1024 * 1024);
    C.Req('POST', '/echo', B, 'application/octet-stream');
    Check('POST /echo 1 MB', (C.Status = 200) and SameBytes(C.Body, B), Format('%d len=%d', [C.Status, Length(C.Body)]));

    C.Req('POST', '/echo', nil, 'text/plain');
    Check('POST /echo empty body', (C.Status = 200) and (Length(C.Body) = 0), Format('%d len=%d', [C.Status, Length(C.Body)]));

    B := DemoPatternBytes(200 * 1024);
    B2 := BuildMultipart('hello note', B, CT);
    C.Req('POST', '/upload', B2, CT);
    S := Format('files=1;note=hello note;field=file;name=data.bin;size=%d;md5=%s', [Length(B), MD5Hex(B)]);
    Check('POST /upload multipart 200 kB', (C.Status = 200) and (C.BodyText = S), Format('%d "%s"', [C.Status, C.BodyText]));

    B2 := BuildMultipart('Žluťoučký kůň', DemoPatternBytes(10), CT);
    C.Req('POST', '/upload', B2, CT);
    Info('upload with UTF-8 field note', C.BodyText);

    B := DemoPatternBytes(5 * 1024 * 1024);
    C.Req('GET', '/big?size=' + IntToStr(Length(B)));
    Check('GET /big 5 MB (ContentStream)', (C.Status = 200) and SameBytes(C.Body, B), Format('%d len=%d', [C.Status, Length(C.Body)]));

    C.Req('GET', '/status?code=404');
    Check('GET /status?code=404', C.Status = 404, IntToStr(C.Status));
    C.Req('GET', '/status?code=204');
    Check('GET /status?code=204 without body', (C.Status = 204) and (Length(C.Body) = 0), Format('%d len=%d', [C.Status, Length(C.Body)]));

    C.Req('GET', '/redirect');
    Check('GET /redirect', (C.Status = 302) and EndsText('/hello', C.Hdr('Location')), Format('%d Location=%s', [C.Status, C.Hdr('Location')]));

    C.Req('GET', '/cookie', nil, '', 'Cookie: a=1; b=2');
    Check('GET /cookie', (C.Status = 200) and ContainsText(C.BodyText, 'cookie=a=1; b=2;a=1')
      and ContainsText(C.Hdr('Set-Cookie'), 'sid=abc123'), Format('%d "%s" Set-Cookie=%s', [C.Status, C.BodyText, C.Hdr('Set-Cookie')]));

    C.Req('GET', '/headers?x=%C5%A1ab&y=1', nil, '', 'X-Test: abc');
    S := C.BodyText;
    Check('GET /headers (path, query, header)', (C.Status = 200) and ContainsText(S, 'path=/headers'#10)
      and ContainsText(S, 'query=x=%C5%A1ab&y=1'#10) and ContainsText(S, 'xtest=abc'#10), S);
    Info('/headers response', StringReplace(S, #10, ' | ', [rfReplaceAll]));

    C.Req('GET', '/path%20with%20space');
    Check('URL decoding of PathInfo', (C.Status = 404) and (C.BodyText = 'Not found: /path with space'), Format('%d "%s"', [C.Status, C.BodyText]));

    C.Req('GET', '/error');
    Check('GET /error -> 500', C.Status = 500, Format('%d "%s"', [C.Status, C.BodyText]));
    Info('/error body', C.BodyText);

    C.Req('GET', '/nonexist');
    Check('GET /nonexist -> 404', C.Status = 404, IntToStr(C.Status));
  finally
    C.Free;
  end;

  // raw socket tests
  RawRequest('POST /echo HTTP/1.1'#13#10'Host: x'#13#10'Content-Type: text/plain'#13#10 +
    'Transfer-Encoding: chunked'#13#10#13#10, '6'#13#10'Hello '#13#10'8'#13#10'chunked '#13#10'5'#13#10'world'#13#10'0'#13#10#13#10,
    False, R, Cont);
  ParseRaw(R, St, Head, RawBody);
  Check('raw: chunked request body', (St = 200) and (RawBody = 'Hello chunked world'), Format('%d "%s"', [St, string(RawBody)]));

  RawRequest('POST /echo HTTP/1.1'#13#10'Host: x'#13#10'Content-Type: text/plain'#13#10 +
    'Content-Length: 10'#13#10'Expect: 100-continue'#13#10#13#10, '0123456789', True, R, Cont);
  ParseRaw(R, St, Head, RawBody);
  Check('raw: Expect 100-continue', Cont and (St = 200) and (RawBody = '0123456789'),
    Format('100 seen=%s, %d "%s"', [BoolToStr(Cont, True), St, string(RawBody)]));

  RawRequest('GARBAGE'#13#10#13#10, '', False, R, Cont);
  ParseRaw(R, St, Head, RawBody);
  if IsSyn then
    Check('raw: bad request line -> 400', St = 400, IntToStr(St))
  else
    Info('raw: bad request line', IntToStr(St));

  RawRequest('GET /hello HTTP/1.1'#13#10'Host: x'#13#10'X-Big: ' + AnsiString(StringOfChar('a', 70000)) + #13#10#13#10,
    '', False, R, Cont);
  ParseRaw(R, St, Head, RawBody);
  if IsSyn then
    Check('raw: 70 kB header -> 431', St = 431, IntToStr(St))
  else
    Info('raw: 70 kB header', IntToStr(St));

  if IsSyn then
  begin
    RawRequest(AnsiString(Format('POST /echo HTTP/1.1'#13#10'Host: x'#13#10'Content-Length: %d'#13#10#13#10,
      [Int64(FP.MaxBodyMB + 1) * 1024 * 1024])), '', False, R, Cont, 3000);
    ParseRaw(R, St, Head, RawBody);
    Check(Format('raw: body over the %d MB limit -> 413', [FP.MaxBodyMB]), St = 413, IntToStr(St));
  end;

  // parallel burst: more clients than workers, everything has to wait in the queue and succeed
  PB := FP;
  PB.Scenario := 'sleep';
  PB.SleepMs := 200;
  PB.Requests := 1;
  Burst := TObjectList<TLoadWorker>.Create(True);
  try
    SW := TStopwatch.StartNew;
    for I := 0 to 49 do
      Burst.Add(TLoadWorker.Create(PB, I));
    BurstOk := 0;
    BurstErr := 0;
    for I := 0 to Burst.Count - 1 do
    begin
      Burst[I].WaitFor;
      Inc(BurstOk, Burst[I].Stats.Ok);
      Inc(BurstErr, Burst[I].Stats.Err);
    end;
    Check(Format('50 concurrent /sleep?ms=200 (%.0f ms)', [SW.Elapsed.TotalMilliseconds]), (BurstOk = 50) and (BurstErr = 0),
      Format('ok %d, errors %d', [BurstOk, BurstErr]));
  finally
    Burst.Free;
  end;

  Log(Format('RESULT functional test engine=%s ssl=%s: OK %d, FAIL %d, INFO %d',
    [FEngine, BoolToStr(FP.SSL, True), FPass, FFail, FInfo]));
end;

// DoS suite (scenario 'dos')
{$I SynWebTestDosRun.inc}

// upload suite (scenario 'uploads')
{$I SynWebTestUploadRun.inc}

procedure TClientRunner.RunLoad;
var
  C: TDemoClient;
  Workers: TObjectList<TLoadWorker>;
  All: TLoadStats;
  I: Integer;
  Total: TStopwatch;
  Secs, Rps, Avg, Sum: Double;
  P: TPair<string, Integer>;
  Line: string;

  function Pct(APct: Double): Double;
  begin
    if All.Times.Count = 0 then
      Exit(0);
    Result := All.Times[Min(All.Times.Count - 1, Trunc(APct * (All.Times.Count - 1) + 0.5))];
  end;

begin
  C := TDemoClient.Create(FP.BaseURL);
  try
    C.Req('GET', '/engine');
    FEngine := C.BodyText;
    if FEngine = '' then
      FEngine := '? (' + C.Err + ')';
  finally
    C.Free;
  end;
  Log(Format('=== Load %s engine=%s scenario=%s threads=%d requests/thread=%d size=%d',
    [FP.BaseURL, FEngine, FP.Scenario, FP.Threads, FP.Requests, FP.Size]));

  All := TLoadStats.Create;
  Workers := TObjectList<TLoadWorker>.Create(True);
  try
    Total := TStopwatch.StartNew;
    for I := 0 to FP.Threads - 1 do
      Workers.Add(TLoadWorker.Create(FP, I));
    for I := 0 to Workers.Count - 1 do
    begin
      Workers[I].WaitFor;
      All.Merge(Workers[I].Stats);
    end;
    Total.Stop;
    All.Times.Sort;
    Secs := Max(Total.Elapsed.TotalSeconds, 0.001);
    Rps := (All.Ok + All.Err) / Secs;
    Sum := 0;
    for I := 0 to All.Times.Count - 1 do
      Sum := Sum + All.Times[I];
    if All.Times.Count > 0 then
      Avg := Sum / All.Times.Count
    else
      Avg := 0;
    Line := Format('RESULT engine=%s ssl=%s scenario=%s threads=%d req=%d: ok %d, errors %d, %.0f req/s, ' +
      'avg %.2f ms, p50 %.2f, p90 %.2f, p99 %.2f, max %.2f, %.1f MB, total %.2f s',
      [FEngine, BoolToStr(FP.SSL, True), FP.Scenario, FP.Threads, FP.Requests, All.Ok, All.Err, Rps,
       Avg, Pct(0.5), Pct(0.9), Pct(0.99), Pct(1), All.BytesIn / 1048576, Secs]);
    Log(Line);
    for P in All.Errors do
      Log(Format('  error "%s": %dx', [P.Key, P.Value]));
    AppendTextFile(ChangeFileExt(ParamStr(0), '.csv'), Format('%s;%s;%s;%s;%d;%d;%d;%d;%d;%.1f;%.3f;%.3f;%.3f;%.3f;%.3f',
      [FormatDateTime('yyyy-mm-dd hh:nn:ss', Now), FEngine, BoolToStr(FP.SSL, True), FP.Scenario, FP.Threads,
       FP.Requests, FP.Size, All.Ok, All.Err, Rps, Avg, Pct(0.5), Pct(0.9), Pct(0.99), Pct(1)]));
    // the thread frees itself, so the queued method captures only a local string
    Line := Format('DONE ok=%d err=%d rps=%.0f p50=%.2f p99=%.2f', [All.Ok, All.Err, Rps, Pct(0.5), Pct(0.99)]);
    TThread.Queue(nil,
      procedure
      begin
        if Assigned(frmSynWeb) then
          frmSynWeb.lblResult.Caption := Line;
      end);
  finally
    Workers.Free;
    All.Free;
  end;
end;

procedure TClientRunner.Execute;
var
  Caption: string;
begin
  NameThreadForDebugging('ClientRunner');
  TInterlocked.Increment(GRunning);
  try
    try
      if FP.Scenario = 'functional' then
      begin
        RunFunctional;
        Caption := Format('DONE pass=%d fail=%d', [FPass, FFail]);
      end
      else if FP.Scenario = 'dos' then
      begin
        RunDos;
        Caption := Format('DONE pass=%d fail=%d', [FPass, FFail]);
      end
      else if FP.Scenario = 'uploads' then
      begin
        RunUploads;
        Caption := Format('DONE pass=%d fail=%d', [FPass, FFail]);
      end
      else
      begin
        RunLoad;
        Caption := '';
      end;
    except
      on E: Exception do
      begin
        Log('Client: exception ' + E.ClassName + ': ' + E.Message);
        Caption := 'DONE exception ' + E.Message;
      end;
    end;
  finally
    TInterlocked.Decrement(GRunning);
    TThread.Queue(nil,
      procedure
      begin
        if Assigned(frmSynWeb) then
        begin
          if Caption <> '' then
            frmSynWeb.lblResult.Caption := Caption;
          frmSynWeb.btnRun.Enabled := True;
        end;
      end);
  end;
end;

{ TfrmSynWeb }

constructor TfrmSynWeb.Create(AOwner: TComponent);
begin
  inherited CreateNew(AOwner);
  BuildUi;
  OnClose := FormCloseHandler;
  Log('SynWebTest start, exe ' + ParamStr(0));
end;

function TfrmSynWeb.ExeDir: string;
begin
  Result := ExtractFilePath(ParamStr(0));
end;

function TfrmSynWeb.AddLabel(AParent: TWinControl; X, Y: Integer; const AName, ACaption: string): TLabel;
begin
  Result := TLabel.Create(Self);
  Result.Name := AName;
  Result.Parent := AParent;
  Result.SetBounds(X, Y + 3, 10, 15);
  Result.AutoSize := True;
  Result.Caption := ACaption;
end;

function TfrmSynWeb.AddEdit(AParent: TWinControl; X, Y, W: Integer; const AName, AText: string): TEdit;
begin
  Result := TEdit.Create(Self);
  Result.Name := AName;
  Result.Parent := AParent;
  Result.SetBounds(X, Y, W, 21);
  Result.Text := AText;
end;

function TfrmSynWeb.AddCheck(AParent: TWinControl; X, Y, W: Integer; const AName, ACaption: string): TCheckBox;
begin
  Result := TCheckBox.Create(Self);
  Result.Name := AName;
  Result.Parent := AParent;
  Result.SetBounds(X, Y + 2, W, 17);
  Result.Caption := ACaption;
end;

function TfrmSynWeb.AddCombo(AParent: TWinControl; X, Y, W: Integer; const AName: string;
  const AItems: array of string): TComboBox;
var
  S: string;
begin
  Result := TComboBox.Create(Self);
  Result.Name := AName;
  Result.Parent := AParent;
  Result.Style := csDropDownList;
  Result.SetBounds(X, Y, W, 21);
  for S in AItems do
    Result.Items.Add(S);
  Result.ItemIndex := 0;
end;

function TfrmSynWeb.AddButton(AParent: TWinControl; X, Y, W: Integer; const AName, ACaption: string;
  AOnClick: TNotifyEvent): TButton;
begin
  Result := TButton.Create(Self);
  Result.Name := AName;
  Result.Parent := AParent;
  Result.SetBounds(X, Y, W, 25);
  Result.Caption := ACaption;
  Result.OnClick := AOnClick;
end;

procedure TfrmSynWeb.BuildUi;
var
  Pnl: TPanel;
begin
  Name := 'frmSynWeb';
  Caption := 'SynWebTest - WebBroker Synapse / Indy';
  Position := poScreenCenter;
  Width := 1000;
  Height := 720;

  Pnl := TPanel.Create(Self);
  Pnl.Name := 'pnlTop';
  Pnl.Parent := Self;
  Pnl.Align := alTop;
  Pnl.Height := 250;
  Pnl.BevelOuter := bvNone;
  Pnl.Caption := '';

  gbServer := TGroupBox.Create(Self);
  gbServer.Name := 'gbServer';
  gbServer.Parent := Pnl;
  gbServer.SetBounds(8, 4, 480, 240);
  gbServer.Caption := 'Server';
  AddLabel(gbServer, 10, 22, 'lblEngine', 'Engine');
  cbEngine := AddCombo(gbServer, 90, 22, 150, 'cbEngine', ['Synapse', 'Indy']);
  AddLabel(gbServer, 260, 22, 'lblSrvPort', 'Port');
  edtSrvPort := AddEdit(gbServer, 300, 22, 60, 'edtSrvPort', '8085');
  chkSrvSSL := AddCheck(gbServer, 380, 22, 80, 'chkSrvSSL', 'HTTPS');
  AddLabel(gbServer, 10, 50, 'lblCert', 'Certificate');
  edtCert := AddEdit(gbServer, 90, 50, 370, 'edtCert', ExeDir + 'cert\server.crt');
  AddLabel(gbServer, 10, 76, 'lblKey', 'Key');
  edtKey := AddEdit(gbServer, 90, 76, 250, 'edtKey', ExeDir + 'cert\server.key');
  AddLabel(gbServer, 350, 76, 'lblKeyPwd', 'Password');
  edtKeyPwd := AddEdit(gbServer, 390, 76, 70, 'edtKeyPwd', 'test');
  AddLabel(gbServer, 10, 104, 'lblPool', 'Pool');
  edtPool := AddEdit(gbServer, 90, 104, 50, 'edtPool', '16');
  AddLabel(gbServer, 150, 104, 'lblQueue', 'Queue');
  edtQueue := AddEdit(gbServer, 195, 104, 60, 'edtQueue', '1000');
  AddLabel(gbServer, 265, 104, 'lblMaxBody', 'Max body MB');
  edtMaxBody := AddEdit(gbServer, 340, 104, 50, 'edtMaxBody', '10');
  chkLogRequests := AddCheck(gbServer, 10, 132, 200, 'chkLogRequests', 'Log requests (Synapse)');
  btnSrvStart := AddButton(gbServer, 360, 130, 100, 'btnSrvStart', 'Start', btnSrvStartClick);
  lblSrvState := AddLabel(gbServer, 10, 162, 'lblSrvState', 'stopped');
  lblSrvStats := AddLabel(gbServer, 10, 186, 'lblSrvStats', '');

  gbClient := TGroupBox.Create(Self);
  gbClient.Name := 'gbClient';
  gbClient.Parent := Pnl;
  gbClient.SetBounds(496, 4, 480, 240);
  gbClient.Caption := 'Client / load';
  AddLabel(gbClient, 10, 22, 'lblHost', 'Host');
  edtHost := AddEdit(gbClient, 90, 22, 150, 'edtHost', '127.0.0.1');
  AddLabel(gbClient, 260, 22, 'lblCliPort', 'Port');
  edtCliPort := AddEdit(gbClient, 300, 22, 60, 'edtCliPort', '8085');
  chkCliSSL := AddCheck(gbClient, 380, 22, 80, 'chkCliSSL', 'HTTPS');
  AddLabel(gbClient, 10, 50, 'lblScenario', 'Scenario');
  cbScenario := AddCombo(gbClient, 90, 50, 150, 'cbScenario',
    ['functional', 'uploads', 'dos', 'hello', 'json', 'echo', 'upload', 'big', 'sleep', 'mix']);
  AddLabel(gbClient, 10, 78, 'lblThreads', 'Threads');
  edtThreads := AddEdit(gbClient, 90, 78, 50, 'edtThreads', '16');
  AddLabel(gbClient, 150, 78, 'lblRequests', 'Req./thread');
  edtRequests := AddEdit(gbClient, 225, 78, 60, 'edtRequests', '200');
  AddLabel(gbClient, 10, 106, 'lblSize', 'Size B');
  edtSize := AddEdit(gbClient, 90, 106, 80, 'edtSize', '10000');
  AddLabel(gbClient, 185, 106, 'lblSleep', 'Sleep ms');
  edtSleep := AddEdit(gbClient, 245, 106, 50, 'edtSleep', '50');
  btnRun := AddButton(gbClient, 10, 136, 100, 'btnRun', 'Run', btnRunClick);
  btnStop := AddButton(gbClient, 118, 136, 100, 'btnStop', 'Stop', btnStopClick);
  btnClear := AddButton(gbClient, 226, 136, 100, 'btnClear', 'Clear log', btnClearClick);
  btnExit := AddButton(gbClient, 334, 136, 100, 'btnExit', 'Exit', btnExitClick);
  chkTimerRes := AddCheck(gbClient, 300, 78, 175, 'chkTimerRes', 'timeBeginPeriod(1) client');
  chkTimerRes.Checked := True;
  lblResult := AddLabel(gbClient, 10, 172, 'lblResult', '');

  memLog := TMemo.Create(Self);
  memLog.Name := 'memLog';
  memLog.Parent := Self;
  memLog.Align := alClient;
  memLog.ScrollBars := ssBoth;
  memLog.WordWrap := False;
  memLog.Font.Name := 'Consolas';
  memLog.ReadOnly := True;
  memLog.Lines.Clear;

  tmrStats := TTimer.Create(Self);
  tmrStats.Name := 'tmrStats';
  tmrStats.Interval := 500;
  tmrStats.OnTimer := tmrStatsTimer;
end;

procedure TfrmSynWeb.StartServer;
var
  Port, Pool: Integer;
  H: TWebRequestHandler;
  IO: TTaurusTLSServerIOHandler;
begin
  Port := StrToInt(edtSrvPort.Text);
  Pool := StrToInt(edtPool.Text);
  GLogRequests := chkLogRequests.Checked;
  GKeyPassword := edtKeyPwd.Text;
  if cbEngine.Text = 'Synapse' then
  begin
    FSyn := TSynHTTPWebBrokerBridge.Create(nil);
    FSyn.DefaultPort := Port;
    FSyn.PoolSize := Pool;
    FSyn.MaxQueue := StrToInt(edtQueue.Text);
    FSyn.MaxContentLength := Int64(StrToInt(edtMaxBody.Text)) * 1024 * 1024;
    FSyn.UseSSL := chkSrvSSL.Checked;
    FSyn.CertFile := edtCert.Text;
    FSyn.KeyFile := edtKey.Text;
    FSyn.KeyPassword := edtKeyPwd.Text;
    FSyn.OnLog := SynLog;
    FSyn.OnRequestDone := SynRequestDone;
    try
      FSyn.Active := True;
    except
      FreeAndNil(FSyn);
      raise;
    end;
    FEngineRunning := 'Synapse';
  end
  else
  begin
    H := WebRequestHandler;
    if (H <> nil) and (H.MaxConnections < Pool) then
      H.MaxConnections := Pool;
    FIndy := TIdHTTPWebBrokerBridge.Create(nil);
    FIndy.DefaultPort := Port;
    FIndy.KeepAlive := False;
    FIndy.UseNagle := False;
    FIndy.MaxConnections := Pool;
    FIndy.OnConnect := IndyConnect;
    if chkSrvSSL.Checked then
    begin
      TaurusTLS.LoadOpenSSLLibrary;
      IO := TTaurusTLSServerIOHandler.Create(FIndy);
      IO.DefaultCert.PublicKey := edtCert.Text;
      IO.DefaultCert.PrivateKey := edtKey.Text;
      IO.DefaultCert.RootKey := edtKey.Text;
      IO.OnGetPassword := IndyGetPassword;
      FIndy.IOHandler := IO;
      FIndy.OnQuerySSLPort := IndyQuerySSLPort;
    end;
    try
      FIndy.Active := True;
    except
      FreeAndNil(FIndy);
      raise;
    end;
    FEngineRunning := 'Indy';
  end;
  GEngineName := FEngineRunning + IfThen(chkSrvSSL.Checked, ' HTTPS', ' HTTP');
  lblSrvState.Caption := 'running ' + GEngineName + ' port ' + IntToStr(Port);
  btnSrvStart.Caption := 'Stop';
  Log('Server: start ' + GEngineName + ' port ' + IntToStr(Port) + ', pool ' + IntToStr(Pool));
end;

procedure TfrmSynWeb.StopServer;
begin
  if FSyn <> nil then
  begin
    FSyn.Active := False;
    FreeAndNil(FSyn);
  end;
  if FIndy <> nil then
  begin
    FIndy.Active := False;
    FreeAndNil(FIndy);
  end;
  if FEngineRunning <> '' then
    Log('Server: stopped ' + FEngineRunning);
  FEngineRunning := '';
  GEngineName := '';
  lblSrvState.Caption := 'stopped';
  btnSrvStart.Caption := 'Start';
end;

procedure TfrmSynWeb.btnSrvStartClick(Sender: TObject);
begin
  if FEngineRunning <> '' then
    StopServer
  else
    try
      StartServer;
    except
      on E: Exception do
      begin
        lblSrvState.Caption := 'error: ' + E.Message;
        Log('Server: start failed: ' + E.ClassName + ': ' + E.Message);
      end;
    end;
end;

procedure TfrmSynWeb.btnRunClick(Sender: TObject);
var
  P: TLoadParams;
begin
  if GRunning > 0 then
    Exit;
  P.Host := edtHost.Text;
  P.Port := StrToInt(edtCliPort.Text);
  P.SSL := chkCliSSL.Checked;
  P.Scenario := cbScenario.Text;
  P.Threads := StrToInt(edtThreads.Text);
  P.Requests := StrToInt(edtRequests.Text);
  P.Size := StrToInt(edtSize.Text);
  P.SleepMs := StrToInt(edtSleep.Text);
  P.MaxBodyMB := StrToIntDef(edtMaxBody.Text, 10);
  // Synapse client sockets call Sleep(1) on close (TBlockSocket.Purge); with the default
  // timer resolution that adds ~15.6 ms to every measured request
  if chkTimerRes.Checked <> FTimerRes then
  begin
    if chkTimerRes.Checked then
      timeBeginPeriod(1)
    else
      timeEndPeriod(1);
    FTimerRes := chkTimerRes.Checked;
  end;
  GStopLoad := False;
  btnRun.Enabled := False;
  lblResult.Caption := 'RUNNING';
  TClientRunner.Create(P);
end;

procedure TfrmSynWeb.btnStopClick(Sender: TObject);
begin
  GStopLoad := True;
  Log('Client: stop requested');
end;

procedure TfrmSynWeb.btnClearClick(Sender: TObject);
begin
  memLog.Lines.Clear;
end;

procedure TfrmSynWeb.btnExitClick(Sender: TObject);
begin
  // normal shutdown (memory leak report in Debug)
  Close;
end;

procedure TfrmSynWeb.tmrStatsTimer(Sender: TObject);
var
  H: TWebRequestHandler;
  Mods: string;
  N: Integer;
begin
  H := WebRequestHandler;
  if H <> nil then
    Mods := Format(' | modules %d/%d (max %d)', [H.ActiveCount, H.InactiveCount, H.MaxConnections])
  else
    Mods := '';
  if FSyn <> nil then
    lblSrvStats.Caption := Format('accepted %d | rejected %d | requests %d | errors %d | busy %d | queue %d' + sLineBreak +
      'waiting room %d | closed without data %d | watchdog %d',
      [FSyn.AcceptedCount, FSyn.RejectedCount, FSyn.RequestCount, FSyn.ErrorCount, FSyn.BusyWorkers, FSyn.QueueLength,
       FSyn.PendingCount, FSyn.FirstDataTimeoutCount, FSyn.WatchdogAbortCount]) + Mods
  else if FIndy <> nil then
  begin
    N := FIndy.Contexts.LockList.Count;
    FIndy.Contexts.UnlockList;
    lblSrvStats.Caption := Format('connections %d', [N]) + Mods;
  end
  else
    lblSrvStats.Caption := '';
end;

procedure TfrmSynWeb.FormCloseHandler(Sender: TObject; var Action: TCloseAction);
begin
  GStopLoad := True;
  tmrStats.Enabled := False;
  // client threads use the log queue of the form; give them a moment to finish
  while GRunning > 0 do
  begin
    Sleep(50);
    CheckSynchronize;
  end;
  StopServer;
end;

procedure TfrmSynWeb.SynLog(Sender: TObject; const AMsg: string);
begin
  Log('[syn] ' + AMsg);
end;

procedure TfrmSynWeb.SynRequestDone(Sender: TObject; const AInfo: TSynHTTPRequestInfo);
begin
  if GLogRequests then
    Log(Format('[syn] %s %s %s -> %d (in %d B, out %d B, %.2f ms)',
      [AInfo.RemoteIP, AInfo.Method, AInfo.Path, AInfo.StatusCode, AInfo.BytesIn, AInfo.BytesOut, AInfo.DurationMs]));
end;

procedure TfrmSynWeb.IndyConnect(AContext: TIdContext);
begin
  AContext.Binding.UseNagle := False;
end;

procedure TfrmSynWeb.IndyQuerySSLPort(APort: TIdPort; var VUseSSL: Boolean);
begin
  VUseSSL := True;
end;

procedure TfrmSynWeb.IndyGetPassword(ASender: TObject; var VPassword: string; const AIsWrite: Boolean; var VOk: Boolean);
begin
  VPassword := GKeyPassword;
  VOk := True;
end;

end.
