{==============================================================================|
| Project : SynHTTPWebBrokerBridge                                             |
|==============================================================================|
| Content: WebBroker bridge on Ararat Synapse (replacement of                  |
|          TIdHTTPWebBrokerBridge)                                             |
|==============================================================================|
| Copyright (c) 2026, Radek Cervinka, delphi.cz                                |
| All rights reserved.                                                         |
|                                                                              |
| Redistribution and use in source and binary forms, with or without           |
| modification, are permitted provided that the following conditions are met:  |
|                                                                              |
| Redistributions of source code must retain the above copyright notice, this  |
| list of conditions and the following disclaimer.                             |
|                                                                              |
| Redistributions in binary form must reproduce the above copyright notice,    |
| this list of conditions and the following disclaimer in the documentation    |
| and/or other materials provided with the distribution.                       |
|                                                                              |
| Neither the name of Radek Cervinka nor the names of its contributors may be  |
| used to endorse or promote products derived from this software without       |
| specific prior written permission.                                           |
|                                                                              |
| THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"  |
| AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE    |
| IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE   |
| ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE    |
| LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR          |
| CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF         |
| SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS     |
| INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN      |
| CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)      |
| ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE   |
| POSSIBILITY OF SUCH DAMAGE.                                                  |
|==============================================================================|
| Uses Ararat Synapse (Copyright (c) Lukas Gebauer, BSD-style license)         |
| and OpenSSL 3 (Apache License 2.0).                                          |
|==============================================================================}

unit SynHTTPWebBrokerBridge;

(* WebBroker bridge on Synapse (blcksock + ssl_openssl3) - replacement of TIdHTTPWebBrokerBridge.

   Architecture
   - Start binds the listening socket in the calling thread (errors are raised there).
   - A listener thread accepts connections and keeps them in a waiting room (WSAPoll) until
     the client sends the first data; connections without data for FirstDataTimeout are
     closed without ever occupying a worker (idle connection / slowloris protection).
     Connections with data are pushed into a bounded queue (TThreadedQueue). When the queue
     is full the connection is rejected (plain HTTP: "503 Service Unavailable", HTTPS: closed).
   - A watchdog (run by the listener) gives every worker a deadline for the current phase:
     TLS handshake, request header, request body / response (MinTransferRate). A connection
     that misses it is shut down, which also releases a worker blocked in recv or OpenSSL.
     The application code itself (dispatch) has no deadline.
   - A fixed pool of worker threads takes connections from the queue. Each connection
     carries exactly one request; the response always has "Connection: close".
   - HTTPS uses one shared SSL_CTX (TSynSSLServerContext): certificate and key are loaded
     once, TLS 1.2 is the minimum, TLS 1.3 is allowed and the OpenSSL server session cache
     works across connections. The stock TSSLOpenSSL3 would create a new SSL_CTX and load
     the key files again for every accepted connection.
   - Requests are dispatched through the global WebRequestHandler (Web.WebReq), so the web
     module pool is shared with any other bridge. This unit registers its own handler only
     when no other unit (e.g. IdHTTPWebBrokerBridge) has registered WebRequestHandlerProc.
   - The pool of web modules (WebRequestHandler.MaxConnections, default 32) is raised to
     PoolSize on Start when AdjustModulePool is True.
   - The request body is read completely before dispatch (limited by MaxContentLength),
     "Expect: 100-continue" and "Transfer-Encoding: chunked" requests are supported.
   - Small responses (header + body <= cIOBlock) are sent with a single send call so that
     Nagle / delayed ACK cannot delay them; TCP_NODELAY is set on accepted sockets by default.

   Events (OnLog, OnThreadStart, OnThreadStop, OnRequestDone) are called from the listener
   or worker threads, never from the main thread. *)

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.SyncObjs, System.Generics.Collections,
  Web.HTTPApp, Web.WebReq,
  blcksock, synsock, ssl_openssl3, ssl_openssl3_lib;

const
  cSynHTTPDefaultPoolSize = 32;
  cSynHTTPDefaultMaxQueue = 1000;

type
  ESynHTTPWebBrokerBridge = class(Exception);

  // Shared server-side OpenSSL context (one per bridge)
  TSynSSLServerContext = class
  private
    FCtx: PSSL_CTX;
    FPassword: AnsiString;
  public
    // ACertFile: PEM certificate (chain), AKeyFile: PEM/DER private key (RSA or EC),
    // AKeyPassword: password of an encrypted key, ACipherList: OpenSSL cipher list for TLS <= 1.2
    constructor Create(const ACertFile, AKeyFile, AKeyPassword: string; const ACipherList: string = '');
    destructor Destroy; override;
    property Ctx: PSSL_CTX read FCtx;
  end;

  // Synapse SSL plugin that accepts connections with the shared context
  TSynSSLServerPlugin = class(TSSLOpenSSL3)
  private
    FContext: TSynSSLServerContext;
  public
    function Accept: Boolean; override;
    property Context: TSynSSLServerContext read FContext write FContext;
  end;

  TSynHTTPWebBrokerBridge = class;

  // State of one accepted connection (one request)
  TSynHTTPConnection = class
  private
    FBridge: TSynHTTPWebBrokerBridge;
    FSock: TTCPBlockSocket;
    FUseSSL: Boolean;
    FMethod: string;
    FRawURI: string;
    FRawPath: string;
    FQuery: string;
    FVersion: string;
    FHeaders: TStringList;
    // body as one byte array: RawContent returns it without copying (large uploads)
    FBody: TBytes;
    FBodyLen: Int64;
    FBodyPos: Integer;
    FRemoteIP: string;
    FLocalPort: Integer;
    FResponseStarted: Boolean;
    FDrainOnClose: Boolean;
    FStatusCode: Integer;
    FBytesIn: Int64;
    FBytesOut: Int64;
    FWorker: TThread;
    FDeadlineAt: UInt64;
    // read timeout bounded by the deadline of the current phase: Synapse waits in select(),
    // which a shutdown() from the watchdog thread does not wake up
    function WaitMs: Integer;
    function ReadLine(out ALine: string): Boolean;
    function AppendFromSocket(ACount, AExpectedTotal: Int64): Boolean;
    function ReadChunkedBody(out AError: Integer): Boolean;
    procedure SplitURI;
    procedure SendContinue;
    procedure Drain;
  public
    constructor Create(ABridge: TSynHTTPWebBrokerBridge; ASocket: TSocket; AUseSSL: Boolean);
    destructor Destroy; override;
    // False = no request to process; AError <> 0 = HTTP status to send back
    function ReadRequest(out AError: Integer): Boolean;
    function Header(const AName: string): string;
    // watchdog deadline of the current phase in ms from now, 0 = none
    procedure SetDeadline(AMs: Int64);
    // deadline for transferring ABytes (HeaderTimeout + ABytes / MinTransferRate), 0 = none
    function TransferDeadline(ABytes: Int64): Int64;
    function SendRaw(const ABuffer; ACount: Integer): Boolean;
    procedure SendError(ACode: Integer; const AText: string = '');
    procedure Close;
    property Sock: TTCPBlockSocket read FSock;
    property UseSSL: Boolean read FUseSSL;
    property Method: string read FMethod;
    property RawURI: string read FRawURI;
    property RawPath: string read FRawPath;
    property Query: string read FQuery;
    property Version: string read FVersion;
    property Headers: TStringList read FHeaders;
    property Body: TBytes read FBody;
    function BodySize: Integer;
    function ReadBody(var ABuffer; ACount: Integer): Integer;
    property RemoteIP: string read FRemoteIP;
    property LocalPort: Integer read FLocalPort;
    property ResponseStarted: Boolean read FResponseStarted write FResponseStarted;
    property StatusCode: Integer read FStatusCode write FStatusCode;
    property BytesIn: Int64 read FBytesIn;
    property BytesOut: Int64 read FBytesOut;
  end;

  TSynHTTPAppRequest = class(TWebRequest)
  private
    FConn: TSynHTTPConnection;
    FPathInfo: string;
  protected
    function GetRawContent: TBytes; override;
    function GetStringVariable(Index: Integer): string; override;
    function GetDateVariable(Index: Integer): TDateTime; override;
    function GetIntegerVariable(Index: Integer): Int64; override;
    function GetRawPathInfo: string; override;
    function GetRemoteIP: string; override;
    procedure DoReadTotalContent; override;
  public
    constructor Create(AConn: TSynHTTPConnection);
    function ReadClient(var Buffer; Count: Integer): Integer; override;
    function ReadString(Count: Integer): string; override;
    function TranslateURI(const URI: string): string; override;
    function WriteClient(var Buffer; Count: Integer): Integer; override;
    function WriteString(const AString: string): Boolean; override;
    function WriteHeaders(StatusCode: Integer; const ReasonString, Headers: string): Boolean; override;
    function GetFieldByName(const Name: string): string; override;
    procedure ExtractAllHeaders(Strings: TStrings); override;
    property Connection: TSynHTTPConnection read FConn;
  end;

  TSynHTTPAppResponse = class(TWebResponse)
  private
    FConn: TSynHTTPConnection;
    FStrings: array[0..11] of string;
    FDates: array[0..2] of TDateTime;
    FContentLength: Int64;
    FContent: string;
    FStatusCode: Integer;
    FLogMessage: string;
    FSent: Boolean;
    function BuildHeader(ABodyLen: Int64; ANoBody: Boolean): string;
  protected
    function GetStringVariable(Index: Integer): string; override;
    procedure SetStringVariable(Index: Integer; const Value: string); override;
    function GetDateVariable(Index: Integer): TDateTime; override;
    procedure SetDateVariable(Index: Integer; const Value: TDateTime); override;
    function GetIntegerVariable(Index: Integer): Int64; override;
    procedure SetIntegerVariable(Index: Integer; Value: Int64); override;
    function GetContent: string; override;
    procedure SetContent(const Value: string); override;
    function GetStatusCode: Integer; override;
    procedure SetStatusCode(Value: Integer); override;
    function GetLogMessage: string; override;
    procedure SetLogMessage(const Value: string); override;
  public
    constructor Create(ARequest: TSynHTTPAppRequest; AConn: TSynHTTPConnection);
    procedure SendResponse; override;
    procedure SendRedirect(const URI: string); override;
    function Sent: Boolean; override;
  end;

  TSynHTTPRequestInfo = record
    RemoteIP: string;
    Method: string;
    Path: string;
    StatusCode: Integer;
    BytesIn: Int64;
    BytesOut: Int64;
    DurationMs: Double;
  end;

  TSynHTTPLogEvent = procedure(Sender: TObject; const AMsg: string) of object;
  TSynHTTPThreadEvent = procedure(Sender: TObject; AThread: TThread) of object;
  TSynHTTPRequestDoneEvent = procedure(Sender: TObject; const AInfo: TSynHTTPRequestInfo) of object;

  TSynHTTPWebBrokerBridge = class(TComponent)
  private
    FActive: Boolean;
    FStopping: Boolean;
    FBindIP: string;
    FDefaultPort: Integer;
    FPoolSize: Integer;
    FMaxQueue: Integer;
    FReadTimeout: Integer;
    FHandshakeTimeout: Integer;
    FFirstDataTimeout: Integer;
    FHeaderTimeout: Integer;
    FMinTransferRate: Integer;
    FMaxPending: Integer;
    FStopTimeout: Integer;
    FMaxHeaderSize: Integer;
    FMaxContentLength: Int64;
    FNoDelay: Boolean;
    FAdjustModulePool: Boolean;
    FServerSoftware: string;
    FUseSSL: Boolean;
    FCertFile: string;
    FKeyFile: string;
    FKeyPassword: string;
    FCipherList: string;
    FSSLContext: TSynSSLServerContext;
    FListener: TThread;
    FWorkers: TObjectList<TThread>;
    FQueue: TThreadedQueue<TSocket>;
    FLock: TCriticalSection;
    FAccepted: Int64;
    FRejected: Int64;
    FRequests: Int64;
    FErrors: Int64;
    FFirstDataTimeouts: Int64;
    FWatchdogAborts: Int64;
    FPending: Integer;
    FBusy: Integer;
    FOnLog: TSynHTTPLogEvent;
    FOnThreadStart: TSynHTTPThreadEvent;
    FOnThreadStop: TSynHTTPThreadEvent;
    FOnRequestDone: TSynHTTPRequestDoneEvent;
    procedure SetActive(const Value: Boolean);
    procedure Start;
    procedure Stop;
    procedure AbortActiveConnections;
    procedure EnqueueSocket(ASocket: TSocket);
    procedure CheckWatchdog;
    procedure RejectSocket(ASocket: TSocket);
    procedure ProcessConnection(ASocket: TSocket; AWorker: TThread);
    procedure DispatchRequest(AConn: TSynHTTPConnection);
    function GetQueueLength: Integer;
  protected
    procedure DoLog(const AMsg: string);
  public
    constructor Create(AOwner: TComponent); override;
    destructor Destroy; override;

    property Active: Boolean read FActive write SetActive;
    property BindIP: string read FBindIP write FBindIP;                        // default 0.0.0.0
    property DefaultPort: Integer read FDefaultPort write FDefaultPort;
    property PoolSize: Integer read FPoolSize write FPoolSize;                 // worker threads
    property MaxQueue: Integer read FMaxQueue write FMaxQueue;                 // accepted, waiting connections
    property ReadTimeout: Integer read FReadTimeout write FReadTimeout;        // ms, also socket send/recv timeout
    property HandshakeTimeout: Integer read FHandshakeTimeout write FHandshakeTimeout; // ms, whole TLS handshake
    property FirstDataTimeout: Integer read FFirstDataTimeout write FFirstDataTimeout; // ms in the waiting room, 0 = off
    property HeaderTimeout: Integer read FHeaderTimeout write FHeaderTimeout;  // ms, whole request line + header
    property MinTransferRate: Integer read FMinTransferRate write FMinTransferRate; // B/s for body and response, 0 = off
    property MaxPending: Integer read FMaxPending write FMaxPending;          // connections in the waiting room
    property StopTimeout: Integer read FStopTimeout write FStopTimeout;        // ms, grace period of Stop
    property MaxHeaderSize: Integer read FMaxHeaderSize write FMaxHeaderSize;  // request line + headers
    property MaxContentLength: Int64 read FMaxContentLength write FMaxContentLength; // 0 = unlimited
    property NoDelay: Boolean read FNoDelay write FNoDelay;                    // TCP_NODELAY on accepted sockets
    property AdjustModulePool: Boolean read FAdjustModulePool write FAdjustModulePool;
    property ServerSoftware: string read FServerSoftware write FServerSoftware;

    property UseSSL: Boolean read FUseSSL write FUseSSL;
    property CertFile: string read FCertFile write FCertFile;
    property KeyFile: string read FKeyFile write FKeyFile;
    property KeyPassword: string read FKeyPassword write FKeyPassword;
    property CipherList: string read FCipherList write FCipherList;

    // statistics (thread-safe reads)
    property AcceptedCount: Int64 read FAccepted;
    property RejectedCount: Int64 read FRejected;
    property FirstDataTimeoutCount: Int64 read FFirstDataTimeouts;
    property WatchdogAbortCount: Int64 read FWatchdogAborts;
    property PendingCount: Integer read FPending;
    property RequestCount: Int64 read FRequests;
    property ErrorCount: Int64 read FErrors;
    property BusyWorkers: Integer read FBusy;
    property QueueLength: Integer read GetQueueLength;

    property OnLog: TSynHTTPLogEvent read FOnLog write FOnLog;
    property OnThreadStart: TSynHTTPThreadEvent read FOnThreadStart write FOnThreadStart;
    property OnThreadStop: TSynHTTPThreadEvent read FOnThreadStop write FOnThreadStop;
    property OnRequestDone: TSynHTTPRequestDoneEvent read FOnRequestDone write FOnRequestDone;
  end;

function HTTPStatusText(ACode: Integer): string;
function HTTPDateUTC(const AUtc: TDateTime): string;

implementation

uses
  System.Math, System.StrUtils, System.DateUtils, System.NetEncoding, System.Diagnostics;

const
  cIOBlock = 64 * 1024;
  cPopTimeout = 200;
  cAcceptWait = 200;
  cDrainTimeout = 2000;
  cDrainMaxBytes = 16 * 1024 * 1024;
  cCRLF = #13#10;
  SSL_FILETYPE_PEM = 1;
  SSL_FILETYPE_ASN1 = 2;

type
  TWebRequestHandlerAccess = class(TWebRequestHandler);

  // WSAPOLLFD (winsock2.h); fd is SOCKET = UINT_PTR on both platforms
  TWSAPollFD = record
    fd: NativeUInt;
    events: SmallInt;
    revents: SmallInt;
  end;

  TSynPendingSocket = record
    Sock: TSocket;
    Since: UInt64;
  end;

  TSynListenerThread = class(TThread)
  private
    FBridge: TSynHTTPWebBrokerBridge;
    FSock: TTCPBlockSocket;
  protected
    procedure Execute; override;
  public
    constructor Create(ABridge: TSynHTTPWebBrokerBridge; ASock: TTCPBlockSocket);
    destructor Destroy; override;
  end;

  TSynWorkerThread = class(TThread)
  private
    FBridge: TSynHTTPWebBrokerBridge;
    FCurrent: TSocket;   // guarded by FBridge.FLock
    FDeadline: UInt64;   // guarded by FBridge.FLock, 0 = none
    FAborted: Boolean;   // guarded by FBridge.FLock
  protected
    procedure Execute; override;
  public
    constructor Create(ABridge: TSynHTTPWebBrokerBridge);
  end;

  TSynHTTPWebBrokerBridgeRequestHandler = class(TWebRequestHandler)
  public
    constructor Create(AOwner: TComponent); override;
    destructor Destroy; override;
  end;

const
  POLLERR = $0001;
  POLLHUP = $0002;
  POLLNVAL = $0004;
  POLLRDNORM = $0100;

function WSAPoll(fdArray: Pointer; fds: Cardinal; timeout: Integer): Integer; stdcall; external 'ws2_32.dll' name 'WSAPoll';

var
  GSynHTTPWebBrokerBridgeRequestHandler: TSynHTTPWebBrokerBridgeRequestHandler = nil;
  // Not imported by ssl_openssl3_lib
  GSslCtxUpRef: function(ctx: PSSL_CTX): Integer; cdecl = nil;
  GSslCtxUsePrivateKeyFile: function(ctx: PSSL_CTX; const AFile: PAnsiChar; AType: Integer): Integer; cdecl = nil;

{ helpers }

function HTTPStatusText(ACode: Integer): string;
begin
  case ACode of
    100: Result := 'Continue';
    101: Result := 'Switching Protocols';
    200: Result := 'OK';
    201: Result := 'Created';
    202: Result := 'Accepted';
    204: Result := 'No Content';
    206: Result := 'Partial Content';
    301: Result := 'Moved Permanently';
    302: Result := 'Found';
    303: Result := 'See Other';
    304: Result := 'Not Modified';
    307: Result := 'Temporary Redirect';
    308: Result := 'Permanent Redirect';
    400: Result := 'Bad Request';
    401: Result := 'Unauthorized';
    403: Result := 'Forbidden';
    404: Result := 'Not Found';
    405: Result := 'Method Not Allowed';
    406: Result := 'Not Acceptable';
    408: Result := 'Request Timeout';
    409: Result := 'Conflict';
    410: Result := 'Gone';
    411: Result := 'Length Required';
    412: Result := 'Precondition Failed';
    413: Result := 'Payload Too Large';
    414: Result := 'URI Too Long';
    415: Result := 'Unsupported Media Type';
    417: Result := 'Expectation Failed';
    422: Result := 'Unprocessable Entity';
    429: Result := 'Too Many Requests';
    431: Result := 'Request Header Fields Too Large';
    500: Result := 'Internal Server Error';
    501: Result := 'Not Implemented';
    502: Result := 'Bad Gateway';
    503: Result := 'Service Unavailable';
    504: Result := 'Gateway Timeout';
    505: Result := 'HTTP Version Not Supported';
  else
    case ACode div 100 of
      1: Result := 'Informational';
      2: Result := 'Success';
      3: Result := 'Redirection';
      4: Result := 'Client Error';
    else
      Result := 'Server Error';
    end;
  end;
end;

function HTTPDateUTC(const AUtc: TDateTime): string;
const
  cDays: array[1..7] of string = ('Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat');
  cMonths: array[1..12] of string = ('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec');
var
  Y, M, D, H, N, S, MS: Word;
begin
  DecodeDateTime(AUtc, Y, M, D, H, N, S, MS);
  Result := Format('%s, %.2d %s %.4d %.2d:%.2d:%.2d GMT', [cDays[DayOfWeek(AUtc)], D, cMonths[M], Y, H, N, S]);
end;

function NowUTC: TDateTime;
begin
  Result := TTimeZone.Local.ToUniversalTime(Now);
end;

function IsValidUTF8(const S: RawByteString): Boolean;
var
  I, L, N: Integer;
  B: Byte;
begin
  I := 1;
  L := Length(S);
  while I <= L do
  begin
    B := Byte(S[I]);
    if B < $80 then
      N := 0
    else if (B and $E0) = $C0 then
      N := 1
    else if (B and $F0) = $E0 then
      N := 2
    else if (B and $F8) = $F0 then
      N := 3
    else
      Exit(False);
    if I + N > L then
      Exit(False);
    while N > 0 do
    begin
      Inc(I);
      if (Byte(S[I]) and $C0) <> $80 then
        Exit(False);
      Dec(N);
    end;
    Inc(I);
  end;
  Result := True;
end;

// Header text: UTF-8 when valid, otherwise ISO-8859-1 (lossless)
function DecodeHeaderText(const S: RawByteString): string;
var
  I: Integer;
  Ascii: Boolean;
begin
  Ascii := True;
  for I := 1 to Length(S) do
    if Byte(S[I]) >= $80 then
    begin
      Ascii := False;
      Break;
    end;
  if Ascii or not IsValidUTF8(S) then
  begin
    SetLength(Result, Length(S));
    for I := 1 to Length(S) do
      Result[I] := Char(Byte(S[I]));
  end
  else
    Result := UTF8ToString(S);
end;

function DecodeURLPath(const S: string): string;
begin
  if (Pos('%', S) = 0) and (Pos('+', S) = 0) then
    Exit(S);
  try
    Result := TNetEncoding.URL.Decode(S);
  except
    Result := S;
  end;
end;

// Encoding from "charset=" of a content type; AOwned = caller must free the result
function EncodingOfContentType(const AContentType: string; out AOwned: Boolean): TEncoding;
var
  P: Integer;
  CS: string;
begin
  AOwned := False;
  Result := TEncoding.UTF8;
  P := Pos('charset=', LowerCase(AContentType));
  if P = 0 then
    Exit;
  CS := Trim(Copy(AContentType, P + 8, MaxInt));
  P := Pos(';', CS);
  if P > 0 then
    CS := Trim(Copy(CS, 1, P - 1));
  CS := CS.DeQuotedString('"');
  if (CS = '') or SameText(CS, 'utf-8') or SameText(CS, 'utf8') then
    Exit;
  try
    Result := TEncoding.GetEncoding(CS);
    AOwned := not TEncoding.IsStandardEncoding(Result);
  except
    Result := TEncoding.UTF8;
    AOwned := False;
  end;
end;

function SSLErrorText: string;
var
  E: Integer;
  Buf: AnsiString;
begin
  Result := '';
  repeat
    E := ErrGetError;
    if E = 0 then
      Break;
    SetLength(Buf, 256);
    ErrErrorString(E, Buf, Length(Buf));
    if Result <> '' then
      Result := Result + '; ';
    Result := Result + string(Buf);
  until False;
  if Result = '' then
    Result := 'unknown OpenSSL error';
end;

function SynPasswordCallback(buf: PAnsiChar; size: Integer; rwflag: Integer; userdata: Pointer): Integer; cdecl;
var
  P: AnsiString;
begin
  P := TSynSSLServerContext(userdata).FPassword;
  if Length(P) > size - 1 then
    SetLength(P, size - 1);
  Result := Length(P);
  if Result > 0 then
    Move(P[1], buf^, Result);
  buf[Result] := #0;
end;

{ TSynSSLServerContext }

constructor TSynSSLServerContext.Create(const ACertFile, AKeyFile, AKeyPassword, ACipherList: string);
var
  S: AnsiString;
begin
  inherited Create;
  if not InitSSLInterface then
    raise ESynHTTPWebBrokerBridge.CreateFmt('OpenSSL library not loaded (%s, %s)', [DLLSSLName, DLLUtilName]);
  if not Assigned(GSslCtxUpRef) then
    @GSslCtxUpRef := GetProcAddress(HMODULE(SSLLibHandle), 'SSL_CTX_up_ref');
  if not Assigned(GSslCtxUsePrivateKeyFile) then
    @GSslCtxUsePrivateKeyFile := GetProcAddress(HMODULE(SSLLibHandle), 'SSL_CTX_use_PrivateKey_file');
  if not Assigned(GSslCtxUpRef) or not Assigned(GSslCtxUsePrivateKeyFile) then
    raise ESynHTTPWebBrokerBridge.Create('OpenSSL 3 required (SSL_CTX_up_ref / SSL_CTX_use_PrivateKey_file not found)');
  if not FileExists(ACertFile) then
    raise ESynHTTPWebBrokerBridge.CreateFmt('Certificate file not found: %s', [ACertFile]);
  if not FileExists(AKeyFile) then
    raise ESynHTTPWebBrokerBridge.CreateFmt('Key file not found: %s', [AKeyFile]);

  FPassword := AnsiString(AKeyPassword);
  ErrClearError;
  FCtx := SslCtxNew(SslMethodTLS);
  if FCtx = nil then
    raise ESynHTTPWebBrokerBridge.Create('SSL_CTX_new: ' + SSLErrorText);
  try
    SslCtxCtrl(FCtx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, nil);
    if ACipherList <> '' then
    begin
      S := AnsiString(ACipherList);
      if SslCtxSetCipherList(FCtx, S) <> 1 then
        raise ESynHTTPWebBrokerBridge.Create('SSL_CTX_set_cipher_list: ' + SSLErrorText);
    end;
    SslCtxSetDefaultPasswdCb(FCtx, @SynPasswordCallback);
    SslCtxSetDefaultPasswdCbUserdata(FCtx, Self);
    if SslCtxUseCertificateChainFile(FCtx, AnsiString(ACertFile)) <> 1 then
      raise ESynHTTPWebBrokerBridge.CreateFmt('Cannot load certificate %s: %s', [ACertFile, SSLErrorText]);
    S := AnsiString(AKeyFile);
    if GSslCtxUsePrivateKeyFile(FCtx, PAnsiChar(S), SSL_FILETYPE_PEM) <> 1 then
    begin
      ErrClearError;
      if GSslCtxUsePrivateKeyFile(FCtx, PAnsiChar(S), SSL_FILETYPE_ASN1) <> 1 then
        raise ESynHTTPWebBrokerBridge.CreateFmt('Cannot load private key %s: %s', [AKeyFile, SSLErrorText]);
    end;
    if SslCtxCheckPrivateKeyFile(FCtx) <> 1 then
      raise ESynHTTPWebBrokerBridge.Create('Private key does not match the certificate: ' + SSLErrorText);
  except
    SslCtxFree(FCtx);
    FCtx := nil;
    raise;
  end;
end;

destructor TSynSSLServerContext.Destroy;
begin
  // connections still alive hold their own reference (SSL_CTX_up_ref)
  if FCtx <> nil then
    SslCtxFree(FCtx);
  FCtx := nil;
  inherited;
end;

{ TSynSSLServerPlugin }

function TSynSSLServerPlugin.Accept: Boolean;
var
  X: Integer;
begin
  if FContext = nil then
    Exit(inherited Accept);
  Result := False;
  if FSocket.Socket = INVALID_SOCKET then
    Exit;
  DeInit;
  FLastError := 0;
  FLastErrorDesc := '';
  // the reference is released by DeInit (SSL_CTX_free)
  if GSslCtxUpRef(FContext.Ctx) <> 1 then
  begin
    FLastError := -1;
    FLastErrorDesc := 'SSL_CTX_up_ref failed';
    Exit;
  end;
  Fctx := FContext.Ctx;
  FSsl := SslNew(Fctx);
  if FSsl = nil then
  begin
    SSLCheck;
    Exit;
  end;
  if SslSetFd(FSsl, FSocket.Socket) < 1 then
  begin
    SSLCheck;
    Exit;
  end;
  X := SslAccept(FSsl);
  if X < 1 then
  begin
    SSLCheck;
    Exit;
  end;
  FSSLEnabled := True;
  Result := True;
end;

{ TSynHTTPConnection }

constructor TSynHTTPConnection.Create(ABridge: TSynHTTPWebBrokerBridge; ASocket: TSocket; AUseSSL: Boolean);
begin
  inherited Create;
  FBridge := ABridge;
  FUseSSL := AUseSSL;
  if AUseSSL then
    FSock := TTCPBlockSocket.CreateWithSSL(TSynSSLServerPlugin)
  else
    FSock := TTCPBlockSocket.Create;
  FSock.Socket := ASocket;
  FRemoteIP := FSock.GetRemoteSinIP;
  FLocalPort := FSock.GetLocalSinPort;
  FHeaders := TStringList.Create;
  FHeaders.NameValueSeparator := ':';
  FHeaders.CaseSensitive := False;
  FStatusCode := 0;
end;

destructor TSynHTTPConnection.Destroy;
begin
  FSock.Free;
  FHeaders.Free;
  inherited;
end;

function TSynHTTPConnection.ReadLine(out ALine: string): Boolean;
var
  S: AnsiString;
begin
  S := FSock.RecvTerminated(WaitMs, #10);
  Result := FSock.LastError = 0;
  if Result then
  begin
    Inc(FBytesIn, Length(S) + 1);
    if (S <> '') and (S[Length(S)] = #13) then
      SetLength(S, Length(S) - 1);
    ALine := DecodeHeaderText(RawByteString(S));
  end
  else
    ALine := '';
end;

function TSynHTTPConnection.Header(const AName: string): string;
var
  I: Integer;
begin
  I := FHeaders.IndexOfName(AName);
  if I >= 0 then
    Result := Trim(FHeaders.ValueFromIndex[I])
  else
    Result := '';
end;

procedure TSynHTTPConnection.SplitURI;
var
  U: string;
  P: Integer;
begin
  U := FRawURI;
  // absolute-form (proxy style) -> origin-form
  if StartsText('http://', U) or StartsText('https://', U) then
  begin
    P := PosEx('/', U, Pos('//', U) + 2);
    if P = 0 then
      U := '/'
    else
      U := Copy(U, P, MaxInt);
  end;
  P := Pos('#', U);
  if P > 0 then
    SetLength(U, P - 1);
  P := Pos('?', U);
  if P > 0 then
  begin
    FRawPath := Copy(U, 1, P - 1);
    FQuery := Copy(U, P + 1, MaxInt);
  end
  else
  begin
    FRawPath := U;
    FQuery := '';
  end;
end;

procedure TSynHTTPConnection.SendContinue;
const
  cContinue: AnsiString = 'HTTP/1.1 100 Continue'#13#10#13#10;
begin
  SendRaw(cContinue[1], Length(cContinue));
end;

// Appends ACount bytes from the socket to FBody; the buffer grows with the received data,
// so a client announcing a huge Content-Length cannot allocate memory without sending it
function TSynHTTPConnection.AppendFromSocket(ACount, AExpectedTotal: Int64): Boolean;
var
  N, Got: Integer;
  NewCap: Int64;
begin
  while ACount > 0 do
  begin
    N := Integer(Min(ACount, Int64(cIOBlock)));
    if Length(FBody) < FBodyLen + N then
    begin
      // doubling, but never above the announced Content-Length (no final reallocation)
      NewCap := Max(FBodyLen + N, Int64(Length(FBody)) * 2);
      if (AExpectedTotal > 0) and (NewCap > AExpectedTotal) then
        NewCap := Max(AExpectedTotal, FBodyLen + N);
      SetLength(FBody, NewCap);
    end;
    Got := FSock.RecvBufferEx(@FBody[FBodyLen], N, WaitMs);
    if FSock.LastError <> 0 then
      Exit(False);
    Inc(FBodyLen, Got);
    Inc(FBytesIn, Got);
    Dec(ACount, Got);
  end;
  Result := True;
end;

function TSynHTTPConnection.ReadChunkedBody(out AError: Integer): Boolean;
var
  Line: string;
  P: Integer;
  Size: Int64;
begin
  Result := False;
  AError := 0;
  while True do
  begin
    if not ReadLine(Line) then
      Exit;
    P := Pos(';', Line);
    if P > 0 then
      SetLength(Line, P - 1);
    if not TryStrToInt64('$' + Trim(Line), Size) or (Size < 0) then
    begin
      AError := 400;
      Exit;
    end;
    if Size = 0 then
    begin
      // optional trailer fields up to the empty line
      repeat
        if not ReadLine(Line) then
          Exit;
      until Line = '';
      Break;
    end;
    if (FBridge.FMaxContentLength > 0) and (FBodyLen + Size > FBridge.FMaxContentLength) then
    begin
      AError := 413;
      FDrainOnClose := True;
      Exit;
    end;
    SetDeadline(TransferDeadline(Size));
    if not AppendFromSocket(Size, 0) then
      Exit;
    if not ReadLine(Line) then
      Exit;
    if Line <> '' then
    begin
      AError := 400;
      Exit;
    end;
  end;
  Result := True;
end;

function TSynHTTPConnection.ReadRequest(out AError: Integer): Boolean;
var
  Line, Rest, TE, CL, Expect: string;
  P, Total, Empty: Integer;
  Len: Int64;
  Start: UInt64;
begin
  Result := False;
  AError := 0;
  Start := GetTickCount64;

  // request line; a few leading empty lines are tolerated (RFC 7230 3.5)
  Empty := 0;
  repeat
    if not ReadLine(Line) then
    begin
      if FSock.LastError = WSAENOBUFS then
        AError := 414;
      Exit; // client sent nothing / disconnected / timeout -> just close
    end;
    Inc(Empty);
  until (Line <> '') or (Empty > 4);
  P := Pos(' ', Line);
  if P < 2 then
  begin
    AError := 400;
    Exit;
  end;
  FMethod := Copy(Line, 1, P - 1);
  Rest := Copy(Line, P + 1, MaxInt);
  P := LastDelimiter(' ', Rest);
  if P < 2 then
  begin
    AError := 400;
    Exit;
  end;
  FRawURI := Trim(Copy(Rest, 1, P - 1));
  FVersion := Copy(Rest, P + 1, MaxInt);
  if (FRawURI = '') or not StartsText('HTTP/', FVersion) then
  begin
    AError := 400;
    Exit;
  end;
  if not StartsText('HTTP/1.', FVersion) then
  begin
    AError := 505;
    Exit;
  end;

  // header fields
  Total := Length(Line);
  while True do
  begin
    if not ReadLine(Line) then
    begin
      if FSock.LastError = WSAENOBUFS then
        AError := 431
      else if FSock.LastError = WSAETIMEDOUT then
        AError := 408;
      Exit;
    end;
    if Line = '' then
      Break;
    Inc(Total, Length(Line) + 2);
    if Total > FBridge.FMaxHeaderSize then
    begin
      AError := 431;
      Exit;
    end;
    // the watchdog closes the connection at HeaderTimeout; this only answers a client
    // that is still sending lines after it
    if GetTickCount64 - Start > UInt64(FBridge.FHeaderTimeout) then
    begin
      AError := 408;
      Exit;
    end;
    if CharInSet(Line[1], [' ', #9]) then
    begin
      // obsolete line folding
      if FHeaders.Count = 0 then
      begin
        AError := 400;
        Exit;
      end;
      FHeaders[FHeaders.Count - 1] := FHeaders[FHeaders.Count - 1] + ' ' + Trim(Line);
      Continue;
    end;
    P := Pos(':', Line);
    if P < 2 then
    begin
      AError := 400;
      Exit;
    end;
    FHeaders.Add(Trim(Copy(Line, 1, P - 1)) + ': ' + Trim(Copy(Line, P + 1, MaxInt)));
  end;
  SplitURI;

  // message body
  TE := Header('Transfer-Encoding');
  CL := Header('Content-Length');
  Expect := Header('Expect');
  if (TE <> '') and not SameText(TE, 'identity') then
  begin
    if not ContainsText(TE, 'chunked') then
    begin
      AError := 501;
      Exit;
    end;
    if SameText(Expect, '100-continue') then
      SendContinue;
    if not ReadChunkedBody(AError) then
      Exit;
  end
  else if CL <> '' then
  begin
    if not TryStrToInt64(CL, Len) or (Len < 0) then
    begin
      AError := 400;
      Exit;
    end;
    if (FBridge.FMaxContentLength > 0) and (Len > FBridge.FMaxContentLength) then
    begin
      AError := 413;
      FDrainOnClose := True;
      Exit;
    end;
    if (Len > 0) and SameText(Expect, '100-continue') then
      SendContinue;
    SetDeadline(TransferDeadline(Len));
    if not AppendFromSocket(Len, Len) then
    begin
      if FSock.LastError = WSAETIMEDOUT then
        AError := 408;
      Exit;
    end;
  end;
  if Length(FBody) <> FBodyLen then
    SetLength(FBody, FBodyLen);
  FBodyPos := 0;
  Result := True;
end;

procedure TSynHTTPConnection.SetDeadline(AMs: Int64);
var
  D: UInt64;
begin
  if FWorker = nil then
    Exit;
  if AMs <= 0 then
    D := 0
  else
    D := GetTickCount64 + UInt64(AMs);
  FDeadlineAt := D;
  FBridge.FLock.Enter;
  try
    TSynWorkerThread(FWorker).FDeadline := D;
  finally
    FBridge.FLock.Leave;
  end;
end;

function TSynHTTPConnection.WaitMs: Integer;
var
  NowT: UInt64;
begin
  Result := FBridge.FReadTimeout;
  if FDeadlineAt = 0 then
    Exit;
  NowT := GetTickCount64;
  if NowT >= FDeadlineAt then
    Exit(1);
  Result := Integer(Min(UInt64(Result), FDeadlineAt - NowT));
end;

function TSynHTTPConnection.TransferDeadline(ABytes: Int64): Int64;
begin
  if FBridge.FMinTransferRate <= 0 then
    Result := 0
  else
    Result := Int64(FBridge.FHeaderTimeout) + ABytes * 1000 div FBridge.FMinTransferRate;
end;

function TSynHTTPConnection.BodySize: Integer;
begin
  Result := Length(FBody);
end;

function TSynHTTPConnection.ReadBody(var ABuffer; ACount: Integer): Integer;
begin
  Result := Min(ACount, Length(FBody) - FBodyPos);
  if Result <= 0 then
    Exit(0);
  Move(FBody[FBodyPos], ABuffer, Result);
  Inc(FBodyPos, Result);
end;

function TSynHTTPConnection.SendRaw(const ABuffer; ACount: Integer): Boolean;
begin
  if ACount <= 0 then
    Exit(True);
  FSock.SendBuffer(@ABuffer, ACount);
  Result := FSock.LastError = 0;
  if Result then
    Inc(FBytesOut, ACount);
end;

procedure TSynHTTPConnection.SendError(ACode: Integer; const AText: string);
var
  BodyText: string;
  Data: TBytes;
begin
  if FResponseStarted then
    Exit;
  FResponseStarted := True;
  FStatusCode := ACode;
  if AText <> '' then
    BodyText := AText
  else
    BodyText := Format('%d %s', [ACode, HTTPStatusText(ACode)]);
  Data := TEncoding.UTF8.GetBytes(BodyText);
  Data := TEncoding.UTF8.GetBytes(Format(
    'HTTP/1.1 %d %s'#13#10'Date: %s'#13#10'Server: %s'#13#10 +
    'Content-Type: text/plain; charset=utf-8'#13#10'Content-Length: %d'#13#10'Connection: close'#13#10#13#10,
    [ACode, HTTPStatusText(ACode), HTTPDateUTC(NowUTC), FBridge.FServerSoftware, Length(Data)])) + Data;
  SendRaw(Data[0], Length(Data));
end;

// Reads and discards unread request data before closing, otherwise closesocket would
// send RST and the client might lose the response (e.g. 413 sent before the body was read)
procedure TSynHTTPConnection.Drain;
var
  Start: UInt64;
  Total: Int64;
  S: AnsiString;
begin
  Start := GetTickCount64;
  Total := 0;
  while (GetTickCount64 - Start < cDrainTimeout) and (Total < cDrainMaxBytes) do
  begin
    S := FSock.RecvPacket(200);
    if FSock.LastError <> 0 then
      Break;
    Inc(Total, Length(S));
  end;
end;

procedure CloseWithoutPurge(ASock: TTCPBlockSocket);
begin
  // TTCPBlockSocket.CloseSocket calls Purge, which starts with Sleep(1) = one timer tick
  // (~15.6 ms on Windows) for every connection; close the same way without it
  if ASock.Socket = INVALID_SOCKET then
    Exit;
  if ASock.SSL.SSLEnabled then
    ASock.SSL.Shutdown;
  synsock.Shutdown(ASock.Socket, 1); // SD_SEND: FIN right after the response
  ASock.AbortSocket;                 // closesocket
end;

procedure TSynHTTPConnection.Close;
begin
  if FDrainOnClose then
    Drain;
  CloseWithoutPurge(FSock);
end;

{ TSynHTTPAppRequest }

constructor TSynHTTPAppRequest.Create(AConn: TSynHTTPConnection);
begin
  // must be set before inherited Create (it reads Method through GetStringVariable)
  FConn := AConn;
  FPathInfo := DecodeURLPath(AConn.RawPath);
  inherited Create;
end;

function TSynHTTPAppRequest.GetRawContent: TBytes;
begin
  // shared reference (no copy); the request body must be treated as read-only
  Result := FConn.Body;
end;

function TSynHTTPAppRequest.GetStringVariable(Index: Integer): string;
var
  H: string;
  P: Integer;
begin
  case Index of
    0: Result := FConn.Method;
    1: Result := FConn.Version;
    2: Result := '';                       // URL: root, as the Indy bridge and ISAPI
    3: Result := FConn.Query;
    4, 5: Result := FPathInfo;
    6: Result := FConn.Header('Cache-Control');
    7: Result := FConn.Header('Date');
    8: Result := FConn.Header('Accept');
    9: Result := FConn.Header('From');
    10:
      begin
        H := FConn.Header('Host');
        if StartsText('[', H) then
        begin
          P := Pos(']', H);
          if P > 0 then
            SetLength(H, P);
        end
        else
        begin
          P := Pos(':', H);
          if P > 0 then
            SetLength(H, P - 1);
        end;
        Result := H;
      end;
    11: Result := FConn.Header('If-Modified-Since');
    12: Result := FConn.Header('Referer');
    13: Result := FConn.Header('User-Agent');
    14: Result := FConn.Header('Content-Encoding');
    15: Result := FConn.Header('Content-Type');
    16: Result := IntToStr(FConn.BodySize);
    17: Result := FConn.Header('Content-Version');
    18: Result := FConn.Header('Derived-From');
    19: Result := FConn.Header('Expires');
    20: Result := FConn.Header('Title');
    21, 22: Result := FConn.RemoteIP;
    23: Result := '';
    24: Result := IntToStr(GetIntegerVariable(24));
    25: Result := TEncoding.UTF8.GetString(GetRawContent);
    26: Result := FConn.Header('Connection');
    27: Result := FConn.Header('Cookie');
    28: Result := FConn.Header('Authorization');
  else
    Result := '';
  end;
end;

function TSynHTTPAppRequest.GetDateVariable(Index: Integer): TDateTime;
var
  S: string;
begin
  S := GetStringVariable(Index);
  Result := -1;
  if S <> '' then
    try
      Result := ParseDate(S);
    except
      Result := -1;
    end;
end;

function TSynHTTPAppRequest.GetIntegerVariable(Index: Integer): Int64;
var
  H: string;
  P: Integer;
begin
  case Index of
    16: Result := FConn.BodySize;
    24:
      begin
        H := FConn.Header('Host');
        P := LastDelimiter(':]', H);
        if (P > 0) and (H[P] = ':') then
          Result := StrToInt64Def(Copy(H, P + 1, MaxInt), FConn.LocalPort)
        else
          Result := FConn.LocalPort;
      end;
  else
    Result := StrToInt64Def(GetStringVariable(Index), -1);
  end;
end;

function TSynHTTPAppRequest.GetRawPathInfo: string;
begin
  Result := FConn.RawPath;
end;

function TSynHTTPAppRequest.GetRemoteIP: string;
begin
  Result := FConn.RemoteIP;
end;

procedure TSynHTTPAppRequest.DoReadTotalContent;
begin
  // the body is already read completely before dispatch
end;

function TSynHTTPAppRequest.ReadClient(var Buffer; Count: Integer): Integer;
begin
  Result := FConn.ReadBody(Buffer, Count);
end;

function TSynHTTPAppRequest.ReadString(Count: Integer): string;
var
  B: TBytes;
begin
  SetLength(B, Count);
  if Count > 0 then
    SetLength(B, FConn.ReadBody(B[0], Count));
  Result := TEncoding.UTF8.GetString(B);
end;

function TSynHTTPAppRequest.TranslateURI(const URI: string): string;
begin
  Result := URI;
end;

function TSynHTTPAppRequest.WriteClient(var Buffer; Count: Integer): Integer;
begin
  FConn.ResponseStarted := True;
  if FConn.SendRaw(Buffer, Count) then
    Result := Count
  else
    Result := -1;
end;

function TSynHTTPAppRequest.WriteString(const AString: string): Boolean;
var
  B: TBytes;
begin
  B := TEncoding.UTF8.GetBytes(AString);
  FConn.ResponseStarted := True;
  Result := (Length(B) = 0) or FConn.SendRaw(B[0], Length(B));
end;

function TSynHTTPAppRequest.WriteHeaders(StatusCode: Integer; const ReasonString, Headers: string): Boolean;
var
  H: string;
begin
  FConn.StatusCode := StatusCode;
  H := Headers;
  if (H <> '') and not EndsText(cCRLF, H) then
    H := H + cCRLF;
  Result := WriteString(Format('HTTP/1.1 %d %s', [StatusCode, ReasonString]) + cCRLF + H + cCRLF);
end;

function TSynHTTPAppRequest.GetFieldByName(const Name: string): string;
begin
  Result := FConn.Header(Name);
end;

procedure TSynHTTPAppRequest.ExtractAllHeaders(Strings: TStrings);
begin
  Strings.Assign(FConn.Headers);
end;

{ TSynHTTPAppResponse }

constructor TSynHTTPAppResponse.Create(ARequest: TSynHTTPAppRequest; AConn: TSynHTTPConnection);
begin
  inherited Create(ARequest);
  FConn := AConn;
  FStatusCode := 200;
  FDates[0] := -1;
  FDates[1] := -1;
  FDates[2] := -1;
  FContentLength := -1;
  FStrings[2] := AConn.FBridge.FServerSoftware;
end;

function TSynHTTPAppResponse.GetStringVariable(Index: Integer): string;
begin
  if Index = 0 then
    Result := 'HTTP/1.1'
  else if (Index > 0) and (Index <= High(FStrings)) then
    Result := FStrings[Index]
  else
    Result := '';
end;

procedure TSynHTTPAppResponse.SetStringVariable(Index: Integer; const Value: string);
begin
  if (Index > 0) and (Index <= High(FStrings)) then
    FStrings[Index] := Value;
end;

function TSynHTTPAppResponse.GetDateVariable(Index: Integer): TDateTime;
begin
  if (Index >= 0) and (Index <= High(FDates)) then
    Result := FDates[Index]
  else
    Result := -1;
end;

procedure TSynHTTPAppResponse.SetDateVariable(Index: Integer; const Value: TDateTime);
begin
  if (Index >= 0) and (Index <= High(FDates)) then
    FDates[Index] := Value;
end;

function TSynHTTPAppResponse.GetIntegerVariable(Index: Integer): Int64;
begin
  if Index = 0 then
    Result := FContentLength
  else
    Result := -1;
end;

procedure TSynHTTPAppResponse.SetIntegerVariable(Index: Integer; Value: Int64);
begin
  if Index = 0 then
    FContentLength := Value;
end;

function TSynHTTPAppResponse.GetContent: string;
begin
  Result := FContent;
end;

procedure TSynHTTPAppResponse.SetContent(const Value: string);
begin
  FContent := Value;
end;

function TSynHTTPAppResponse.GetStatusCode: Integer;
begin
  Result := FStatusCode;
end;

procedure TSynHTTPAppResponse.SetStatusCode(Value: Integer);
begin
  FStatusCode := Value;
end;

function TSynHTTPAppResponse.GetLogMessage: string;
begin
  Result := FLogMessage;
end;

procedure TSynHTTPAppResponse.SetLogMessage(const Value: string);
begin
  FLogMessage := Value;
end;

function TSynHTTPAppResponse.BuildHeader(ABodyLen: Int64; ANoBody: Boolean): string;
var
  SB: TStringBuilder;
  I: Integer;
  Name, Reason, Auth: string;
begin
  SB := TStringBuilder.Create(512);
  try
    Reason := FStrings[1];
    if Reason = '' then
      Reason := HTTPStatusText(FStatusCode);
    SB.Append('HTTP/1.1 ').Append(FStatusCode).Append(' ').Append(Reason).Append(cCRLF);
    if FDates[0] > 0 then
      SB.Append('Date: ').Append(HTTPDateUTC(FDates[0])).Append(cCRLF)
    else
      SB.Append('Date: ').Append(HTTPDateUTC(NowUTC)).Append(cCRLF);
    if FStrings[2] <> '' then
      SB.Append('Server: ').Append(FStrings[2]).Append(cCRLF);
    if FStrings[8] <> '' then
      SB.Append('Content-Type: ').Append(FStrings[8]).Append(cCRLF);
    if not ((FStatusCode < 200) or (FStatusCode = 204) or (FStatusCode = 304)) then
      SB.Append('Content-Length: ').Append(ABodyLen).Append(cCRLF);
    if FStrings[7] <> '' then
      SB.Append('Content-Encoding: ').Append(FStrings[7]).Append(cCRLF);
    if FStrings[6] <> '' then
      SB.Append('Location: ').Append(FStrings[6]).Append(cCRLF);
    Auth := FStrings[3];
    if (Auth = '') and (FStrings[4] <> '') then
      Auth := Format('Basic realm="%s"', [FStrings[4]]);
    if Auth <> '' then
      SB.Append('WWW-Authenticate: ').Append(Auth).Append(cCRLF);
    if FStrings[5] <> '' then
      SB.Append('Allow: ').Append(FStrings[5]).Append(cCRLF);
    if FStrings[10] <> '' then
      SB.Append('Derived-From: ').Append(FStrings[10]).Append(cCRLF);
    if FStrings[11] <> '' then
      SB.Append('Title: ').Append(FStrings[11]).Append(cCRLF);
    if FDates[1] > 0 then
      SB.Append('Expires: ').Append(HTTPDateUTC(FDates[1])).Append(cCRLF);
    if FDates[2] > 0 then
      SB.Append('Last-Modified: ').Append(HTTPDateUTC(FDates[2])).Append(cCRLF);
    for I := 0 to CustomHeaders.Count - 1 do
    begin
      Name := Trim(CustomHeaders.Names[I]);
      if (Name = '') or SameText(Name, 'Connection') or SameText(Name, 'Content-Length')
        or SameText(Name, 'Transfer-Encoding') then
        Continue;
      SB.Append(Name).Append(': ').Append(CustomHeaders.ValueFromIndex[I]).Append(cCRLF);
    end;
    for I := 0 to Cookies.Count - 1 do
      SB.Append('Set-Cookie: ').Append(Cookies[I].HeaderValue).Append(cCRLF);
    SB.Append('Connection: close').Append(cCRLF);
    SB.Append(cCRLF);
    Result := SB.ToString;
  finally
    SB.Free;
  end;
end;

procedure TSynHTTPAppResponse.SendResponse;
var
  Stream: TStream;
  BodyBytes, HdrBytes, Buf: TBytes;
  BodyLen: Int64;
  NoBody, Owned: Boolean;
  Enc: TEncoding;
  N, HL: Integer;
begin
  if FSent then
    Exit;
  FSent := True;
  if FConn.ResponseStarted then
    Exit;
  FConn.ResponseStarted := True;
  FConn.StatusCode := FStatusCode;

  Stream := ContentStream;
  BodyBytes := nil;
  if Stream = nil then
  begin
    if FContent <> '' then
    begin
      Enc := EncodingOfContentType(FStrings[8], Owned);
      try
        BodyBytes := Enc.GetBytes(FContent);
      finally
        if Owned then
          Enc.Free;
      end;
    end;
    BodyLen := Length(BodyBytes);
  end
  else
    BodyLen := Stream.Size;
  // same default as the Indy bridge
  if (FStrings[8] = '') and (BodyLen > 0) and (DefaultCharSet <> '') then
    FStrings[8] := Format('text/html; charset=%s', [DefaultCharSet]);

  NoBody := SameText(FConn.Method, 'HEAD') or (FStatusCode < 200) or (FStatusCode = 204) or (FStatusCode = 304);
  HdrBytes := TEncoding.UTF8.GetBytes(BuildHeader(BodyLen, NoBody));
  HL := Length(HdrBytes);
  // slow-reading client: limited by MinTransferRate
  if NoBody then
    FConn.SetDeadline(FConn.TransferDeadline(HL))
  else
    FConn.SetDeadline(FConn.TransferDeadline(HL + BodyLen));

  if NoBody or (BodyLen = 0) then
  begin
    FConn.SendRaw(HdrBytes[0], HL);
    Exit;
  end;

  if Stream = nil then
  begin
    // header and body in one send call (no Nagle / delayed ACK interaction)
    if BodyLen <= cIOBlock then
    begin
      Buf := HdrBytes + BodyBytes;
      FConn.SendRaw(Buf[0], Length(Buf));
    end
    else if FConn.SendRaw(HdrBytes[0], HL) then
      FConn.SendRaw(BodyBytes[0], Length(BodyBytes));
    Exit;
  end;

  // stream: always from the beginning (as the Indy bridge)
  Stream.Position := 0;
  if BodyLen <= cIOBlock then
  begin
    SetLength(Buf, HL + Integer(BodyLen));
    Move(HdrBytes[0], Buf[0], HL);
    N := Stream.Read(Buf[HL], Integer(BodyLen));
    FConn.SendRaw(Buf[0], HL + N);
    Exit;
  end;
  if not FConn.SendRaw(HdrBytes[0], HL) then
    Exit;
  SetLength(Buf, cIOBlock);
  repeat
    N := Stream.Read(Buf[0], cIOBlock);
    if N <= 0 then
      Break;
    if not FConn.SendRaw(Buf[0], N) then
      Break;
  until False;
end;

procedure TSynHTTPAppResponse.SendRedirect(const URI: string);
begin
  FStrings[6] := URI;
  if (FStatusCode < 300) or (FStatusCode > 399) then
    FStatusCode := 302;
  SendResponse;
end;

function TSynHTTPAppResponse.Sent: Boolean;
begin
  Result := FSent;
end;

{ TSynListenerThread }

constructor TSynListenerThread.Create(ABridge: TSynHTTPWebBrokerBridge; ASock: TTCPBlockSocket);
begin
  FBridge := ABridge;
  FSock := ASock;
  inherited Create(False);
end;

destructor TSynListenerThread.Destroy;
begin
  inherited;
  FSock.Free;
end;

procedure TSynListenerThread.Execute;
var
  Pending: TList<TSynPendingSocket>;
  Fds: array of TWSAPollFD;
  P: TSynPendingSocket;
  H: TSocket;
  I, N, R, Acc: Integer;
  NowT: UInt64;

  procedure RemovePending(AIndex: Integer);
  begin
    Pending.Delete(AIndex);
    TInterlocked.Decrement(FBridge.FPending);
  end;

begin
  NameThreadForDebugging('SynHTTPListener');
  Pending := TList<TSynPendingSocket>.Create;
  try
    while not Terminated do
    try
      // waiting room: listening socket + accepted connections without data yet
      N := Pending.Count;
      SetLength(Fds, N + 1);
      Fds[0].fd := NativeUInt(FSock.Socket);
      Fds[0].events := POLLRDNORM;
      Fds[0].revents := 0;
      for I := 0 to N - 1 do
      begin
        Fds[I + 1].fd := NativeUInt(Pending[I].Sock);
        Fds[I + 1].events := POLLRDNORM;
        Fds[I + 1].revents := 0;
      end;
      R := WSAPoll(@Fds[0], N + 1, cAcceptWait);
      if R < 0 then
      begin
        FBridge.DoLog('WSAPoll failed: ' + IntToStr(synsock.WSAGetLastError));
        Sleep(50);
        Continue;
      end;
      NowT := GetTickCount64;

      // downwards: deleting index I keeps the lower indexes of Fds valid
      for I := N - 1 downto 0 do
      begin
        P := Pending[I];
        if (Fds[I + 1].revents and POLLRDNORM) <> 0 then
        begin
          RemovePending(I);
          FBridge.EnqueueSocket(P.Sock);
        end
        else if (Fds[I + 1].revents and (POLLERR or POLLHUP or POLLNVAL)) <> 0 then
        begin
          RemovePending(I);
          synsock.CloseSocket(P.Sock);
        end
        else if NowT - P.Since >= UInt64(FBridge.FFirstDataTimeout) then
        begin
          RemovePending(I);
          TInterlocked.Increment(FBridge.FFirstDataTimeouts);
          synsock.CloseSocket(P.Sock);
        end;
      end;

      if (Fds[0].revents and POLLRDNORM) <> 0 then
      begin
        Acc := 0;
        repeat
          H := FSock.Accept;
          if (FSock.LastError <> 0) or (H = INVALID_SOCKET) then
            Break;
          TInterlocked.Increment(FBridge.FAccepted);
          if FBridge.FStopping then
            synsock.CloseSocket(H)
          else if FBridge.FFirstDataTimeout <= 0 then
            FBridge.EnqueueSocket(H)
          else if Pending.Count >= FBridge.FMaxPending then
          begin
            TInterlocked.Increment(FBridge.FRejected);
            synsock.CloseSocket(H);
          end
          else
          begin
            P.Sock := H;
            P.Since := NowT;
            Pending.Add(P);
            TInterlocked.Increment(FBridge.FPending);
          end;
          Inc(Acc);
        until (Acc >= 64) or not FSock.CanRead(0);
      end;

      FBridge.CheckWatchdog;
    except
      on E: Exception do
        FBridge.DoLog('Listener: ' + E.Message);
    end;
  finally
    for P in Pending do
      synsock.CloseSocket(P.Sock);
    TInterlocked.Exchange(FBridge.FPending, 0);
    Pending.Free;
  end;
end;

{ TSynWorkerThread }

constructor TSynWorkerThread.Create(ABridge: TSynHTTPWebBrokerBridge);
begin
  FBridge := ABridge;
  FCurrent := INVALID_SOCKET;
  inherited Create(False);
end;

procedure TSynWorkerThread.Execute;
var
  H: TSocket;
  Q: Integer;
  R: TWaitResult;
begin
  NameThreadForDebugging('SynHTTPWorker');
  if Assigned(FBridge.FOnThreadStart) then
    try
      FBridge.FOnThreadStart(FBridge, Self);
    except
      on E: Exception do
        FBridge.DoLog('OnThreadStart: ' + E.Message);
    end;
  try
    while True do
    begin
      R := FBridge.FQueue.PopItem(Q, H);
      if R = wrSignaled then
      begin
        if FBridge.FStopping then
          synsock.CloseSocket(H)
        else
          FBridge.ProcessConnection(H, Self);
      end
      else if (R <> wrTimeout) or Terminated then
        Break;
    end;
  finally
    if Assigned(FBridge.FOnThreadStop) then
      try
        FBridge.FOnThreadStop(FBridge, Self);
      except
        on E: Exception do
          FBridge.DoLog('OnThreadStop: ' + E.Message);
      end;
  end;
end;

{ TSynHTTPWebBrokerBridgeRequestHandler }

constructor TSynHTTPWebBrokerBridgeRequestHandler.Create(AOwner: TComponent);
begin
  inherited;
  System.Classes.ApplicationHandleException := HandleException;
end;

destructor TSynHTTPWebBrokerBridgeRequestHandler.Destroy;
begin
  System.Classes.ApplicationHandleException := nil;
  inherited;
end;

function SynHTTPWebBrokerBridgeRequestHandler: TWebRequestHandler;
begin
  if GSynHTTPWebBrokerBridgeRequestHandler = nil then
    GSynHTTPWebBrokerBridgeRequestHandler := TSynHTTPWebBrokerBridgeRequestHandler.Create(nil);
  Result := GSynHTTPWebBrokerBridgeRequestHandler;
end;

{ TSynHTTPWebBrokerBridge }

constructor TSynHTTPWebBrokerBridge.Create(AOwner: TComponent);
begin
  inherited;
  FLock := TCriticalSection.Create;
  FWorkers := TObjectList<TThread>.Create(True);
  FBindIP := '0.0.0.0';
  FDefaultPort := 8080;
  FPoolSize := cSynHTTPDefaultPoolSize;
  FMaxQueue := cSynHTTPDefaultMaxQueue;
  FReadTimeout := 30000;
  FHandshakeTimeout := 5000;
  FFirstDataTimeout := 5000;
  FHeaderTimeout := 10000;
  FMinTransferRate := 10 * 1024;
  FMaxPending := 10000;
  FStopTimeout := 5000;
  FMaxHeaderSize := 64 * 1024;
  FMaxContentLength := 100 * 1024 * 1024;
  FNoDelay := True;
  FAdjustModulePool := True;
  FServerSoftware := 'SynHTTPWebBrokerBridge';
end;

destructor TSynHTTPWebBrokerBridge.Destroy;
begin
  Active := False;
  FWorkers.Free;
  FLock.Free;
  inherited;
end;

procedure TSynHTTPWebBrokerBridge.DoLog(const AMsg: string);
begin
  if Assigned(FOnLog) then
    try
      FOnLog(Self, AMsg);
    except
      // logging must never break the server
    end;
end;

function TSynHTTPWebBrokerBridge.GetQueueLength: Integer;
begin
  if FQueue <> nil then
    Result := FQueue.QueueSize
  else
    Result := 0;
end;

procedure TSynHTTPWebBrokerBridge.SetActive(const Value: Boolean);
begin
  if Value = FActive then
    Exit;
  if csDesigning in ComponentState then
  begin
    FActive := Value;
    Exit;
  end;
  if Value then
  begin
    try
      Start;
    except
      Stop;
      raise;
    end;
    FActive := True;
  end
  else
  begin
    Stop;
    FActive := False;
  end;
end;

procedure TSynHTTPWebBrokerBridge.Start;
var
  LS: TTCPBlockSocket;
  H: TWebRequestHandler;
  I: Integer;
begin
  FStopping := False;
  if FPoolSize < 1 then
    FPoolSize := 1;
  if FMaxQueue < 1 then
    FMaxQueue := 1;
  if FUseSSL then
    FSSLContext := TSynSSLServerContext.Create(FCertFile, FKeyFile, FKeyPassword, FCipherList);

  LS := TTCPBlockSocket.Create;
  try
    LS.Bind(FBindIP, IntToStr(FDefaultPort));
    if LS.LastError = 0 then
      LS.Listen;
    if LS.LastError <> 0 then
      raise ESynHTTPWebBrokerBridge.CreateFmt('Cannot listen on %s:%d: %s', [FBindIP, FDefaultPort, LS.LastErrorDesc]);
  except
    LS.Free;
    raise;
  end;

  H := Web.WebReq.WebRequestHandler;
  if H = nil then
    DoLog('Warning: no WebRequestHandler registered')
  else if FAdjustModulePool and (H.MaxConnections > 0) and (H.MaxConnections < FPoolSize) then
  begin
    DoLog(Format('WebRequestHandler.MaxConnections raised from %d to %d', [H.MaxConnections, FPoolSize]));
    H.MaxConnections := FPoolSize;
  end;

  FQueue := TThreadedQueue<TSocket>.Create(FMaxQueue, 0, cPopTimeout);
  for I := 1 to FPoolSize do
    FWorkers.Add(TSynWorkerThread.Create(Self));
  FListener := TSynListenerThread.Create(Self, LS);
  DoLog(Format('%s server listening on %s:%d, pool %d, queue %d',
    [IfThen(FUseSSL, 'HTTPS', 'HTTP'), FBindIP, FDefaultPort, FPoolSize, FMaxQueue]));
end;

procedure TSynHTTPWebBrokerBridge.EnqueueSocket(ASocket: TSocket);
var
  Q: Integer;
begin
  if FStopping or (FQueue.PushItem(ASocket, Q) <> wrSignaled) then
  begin
    TInterlocked.Increment(FRejected);
    RejectSocket(ASocket);
  end;
end;

procedure TSynHTTPWebBrokerBridge.CheckWatchdog;
var
  W: TThread;
  WT: TSynWorkerThread;
  NowT: UInt64;
begin
  NowT := GetTickCount64;
  FLock.Enter;
  try
    for W in FWorkers do
    begin
      WT := TSynWorkerThread(W);
      if (WT.FCurrent <> INVALID_SOCKET) and (WT.FDeadline <> 0) and (NowT > WT.FDeadline) and not WT.FAborted then
      begin
        WT.FAborted := True;
        // blocked recv / send / SSL_accept in the worker fail immediately
        synsock.Shutdown(WT.FCurrent, 2);
        TInterlocked.Increment(FWatchdogAborts);
      end;
    end;
  finally
    FLock.Leave;
  end;
end;

procedure TSynHTTPWebBrokerBridge.AbortActiveConnections;
var
  W: TThread;
begin
  FLock.Enter;
  try
    for W in FWorkers do
      if TSynWorkerThread(W).FCurrent <> INVALID_SOCKET then
        synsock.Shutdown(TSynWorkerThread(W).FCurrent, 2); // SD_BOTH: blocked reads/writes fail
  finally
    FLock.Leave;
  end;
end;

procedure TSynHTTPWebBrokerBridge.Stop;
var
  W: TThread;
  Deadline: UInt64;
begin
  FStopping := True;
  if FListener <> nil then
  begin
    FListener.Terminate;
    FListener.WaitFor;
    FreeAndNil(FListener); // closes the listening socket
  end;
  for W in FWorkers do
    W.Terminate;
  // grace period for requests in progress
  Deadline := GetTickCount64 + UInt64(Max(FStopTimeout, 0));
  while (FBusy > 0) and (GetTickCount64 < Deadline) do
    Sleep(20);
  if FBusy > 0 then
  begin
    DoLog(Format('Stop: aborting %d active connection(s)', [FBusy]));
    AbortActiveConnections;
  end;
  for W in FWorkers do
    W.WaitFor;
  FWorkers.Clear;
  if FQueue <> nil then
  begin
    FQueue.DoShutDown;
    FreeAndNil(FQueue);
  end;
  FreeAndNil(FSSLContext);
  FStopping := False;
  DoLog('Server stopped');
end;

procedure TSynHTTPWebBrokerBridge.RejectSocket(ASocket: TSocket);
var
  S: TTCPBlockSocket;
  Data: TBytes;
begin
  S := TTCPBlockSocket.Create;
  try
    S.Socket := ASocket;
    if not FUseSSL then
    begin
      S.SetSendTimeout(1000);
      Data := TEncoding.ASCII.GetBytes('HTTP/1.1 503 Service Unavailable'#13#10 +
        'Content-Type: text/plain'#13#10'Content-Length: 19'#13#10'Retry-After: 1'#13#10 +
        'Connection: close'#13#10#13#10'Service Unavailable');
      S.SendBuffer(@Data[0], Length(Data));
    end;
    CloseWithoutPurge(S);
  finally
    S.Free;
  end;
end;

procedure TSynHTTPWebBrokerBridge.ProcessConnection(ASocket: TSocket; AWorker: TThread);
var
  Conn: TSynHTTPConnection;
  Err: Integer;
  SW: TStopwatch;
  Info: TSynHTTPRequestInfo;
  V: Integer;
  Dispatched: Boolean;
begin
  TInterlocked.Increment(FBusy);
  SW := TStopwatch.StartNew;
  Dispatched := False;
  FLock.Enter;
  TSynWorkerThread(AWorker).FCurrent := ASocket;
  TSynWorkerThread(AWorker).FDeadline := 0;
  TSynWorkerThread(AWorker).FAborted := False;
  FLock.Leave;
  try
    Conn := TSynHTTPConnection.Create(Self, ASocket, FUseSSL);
    Conn.FWorker := AWorker;
    try
      try
        if FNoDelay then
        begin
          V := 1;
          synsock.SetSockOpt(ASocket, IPPROTO_TCP, TCP_NODELAY, PAnsiChar(@V), SizeOf(V));
        end;
        if FUseSSL then
        begin
          Conn.Sock.SetTimeout(FHandshakeTimeout);
          Conn.SetDeadline(FHandshakeTimeout);
          TSynSSLServerPlugin(Conn.Sock.SSL).Context := FSSLContext;
          if not Conn.Sock.SSLAcceptConnection then
          begin
            DoLog(Format('TLS handshake with %s failed: %s', [Conn.RemoteIP, Conn.Sock.SSL.LastErrorDesc]));
            Exit;
          end;
        end;
        // hard limit for blocking send/recv (also inside OpenSSL)
        Conn.Sock.SetTimeout(FReadTimeout);
        // timeouts of RecvTerminated / RecvBufferEx are for the whole call, not per packet
        Conn.Sock.InterPacketTimeout := False;
        Conn.Sock.MaxLineLength := FMaxHeaderSize;
        Conn.SetDeadline(FHeaderTimeout);
        if not Conn.ReadRequest(Err) then
        begin
          if Err <> 0 then
            Conn.SendError(Err);
          Exit;
        end;
        TInterlocked.Increment(FRequests);
        Dispatched := True;
        Conn.SetDeadline(0); // application code: no deadline
        DispatchRequest(Conn);
      except
        on E: Exception do
        begin
          TInterlocked.Increment(FErrors);
          DoLog(Format('%s %s: %s: %s', [Conn.Method, Conn.RawURI, E.ClassName, E.Message]));
          Conn.SetDeadline(FHeaderTimeout);
          Conn.SendError(500, E.Message);
        end;
      end;
    finally
      try
        Conn.Close;
      except
        // socket already gone
      end;
      if Dispatched and Assigned(FOnRequestDone) then
      begin
        Info.RemoteIP := Conn.RemoteIP;
        Info.Method := Conn.Method;
        Info.Path := Conn.RawPath;
        Info.StatusCode := Conn.StatusCode;
        Info.BytesIn := Conn.BytesIn;
        Info.BytesOut := Conn.BytesOut;
        Info.DurationMs := SW.Elapsed.TotalMilliseconds;
        try
          FOnRequestDone(Self, Info);
        except
          on E: Exception do
            DoLog('OnRequestDone: ' + E.Message);
        end;
      end;
      Conn.Free;
    end;
  finally
    FLock.Enter;
    TSynWorkerThread(AWorker).FCurrent := INVALID_SOCKET;
    TSynWorkerThread(AWorker).FDeadline := 0;
    FLock.Leave;
    TInterlocked.Decrement(FBusy);
  end;
end;

procedure TSynHTTPWebBrokerBridge.DispatchRequest(AConn: TSynHTTPConnection);
var
  H: TWebRequestHandler;
  Req: TSynHTTPAppRequest;
  Resp: TSynHTTPAppResponse;
begin
  H := Web.WebReq.WebRequestHandler;
  if H = nil then
    raise ESynHTTPWebBrokerBridge.Create('No WebRequestHandler registered');
  Req := TSynHTTPAppRequest.Create(AConn);
  try
    Resp := TSynHTTPAppResponse.Create(Req, AConn);
    try
      TWebRequestHandlerAccess(H).HandleRequest(Req, Resp);
      // not handled by any action: send whatever the response holds (Indy does the same)
      if not Resp.Sent and not AConn.ResponseStarted then
        Resp.SendResponse;
    finally
      Resp.Free;
    end;
  finally
    Req.Free;
  end;
end;

initialization
  // keep a handler registered by another bridge (e.g. IdHTTPWebBrokerBridge)
  if not Assigned(Web.WebReq.WebRequestHandlerProc) then
    Web.WebReq.WebRequestHandlerProc := SynHTTPWebBrokerBridgeRequestHandler;

finalization
  if @Web.WebReq.WebRequestHandlerProc = @SynHTTPWebBrokerBridgeRequestHandler then
    Web.WebReq.WebRequestHandlerProc := nil;
  FreeAndNil(GSynHTTPWebBrokerBridgeRequestHandler);

end.
