unit SynWebTestModule;

(* Plain WebBroker module (no DMVC) used by SynWebTest. All routing is done in
   BeforeDispatch so the module needs no actions in the DFM.

   Endpoints
     GET  /hello               "Hello" (small response, Nagle sensitive)
     GET  /engine              name of the running server engine
     GET  /json?n=N            JSON array with N items
     POST /echo                returns the request body with the same content type
     POST /upload              multipart/form-data: file count, field "note", size and MD5 of the first file
     GET  /big?size=N          N bytes (byte i = i mod 251) sent through ContentStream
     GET  /sleep?ms=N          waits N ms
     GET  /status?code=N       empty response with status N
     GET  /cookie              sets cookie "sid", returns the received Cookie header
     GET  /redirect            SendRedirect('/hello')
     GET  /headers             method, path, raw path, query, remote IP and all request headers
     GET  /error               raises an exception (expected 500) *)

interface

uses
  System.SysUtils, System.Classes, Web.HTTPApp, Web.ReqMulti;

type
  TwmDemo = class(TWebModule)
  private
    procedure DoBeforeDispatch(Sender: TObject; Request: TWebRequest; Response: TWebResponse;
      var Handled: Boolean);
  public
    constructor Create(AOwner: TComponent); override;
  end;

var
  // set by the main form, returned by /engine
  GEngineName: string = '';
  // Swagger UI of the AppServer served as static files (like TMVCStaticContents.SendFile: TFileStream)
  GWwwDir: string = 'Q:\ARTOS\AppServer\App\bin\www';
  GSwaggerFile: string = 'Q:\ARTOS\swaggerclaude\swagger.json';

function DemoPatternBytes(ASize: Integer): TBytes;
function MD5Hex(const AData: TBytes): string; overload;
function MD5Hex(AStream: TStream): string; overload;

implementation

{$R *.dfm}

uses
  System.Hash, System.StrUtils;

function DemoPatternBytes(ASize: Integer): TBytes;
var
  I: Integer;
begin
  SetLength(Result, ASize);
  for I := 0 to ASize - 1 do
    Result[I] := Byte(I mod 251);
end;

function MD5Hex(const AData: TBytes): string;
var
  H: THashMD5;
begin
  H := THashMD5.Create;
  if Length(AData) > 0 then
    H.Update(AData[0], Length(AData));
  Result := H.HashAsString;
end;

function MD5Hex(AStream: TStream): string;
var
  H: THashMD5;
  Buf: TBytes;
  N: Integer;
begin
  H := THashMD5.Create;
  SetLength(Buf, 65536);
  AStream.Position := 0;
  repeat
    N := AStream.Read(Buf[0], Length(Buf));
    if N > 0 then
      H.Update(Buf[0], N);
  until N <= 0;
  AStream.Position := 0;
  Result := H.HashAsString;
end;

procedure SendFile(Response: TWebResponse; const AFileName: string);
var
  Ext: string;
begin
  if not FileExists(AFileName) then
  begin
    Response.StatusCode := 404;
    Response.Content := 'File not found: ' + ExtractFileName(AFileName);
    Exit;
  end;
  Ext := LowerCase(ExtractFileExt(AFileName));
  if Ext = '.html' then
    Response.ContentType := 'text/html; charset=utf-8'
  else if Ext = '.js' then
    Response.ContentType := 'application/javascript'
  else if Ext = '.css' then
    Response.ContentType := 'text/css'
  else if (Ext = '.json') or (Ext = '.map') then
    Response.ContentType := 'application/json'
  else if Ext = '.png' then
    Response.ContentType := 'image/png'
  else if Ext = '.ico' then
    Response.ContentType := 'image/x-icon'
  else
    Response.ContentType := 'application/octet-stream';
  Response.ContentStream := TFileStream.Create(AFileName, fmOpenRead or fmShareDenyWrite);
end;

constructor TwmDemo.Create(AOwner: TComponent);
begin
  inherited;
  BeforeDispatch := DoBeforeDispatch;
end;

procedure TwmDemo.DoBeforeDispatch(Sender: TObject; Request: TWebRequest; Response: TWebResponse;
  var Handled: Boolean);
var
  Path, S: string;
  N, I: Integer;
  SB: TStringBuilder;
  MS: TMemoryStream;
  B: TBytes;
  F: TAbstractWebRequestFile;
  C: TCookie;
begin
  Handled := True;
  Path := LowerCase(Request.PathInfo);
  Response.ContentType := 'text/plain; charset=utf-8';

  if Path = '/hello' then
    Response.Content := 'Hello'

  else if Path = '/engine' then
    Response.Content := GEngineName

  else if Path = '/json' then
  begin
    N := StrToIntDef(Request.QueryFields.Values['n'], 10);
    SB := TStringBuilder.Create;
    try
      SB.Append('[');
      for I := 1 to N do
      begin
        if I > 1 then
          SB.Append(',');
        SB.Append('{"id":').Append(I).Append(',"name":"item ').Append(I).Append('","value":').Append(I * 3).Append('}');
      end;
      SB.Append(']');
      Response.ContentType := 'application/json; charset=utf-8';
      Response.Content := SB.ToString;
    finally
      SB.Free;
    end;
  end

  else if Path = '/echo' then
  begin
    B := Request.RawContent;
    if Request.ContentType <> '' then
      Response.ContentType := Request.ContentType
    else
      Response.ContentType := 'application/octet-stream';
    Response.ContentStream := TBytesStream.Create(B);
  end

  else if Path = '/upload' then
  begin
    S := Format('files=%d;note=%s', [Request.Files.Count, Request.ContentFields.Values['note']]);
    if Request.Files.Count > 0 then
    begin
      F := Request.Files[0];
      S := S + Format(';field=%s;name=%s;size=%d;md5=%s',
        [F.FieldName, F.FileName, F.Stream.Size, MD5Hex(F.Stream)]);
    end;
    Response.Content := S;
  end

  else if Path = '/upload2' then
  begin
    // all files and all content fields, one per line
    SB := TStringBuilder.Create;
    try
      SB.Append('files=').Append(Request.Files.Count).Append(#10);
      for I := 0 to Request.Files.Count - 1 do
      begin
        F := Request.Files[I];
        SB.Append('file:').Append(F.FieldName).Append('|').Append(F.FileName).Append('|').Append(F.ContentType)
          .Append('|').Append(F.Stream.Size).Append('|').Append(MD5Hex(F.Stream)).Append(#10);
      end;
      for I := 0 to Request.ContentFields.Count - 1 do
        SB.Append('field:').Append(Request.ContentFields[I]).Append(#10);
      Response.Content := SB.ToString;
    finally
      SB.Free;
    end;
  end

  else if Path = '/big' then
  begin
    N := StrToIntDef(Request.QueryFields.Values['size'], 1024 * 1024);
    B := DemoPatternBytes(N);
    MS := TMemoryStream.Create;
    if N > 0 then
      MS.WriteBuffer(B[0], N);
    // position left at the end on purpose: the bridge must send from the beginning
    Response.ContentType := 'application/octet-stream';
    Response.ContentStream := MS;
  end

  else if Path = '/sleep' then
  begin
    N := StrToIntDef(Request.QueryFields.Values['ms'], 100);
    Sleep(N);
    Response.Content := 'slept ' + IntToStr(N);
  end

  else if Path = '/status' then
  begin
    Response.StatusCode := StrToIntDef(Request.QueryFields.Values['code'], 200);
    Response.Content := '';
  end

  else if Path = '/cookie' then
  begin
    C := Response.Cookies.Add;
    C.Name := 'sid';
    C.Value := 'abc123';
    C.Path := '/';
    C.HttpOnly := True;
    Response.Content := 'cookie=' + Request.Cookie + ';a=' + Request.CookieFields.Values['a'];
  end

  else if Path = '/redirect' then
    Response.SendRedirect('/hello')

  else if Path = '/headers' then
  begin
    SB := TStringBuilder.Create;
    try
      SB.Append('method=').Append(Request.Method).Append(#10);
      SB.Append('path=').Append(Request.PathInfo).Append(#10);
      SB.Append('rawpath=').Append(Request.RawPathInfo).Append(#10);
      SB.Append('query=').Append(Request.Query).Append(#10);
      SB.Append('x=').Append(Request.QueryFields.Values['x']).Append(#10);
      SB.Append('remote=').Append(Request.RemoteAddr).Append(#10);
      SB.Append('host=').Append(Request.Host).Append(#10);
      SB.Append('port=').Append(Request.ServerPort).Append(#10);
      SB.Append('useragent=').Append(Request.UserAgent).Append(#10);
      SB.Append('xtest=').Append(Request.GetFieldByName('X-Test')).Append(#10);
      for I := 0 to Request.AllHeaders.Count - 1 do
        SB.Append('h:').Append(Request.AllHeaders[I]).Append(#10);
      Response.Content := SB.ToString;
    finally
      SB.Free;
    end;
  end

  else if Path = '/error' then
    raise Exception.Create('Demo exception')

  else if Path = '/api/swagger.json' then
    SendFile(Response, GSwaggerFile)

  else if Path = '/swagger' then
    Response.SendRedirect('/swagger/')

  else if StartsText('/swagger/', Path) then
  begin
    S := Copy(Request.PathInfo, Length('/swagger/') + 1, MaxInt);
    if S = '' then
      S := 'index.html';
    if (Pos('..', S) > 0) or (Pos(':', S) > 0) then
    begin
      Response.StatusCode := 400;
      Response.Content := 'Bad path';
    end
    else
      SendFile(Response, IncludeTrailingPathDelimiter(GWwwDir) + StringReplace(S, '/', '\', [rfReplaceAll]));
  end

  else
  begin
    Response.StatusCode := 404;
    Response.Content := 'Not found: ' + Request.PathInfo;
  end;
end;

end.
