function TClientRunner.RawSlow(const AHead, ABody: AnsiString; APieces, APauseMs: Integer; out AResp: AnsiString): Boolean;
var
  S: TTCPBlockSocket;
  P: AnsiString;
  I, L, Off, N: Integer;
begin
  Result := False;
  AResp := '';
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
    L := Length(ABody);
    Off := 1;
    for I := 1 to APieces do
    begin
      N := (L - Off + 1) div (APieces - I + 1);
      S.SendString(Copy(ABody, Off, N));
      Inc(Off, N);
      Sleep(APauseMs);
    end;
    repeat
      P := S.RecvPacket(10000);
      if S.LastError <> 0 then
        Break;
      AResp := AResp + P;
    until False;
    Result := AResp <> '';
  finally
    S.Free;
  end;
end;

procedure TClientRunner.RunUploads;
const
  cB = '----WebKitFormBoundaryAb12Cd34Ef56Gh78';
  cSizes: array[0..7] of Integer = (0, 1, 2, 65535, 65536, 65537, 1048579, 9 * 1048576 + 12345);
var
  C: TDemoClient;
  IsSyn: Boolean;

  procedure DoCase(const AName: string; const AParts: array of TPart; const ANames: array of string;
    const AContentType: string = ''; AInfoOnly: Boolean = False);
  var
    Body: TBytes;
    CT, Exp: string;
  begin
    Body := BuildMultipartEx(AParts, cB);
    if AContentType <> '' then
      CT := AContentType
    else
      CT := 'multipart/form-data; boundary=' + cB;
    C.Req('POST', '/upload2', Body, CT);
    Exp := ExpectedUpload2(AParts, ANames);
    if AInfoOnly then
      Info(AName, Format('%d %s', [C.Status, Shorten(C.BodyText)]))
    else
      Check(AName, (C.Status = 200) and (C.BodyText = Exp),
        Format('%d %s'#13#10'         expected: %s', [C.Status, Shorten(C.BodyText), Shorten(Exp)]));
  end;

var
  S, I, St, OkN, ErrN: Integer;
  D: TBytes;
  Parts: array of TPart;
  Body: TBytes;
  Head, RawHead: string;
  Exp: string;
  R, RawBody, Chunked: AnsiString;
  Cont: Boolean;
  PB: TLoadParams;
  Workers: TObjectList<TLoadWorker>;
  SW: TStopwatch;
begin
  C := TDemoClient.Create(FP.BaseURL);
  try
    C.Req('GET', '/engine');
    FEngine := C.BodyText;
    IsSyn := StartsText('Synapse', FEngine);
    Log(Format('=== Upload test %s (engine %s), memory: %s', [FP.BaseURL, FEngine, MemInfo]));

    // 1. sizes incl. 0 B and the 64 kB I/O block boundaries, binary data with CRLF / "--" / boundary fragments
    for S in cSizes do
      DoCase(Format('file %d B + fields sd, idsmediafilecategory', [S]),
        [TextPart('sd', 'Popis: Žluťoučký kůň úpěl ďábelské ódy'), TextPart('idsmediafilecategory', '1,2,3'),
         FilePart('file', 'foto.jpg', 'image/jpeg', NastyBytes(S, cB, S + 1))], []);

    // 2. data ending with CRLF, "--", CRLF"--"
    D := NastyBytes(1000, cB, 7) + TEncoding.ASCII.GetBytes(#13#10);
    DoCase('file ends with CRLF', [FilePart('file', 'a.bin', 'application/octet-stream', D)], []);
    D := NastyBytes(1000, cB, 8) + TEncoding.ASCII.GetBytes('--');
    DoCase('file ends with "--"', [FilePart('file', 'a.bin', 'application/octet-stream', D)], []);
    D := NastyBytes(1000, cB, 9) + TEncoding.ASCII.GetBytes(#13#10'--');
    DoCase('file ends with CRLF"--"', [FilePart('file', 'a.bin', 'application/octet-stream', D)], []);
    D := TEncoding.ASCII.GetBytes(#13#10#13#10);
    DoCase('file is only CRLFCRLF', [FilePart('file', 'a.bin', 'application/octet-stream', D)], []);

    // 3. file names
    DoCase('UTF-8 file name', [FilePart('file', 'Žluťoučký kůň.pdf', 'application/pdf', NastyBytes(5000, cB, 10))], []);
    DoCase('file name with spaces', [FilePart('file', 'my photo 2026.png', 'image/png', NastyBytes(5000, cB, 11))], []);
    DoCase('file name with path (old IE)', [FilePart('file', 'C:\fakepath\photo.png', 'image/png', NastyBytes(100, cB, 12))], [], '', True);

    // 4. several files and fields, empty values, empty file
    DoCase('3 files + 3 fields (empty value, empty file)',
      [TextPart('a', 'první'), FilePart('f1', 'one.txt', 'text/plain', TEncoding.UTF8.GetBytes('jedna'#13#10'dva')),
       TextPart('b', ''), FilePart('f2', 'empty.bin', 'application/octet-stream', nil),
       FilePart('f3', 'big.bin', 'application/octet-stream', NastyBytes(300000, cB, 13)), TextPart('c', 'x=y&z')], []);

    // 4b. text field that is not valid UTF-8 (e.g. cp1250 from an old client): Web.ReqMulti decodes strictly
    Parts := [TextPart('sd', ''), FilePart('file', 'x.bin', 'application/octet-stream', NastyBytes(100, cB, 18))];
    Parts[0].Data := TEncoding.ANSI.GetBytes('Žluťoučký kůň');
    DoCase('field sd in cp1250 (invalid UTF-8)', Parts, [], '', True);

    // 5. boundary in quotes (allowed by RFC 2046, some clients send it)
    DoCase('boundary in quotes', [TextPart('sd', 'q'), FilePart('file', 'q.bin', 'application/octet-stream', NastyBytes(2000, cB, 14))],
      [], 'multipart/form-data; boundary="' + cB + '"', True);
  finally
    C.Free;
  end;

  // 6. raw transfers: Expect 100-continue (.NET, curl > 1 MB), chunked, slow client
  Parts := [TextPart('sd', 'raw'), FilePart('file', 'raw.bin', 'application/octet-stream', NastyBytes(1048576, cB, 15))];
  Body := BuildMultipartEx(Parts, cB);
  Exp := ExpectedUpload2(Parts, []);
  RawHead := 'POST /upload2 HTTP/1.1'#13#10'Host: x'#13#10'Content-Type: multipart/form-data; boundary=' + cB + #13#10;

  RawRequest(AnsiString(RawHead + 'Content-Length: ' + IntToStr(Length(Body)) + #13#10'Expect: 100-continue'#13#10#13#10),
    BytesToAnsi(Body), True, R, Cont, 10000);
  ParseRaw(R, St, Head, RawBody);
  Check('raw: upload 1 MB with Expect: 100-continue', Cont and (St = 200) and (UTF8ToString(RawBody) = Exp),
    Format('100=%s %d %s', [BoolToStr(Cont, True), St, Shorten(UTF8ToString(RawBody))]));

  Chunked := '';
  I := 0;
  while I < Length(Body) do
  begin
    S := Min(16384, Length(Body) - I);
    Chunked := Chunked + AnsiString(IntToHex(S, 1)) + #13#10 + BytesToAnsi(Copy(Body, I, S)) + #13#10;
    Inc(I, S);
  end;
  Chunked := Chunked + '0'#13#10#13#10;
  RawRequest(AnsiString(RawHead + 'Transfer-Encoding: chunked'#13#10#13#10), Chunked, False, R, Cont, 10000);
  ParseRaw(R, St, Head, RawBody);
  Check('raw: upload 1 MB chunked', (St = 200) and (UTF8ToString(RawBody) = Exp), Format('%d %s', [St, Shorten(UTF8ToString(RawBody))]));

  Parts := [TextPart('sd', 'slow'), FilePart('file', 'slow.bin', 'application/octet-stream', NastyBytes(262144, cB, 16))];
  Body := BuildMultipartEx(Parts, cB);
  SW := TStopwatch.StartNew;
  RawSlow(AnsiString(RawHead + 'Content-Length: ' + IntToStr(Length(Body)) + #13#10#13#10), BytesToAnsi(Body), 30, 100, R);
  ParseRaw(R, St, Head, RawBody);
  Check(Format('raw: slow upload 256 kB in 30 pieces (%.1f s)', [SW.Elapsed.TotalSeconds]),
    (St = 200) and (UTF8ToString(RawBody) = ExpectedUpload2(Parts, [])), Format('%d %s', [St, Shorten(UTF8ToString(RawBody))]));

  // 7. above the server limit
  C := TDemoClient.Create(FP.BaseURL);
  try
    Body := BuildMultipartEx([FilePart('file', 'huge.bin', 'application/octet-stream', NastyBytes((FP.MaxBodyMB + 1) * 1048576, cB, 17))], cB);
    C.Req('POST', '/upload2', Body, 'multipart/form-data; boundary=' + cB);
    if IsSyn then
      Check(Format('upload over the %d MB limit -> 413', [FP.MaxBodyMB]), C.Status = 413, Format('%d %s', [C.Status, C.Err]))
    else
      Info(Format('upload over %d MB', [FP.MaxBodyMB]), Format('%d %s', [C.Status, Shorten(C.BodyText)]));
  finally
    C.Free;
  end;

  // 8. parallel uploads: 16 threads x 10 x 1 MB
  Log('  memory before parallel upload: ' + MemInfo);
  PB := FP;
  PB.Scenario := 'upload';
  PB.Size := 1048576;
  PB.Requests := 10;
  Workers := TObjectList<TLoadWorker>.Create(True);
  try
    SW := TStopwatch.StartNew;
    for I := 0 to 15 do
      Workers.Add(TLoadWorker.Create(PB, I));
    OkN := 0;
    ErrN := 0;
    for I := 0 to Workers.Count - 1 do
    begin
      Workers[I].WaitFor;
      Inc(OkN, Workers[I].Stats.Ok);
      Inc(ErrN, Workers[I].Stats.Err);
    end;
    Check(Format('16 threads x 10 uploads of 1 MB (%.1f s, %.0f MB/s)', [SW.Elapsed.TotalSeconds, 160 / Max(SW.Elapsed.TotalSeconds, 0.001)]),
      (OkN = 160) and (ErrN = 0), Format('ok %d, errors %d', [OkN, ErrN]));
  finally
    Workers.Free;
  end;
  Log('  memory after parallel upload: ' + MemInfo);

  Log(Format('RESULT upload test engine=%s ssl=%s: OK %d, FAIL %d, INFO %d',
    [FEngine, BoolToStr(FP.SSL, True), FPass, FFail, FInfo]));
end;

