// DoS suite (scenario 'dos'): idle connections, one byte and silence, slow header, slow body.
// Raw TCP sockets are used for the attacks (also for HTTPS: the attack happens before or
// inside the TLS handshake); normal clients use THTTPSend.

// True when the server has closed the socket (data such as an error response is read first)
function PeerClosed(S: TTCPBlockSocket): Boolean;
begin
  Result := False;
  while S.CanRead(0) do
  begin
    S.RecvPacket(0);
    if S.LastError <> 0 then
      Exit(True);
  end;
end;

function CountClosed(AList: TObjectList<TTCPBlockSocket>): Integer;
var
  S: TTCPBlockSocket;
begin
  Result := 0;
  for S in AList do
    if PeerClosed(S) then
      Inc(Result);
end;

procedure TClientRunner.Probe(const AName: string; AThreads, ARequests: Integer; out AOk, AErr: Integer;
  out AMaxMs: Double);
var
  PB: TLoadParams;
  W: TObjectList<TLoadWorker>;
  I, J: Integer;
begin
  PB := FP;
  PB.Scenario := 'hello';
  PB.Requests := ARequests;
  AOk := 0;
  AErr := 0;
  AMaxMs := 0;
  W := TObjectList<TLoadWorker>.Create(True);
  try
    for I := 0 to AThreads - 1 do
      W.Add(TLoadWorker.Create(PB, I));
    for I := 0 to W.Count - 1 do
    begin
      W[I].WaitFor;
      Inc(AOk, W[I].Stats.Ok);
      Inc(AErr, W[I].Stats.Err);
      for J := 0 to W[I].Stats.Times.Count - 1 do
        AMaxMs := Max(AMaxMs, W[I].Stats.Times[J]);
    end;
  finally
    W.Free;
  end;
  Log(Format('  probe "%s": ok %d, errors %d, max latency %.0f ms', [AName, AOk, AErr, AMaxMs]));
end;

procedure TClientRunner.RunDos;
var
  Flood, SlowHdr, SlowBody: TObjectList<TTCPBlockSocket>;
  IsSyn: Boolean;
  C: TDemoClient;
  OkN, ErrN, I, Closed, Sec: Integer;
  MaxMs: Double;
  SW: TStopwatch;
  HdrClosedAt, BodyClosedAt: array of Double;
  First: AnsiString;

  function Open(AList: TObjectList<TTCPBlockSocket>; ACount: Integer; const ASend: AnsiString): Integer;
  var
    K: Integer;
    S: TTCPBlockSocket;
  begin
    Result := 0;
    for K := 1 to ACount do
    begin
      S := TTCPBlockSocket.Create;
      S.ConnectionTimeout := 3000;
      S.Connect(FP.Host, IntToStr(FP.Port));
      if S.LastError <> 0 then
      begin
        S.Free;
        Continue;
      end;
      if ASend <> '' then
        S.SendString(ASend);
      AList.Add(S);
      Inc(Result);
    end;
  end;

begin
  C := TDemoClient.Create(FP.BaseURL);
  try
    C.Req('GET', '/engine');
    FEngine := C.BodyText;
  finally
    C.Free;
  end;
  IsSyn := StartsText('Synapse', FEngine);
  Log(Format('=== DoS test %s (engine %s)', [FP.BaseURL, FEngine]));
  if FP.SSL then
    First := #$16      // first byte of a TLS record (handshake)
  else
    First := 'G';

  Probe('baseline', 8, 5, OkN, ErrN, MaxMs);

  // 1. idle connections
  Flood := TObjectList<TTCPBlockSocket>.Create(True);
  try
    SW := TStopwatch.StartNew;
    I := Open(Flood, 200, '');
    Log(Format('  opened %d idle connections', [I]));
    Sleep(300);
    Probe('during 200 idle connections', 8, 5, OkN, ErrN, MaxMs);
    if IsSyn then
      Check('200 idle connections: normal clients served', (ErrN = 0) and (MaxMs < 1000),
        Format('ok %d, errors %d, max %.0f ms', [OkN, ErrN, MaxMs]))
    else
      Info('200 idle connections: normal clients', Format('ok %d, errors %d, max %.0f ms', [OkN, ErrN, MaxMs]));
    while SW.ElapsedMilliseconds < 7000 do
      Sleep(100);
    Closed := CountClosed(Flood);
    if IsSyn then
      Check('idle connections closed by the server within 7 s', Closed = Flood.Count, Format('%d of %d', [Closed, Flood.Count]))
    else
      Info('idle connections closed by the server within 7 s', Format('%d of %d', [Closed, Flood.Count]));
  finally
    Flood.Free;
  end;

  // 2. one byte and silence, as many connections as the server has workers
  Flood := TObjectList<TTCPBlockSocket>.Create(True);
  try
    SW := TStopwatch.StartNew;
    I := Open(Flood, 16, First);
    Log(Format('  opened %d connections with 1 byte', [I]));
    Sleep(300);
    Probe('during 16 connections with 1 byte', 4, 3, OkN, ErrN, MaxMs);
    Info('16 connections with 1 byte: normal clients', Format('ok %d, errors %d, max %.0f ms', [OkN, ErrN, MaxMs]));
    while (SW.ElapsedMilliseconds < 25000) and (CountClosed(Flood) < Flood.Count) do
      Sleep(250);
    Closed := CountClosed(Flood);
    if IsSyn then
      Check(Format('connections with 1 byte closed (%.1f s)', [SW.Elapsed.TotalSeconds]),
        (Closed = Flood.Count) and (SW.Elapsed.TotalSeconds < 13), Format('%d of %d', [Closed, Flood.Count]))
    else
      Info('connections with 1 byte closed', Format('%d of %d in %.1f s', [Closed, Flood.Count, SW.Elapsed.TotalSeconds]));
  finally
    Flood.Free;
  end;

  // 3. slow header (one line per second) and slow body (100 B/s), plain HTTP only
  //    (over HTTPS raw TCP cannot send a request; the TLS case is covered by test 2)
  if not FP.SSL then
  begin
    SlowHdr := TObjectList<TTCPBlockSocket>.Create(True);
    SlowBody := TObjectList<TTCPBlockSocket>.Create(True);
    try
      Open(SlowHdr, 4, 'GET /hello HTTP/1.1'#13#10'Host: x'#13#10);
      Open(SlowBody, 4, 'POST /echo HTTP/1.1'#13#10'Host: x'#13#10'Content-Length: 20000'#13#10#13#10);
      SetLength(HdrClosedAt, SlowHdr.Count);
      SetLength(BodyClosedAt, SlowBody.Count);
      SW := TStopwatch.StartNew;
      for Sec := 1 to 30 do
      begin
        Sleep(1000);
        for I := 0 to SlowHdr.Count - 1 do
          if HdrClosedAt[I] = 0 then
            if PeerClosed(SlowHdr[I]) then
              HdrClosedAt[I] := SW.Elapsed.TotalSeconds
            else
              SlowHdr[I].SendString(AnsiString(Format('X-Drip-%d: abc'#13#10, [Sec])));
        for I := 0 to SlowBody.Count - 1 do
          if BodyClosedAt[I] = 0 then
            if PeerClosed(SlowBody[I]) then
              BodyClosedAt[I] := SW.Elapsed.TotalSeconds
            else
              SlowBody[I].SendString(AnsiString(StringOfChar('b', 100)));
        if (Sec >= 3) and (MinValue(HdrClosedAt) > 0) and (MinValue(BodyClosedAt) > 0) then
          Break;
        if Sec = 3 then
          Probe('during slow header and body', 4, 3, OkN, ErrN, MaxMs);
      end;
      if IsSyn then
      begin
        Check(Format('dripping header closed (%.1f-%.1f s, limit 10 s)', [MinValue(HdrClosedAt), MaxValue(HdrClosedAt)]),
          (MinValue(HdrClosedAt) > 8) and (MaxValue(HdrClosedAt) < 13));
        Check(Format('body at 100 B/s closed (%.1f-%.1f s, limit ~12 s)', [MinValue(BodyClosedAt), MaxValue(BodyClosedAt)]),
          (MinValue(BodyClosedAt) > 9) and (MaxValue(BodyClosedAt) < 16));
      end
      else
      begin
        Info('dripping header closed', Format('%.1f-%.1f s (0 = not within 30 s)', [MinValue(HdrClosedAt), MaxValue(HdrClosedAt)]));
        Info('body at 100 B/s closed', Format('%.1f-%.1f s (0 = not within 30 s)', [MinValue(BodyClosedAt), MaxValue(BodyClosedAt)]));
      end;
    finally
      SlowHdr.Free;
      SlowBody.Free;
    end;
  end;

  // 4. recovery
  Probe('after attacks', 8, 5, OkN, ErrN, MaxMs);
  Check('recovery: normal clients after attacks', (ErrN = 0) and (MaxMs < 1000), Format('ok %d, errors %d, max %.0f ms', [OkN, ErrN, MaxMs]));

  Log(Format('RESULT DoS test engine=%s ssl=%s: OK %d, FAIL %d, INFO %d', [FEngine, BoolToStr(FP.SSL, True), FPass, FFail, FInfo]));
end;

