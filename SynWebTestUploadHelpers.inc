type
  TPart = record
    Field: string;
    FileName: string;
    ContentType: string;
    Data: TBytes;
    IsFile: Boolean;
  end;

function FilePart(const AField, AName, AContentType: string; const AData: TBytes): TPart;
begin
  Result.Field := AField;
  Result.FileName := AName;
  Result.ContentType := AContentType;
  Result.Data := AData;
  Result.IsFile := True;
end;

function TextPart(const AField, AValue: string): TPart;
begin
  Result.Field := AField;
  Result.FileName := '';
  Result.ContentType := '';
  Result.Data := TEncoding.UTF8.GetBytes(AValue);
  Result.IsFile := False;
end;

// multipart/form-data body as a browser builds it (header texts in UTF-8)
function BuildMultipartEx(const AParts: array of TPart; const ABoundary: string): TBytes;
var
  P: TPart;
  H: string;
begin
  Result := nil;
  for P in AParts do
  begin
    H := '--' + ABoundary + cCRLF + 'Content-Disposition: form-data; name="' + P.Field + '"';
    if P.IsFile then
      H := H + '; filename="' + P.FileName + '"' + cCRLF + 'Content-Type: ' + P.ContentType;
    H := H + cCRLF + cCRLF;
    Result := Result + TEncoding.UTF8.GetBytes(H) + P.Data + TEncoding.UTF8.GetBytes(cCRLF);
  end;
  Result := Result + TEncoding.UTF8.GetBytes('--' + ABoundary + '--' + cCRLF);
end;

// what /upload2 must answer for the parts
function ExpectedUpload2(const AParts: array of TPart; const AExpectedNames: array of string): string;
var
  P: TPart;
  N, I: Integer;
  Name: string;
begin
  N := 0;
  for P in AParts do
    if P.IsFile then
      Inc(N);
  Result := 'files=' + IntToStr(N) + #10;
  I := 0;
  for P in AParts do
    if P.IsFile then
    begin
      if I <= High(AExpectedNames) then
        Name := AExpectedNames[I]
      else
        Name := P.FileName;
      Result := Result + Format('file:%s|%s|%s|%d|%s'#10, [P.Field, Name, P.ContentType, Length(P.Data), MD5Hex(P.Data)]);
      Inc(I);
    end;
  for P in AParts do
    if not P.IsFile then
      try
        Result := Result + 'field:' + P.Field + '=' + TEncoding.UTF8.GetString(P.Data) + #10;
      except
        on EEncodingError do
          Result := Result + 'field:' + P.Field + '=<invalid UTF-8>' + #10;
      end;
end;

// Random binary data with sequences that confuse multipart parsers: CRLF, "--",
// the boundary without its last character, NUL / $FF runs, header-like text.
// The full delimiter (CRLF + "--" + boundary) never occurs, as a browser guarantees.
function NastyBytes(ASize: Integer; const ABoundary: string; ASeed: Cardinal): TBytes;
var
  I, J, K: Integer;
  X: Cardinal;
  Ins: array of RawByteString;
  S: RawByteString;
begin
  SetLength(Result, ASize);
  X := ASeed;
  for I := 0 to ASize - 1 do
  begin
    X := Cardinal((UInt64(X) * 1103515245 + 12345) and $FFFFFFFF); // no overflow with $Q+
    Result[I] := Byte(X shr 16);
  end;
  // boundary fragments are fenced by 'X' so that random neighbour bytes cannot complete them
  Ins := [#13#10, #13#10'--', 'X'#13#10'--' + RawByteString(Copy(ABoundary, 1, Length(ABoundary) - 1)) + 'X',
    'X--' + RawByteString(Copy(ABoundary, 2, MaxInt)) + 'X', #13#10#13#10, #0#0#0#0, #$FF#$FF#$FF,
    #13#10'Content-Disposition: form-data; name="x"'#13#10#13#10, #13, #10, '--'];
  I := 7;
  K := 0;
  while I < ASize do
  begin
    S := Ins[K mod Length(Ins)];
    for J := 1 to Length(S) do
      if I + J - 1 < ASize then
        Result[I + J - 1] := Byte(S[J]);
    Inc(K);
    Inc(I, 997);
  end;
end;

function BytesToAnsi(const B: TBytes): AnsiString;
begin
  SetLength(Result, Length(B));
  if Length(B) > 0 then
    Move(B[0], Result[1], Length(B));
end;

function MemInfo: string;
var
  C: TProcessMemoryCounters;
begin
  C.cb := SizeOf(C);
  if GetProcessMemoryInfo(GetCurrentProcess, @C, SizeOf(C)) then
    Result := Format('commit %.0f MB (peak %.0f MB), working set %.0f MB (peak %.0f MB)',
      [C.PagefileUsage / 1048576, C.PeakPagefileUsage / 1048576, C.WorkingSetSize / 1048576, C.PeakWorkingSetSize / 1048576])
  else
    Result := '?';
end;

function Shorten(const S: string): string;
begin
  Result := StringReplace(S, #10, ' | ', [rfReplaceAll]);
  if Length(Result) > 400 then
    Result := Copy(Result, 1, 400) + '...';
end;

