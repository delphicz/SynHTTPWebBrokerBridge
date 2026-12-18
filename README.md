# SynHTTPWebBrokerBridge — Delphi WebBroker bridge on Synapse

`SynHTTPWebBrokerBridge.pas` is a drop-in replacement for Indy's `TIdHTTPWebBrokerBridge`.
It serves WebBroker applications (plain `TWebModule` or DelphiMVCFramework) with the
[Ararat Synapse](https://github.com/geby/synapse) socket library and OpenSSL 3 instead of Indy and TaurusTLS.

The naming follows Indy:

| Indy | Synapse bridge |
|---|---|
| unit `IdHTTPWebBrokerBridge` | unit `SynHTTPWebBrokerBridge` |
| `TIdHTTPWebBrokerBridge` | `TSynHTTPWebBrokerBridge` |
| `TIdHTTPAppRequest` / `TIdHTTPAppResponse` | `TSynHTTPAppRequest` / `TSynHTTPAppResponse` |
| `TIdHTTPWebBrokerBridgeRequestHandler` | `TSynHTTPWebBrokerBridgeRequestHandler` |

This repository folder also contains **SynWebTest**, a VCL test and benchmark program that runs the
same WebBroker module on either the Synapse bridge or the Indy bridge (HTTP or HTTPS) and compares them.

- Tested with Delphi 13 (Win32 and Win64), Synapse release 40, OpenSSL 3.x.
- Windows only (uses `WSAPoll` from `ws2_32.dll`).

---

## Contents

1. [Architecture](#architecture)
2. [Features](#features)
3. [Configuration](#configuration)
4. [Usage](#usage)
5. [Limitations and known gaps](#limitations-and-known-gaps)
6. [Test program SynWebTest](#test-program-synwebtest)
7. [Results: Synapse bridge vs. Indy bridge](#results-synapse-bridge-vs-indy-bridge)
8. [License](#license)

---

## Architecture

```
listen socket ─┐
               ▼
        ┌──────────────┐  first data   ┌──────────────┐  request
        │ WAITING ROOM │──────────────▶│ bounded queue│──────────▶ fixed pool of worker threads
        │ 1 thread,    │               └──────────────┘                 │
        │ WSAPoll over │                                                ▼
        │ all pending  │                                   WebRequestHandler.HandleRequest
        │ sockets      │                                   (shared web module pool)
        └──────────────┘                                                │
          │ no data within FirstDataTimeout → closed                    ▼
          │ watchdog: phase deadlines of busy workers          response, "Connection: close"
```

- **Listener / waiting room** – one thread accepts connections and keeps them in a waiting room
  (`WSAPoll`, thousands of sockets) until the client sends its first bytes. Connections that send
  nothing within `FirstDataTimeout` are closed without ever occupying a worker.
- **Bounded queue** – connections with data go into a `TThreadedQueue`. When it is full the
  connection is rejected (plain HTTP: `503 Service Unavailable`, HTTPS: closed).
- **Worker pool** – a fixed number of threads (`PoolSize`) take connections from the queue,
  do the TLS handshake, parse the request and dispatch it through the global
  `Web.WebReq.WebRequestHandler`.
- **Phase deadlines** – every worker has a deadline for its current phase (TLS handshake,
  request header, request body, sending the response). Reads use the remaining time as their
  timeout, so a worker can never be held longer than the phase limit. A watchdog in the listener
  thread additionally shuts down sockets of workers that missed their deadline (backup for
  blocking calls inside OpenSSL and for sending). The application code itself has no deadline.
- **One request per connection** – every response carries `Connection: close`.

---

## Features

### HTTP

- HTTP/1.0 and HTTP/1.1 requests, absolute-form URIs, obsolete header line folding.
- Request body via `Content-Length` or `Transfer-Encoding: chunked` (incl. trailers).
- `Expect: 100-continue` (sends `100 Continue` before reading the body).
- Limits with proper status codes: `400` bad request line / header, `408` header or body timeout,
  `413` body larger than `MaxContentLength` (the body is drained, so the client receives the
  response instead of a connection reset), `414`/`431` too long request line / header,
  `501` unknown transfer coding, `505` unsupported HTTP version.
- The body buffer grows only with data actually received, so a client announcing a huge
  `Content-Length` cannot make the server allocate memory without sending it.
- `PathInfo` is URL-decoded, `RawPathInfo` and `Query` stay raw (same as the Indy bridge).
- Header values: UTF-8 when valid, otherwise ISO-8859-1 (lossless).
- `RemoteAddr`, `Host` (without port), `ServerPort`, `Cookie`, `Authorization`, `AllHeaders`
  and `GetFieldByName` work as expected by WebBroker and DMVC (`X-Forwarded-For`, `X-Real-IP`).

### Responses

- `Content`, `ContentStream` (always sent from position 0, in 64 kB blocks), `SendRedirect`,
  `SendStream`, `WriteClient`/`WriteString`/`WriteHeaders`, custom headers, cookies
  (`Set-Cookie` via `TCookie.HeaderValue`), `Date`, `Expires`, `Last-Modified`, `WWW-Authenticate`.
- Charset of `Content` taken from `ContentType` (UTF-8 by default; same default content type
  as the Indy bridge when none is set).
- `HEAD`, `1xx`, `204` and `304` responses without a body.
- Header and body up to 64 kB are sent with **one** `send` call; `TCP_NODELAY` is set on
  accepted sockets. Small responses are therefore never delayed by Nagle / delayed ACK.

### Request body and uploads

- The whole body is read into one `TBytes` before dispatch; `RawContent` returns this array
  **without copying** (DMVC and `Web.ReqMulti` both read it, a copy per read would multiply the
  memory peak of large uploads on Win32).
- `multipart/form-data` is parsed by the RTL (`Web.ReqMulti`), exactly as with the Indy bridge;
  the bridge only has to deliver identical bytes and `Content-Type`.

### TLS

- One **shared `SSL_CTX`** per server (`TSynSSLServerContext`): certificate (chain) and key are
  loaded once, password-protected keys (PEM/DER, RSA or EC) supported, `TLS 1.2` minimum,
  `TLS 1.3` allowed, OpenSSL server-side session cache works across connections.
  The stock Synapse `TSSLOpenSSL3` would create a new `SSL_CTX` and load the key files again for
  every accepted connection.
- Optional cipher list for TLS ≤ 1.2 (`CipherList`).

### Integration

- Uses the global `WebRequestHandler`, i.e. the same web module pool as any other bridge.
  The unit registers its own request handler only when no other unit (e.g. `IdHTTPWebBrokerBridge`)
  has registered `WebRequestHandlerProc`, so both bridges can be linked into one executable.
- `WebRequestHandler.MaxConnections` (default **32** concurrent web modules) is raised to
  `PoolSize` on start (`AdjustModulePool`). With the defaults of WebBroker an application never
  handles more than 32 requests at once regardless of the HTTP server settings.
- Events `OnLog`, `OnRequestDone` (method, path, status, bytes in/out, duration),
  `OnThreadStart` / `OnThreadStop` (e.g. `CoInitialize`) – all called from listener or worker
  threads.
- Statistics: `AcceptedCount`, `RejectedCount`, `RequestCount`, `ErrorCount`, `BusyWorkers`,
  `QueueLength`, `PendingCount`, `FirstDataTimeoutCount`, `WatchdogAbortCount`.

### Synapse issue worked around

`TTCPBlockSocket.CloseSocket` calls `Purge`, which starts with `Sleep(1)`. With the default
Windows timer resolution this costs ~15.6 ms **per connection**. The bridge closes connections
without it (TLS shutdown → `shutdown(SD_SEND)` → `closesocket`). Single-thread latency of a
trivial request dropped from 19 ms to 2 ms.

---

## Configuration

| Property | Default | Meaning |
|---|---|---|
| `Active` | `False` | Start / stop the server (bind errors are raised in the calling thread). |
| `BindIP`, `DefaultPort` | `0.0.0.0`, `8080` | Listening address. |
| `PoolSize` | 32 | Worker threads. |
| `MaxQueue` | 1000 | Accepted connections with data waiting for a worker. |
| `FirstDataTimeout` | 5000 ms | Max. time in the waiting room before the first data; 0 = off. |
| `MaxPending` | 10000 | Max. connections in the waiting room. |
| `HandshakeTimeout` | 5000 ms | Whole TLS handshake. |
| `HeaderTimeout` | 10000 ms | Whole request line + header. |
| `MinTransferRate` | 10240 B/s | Minimum rate for request body and response (deadline = `HeaderTimeout` + size / rate); 0 = off. |
| `ReadTimeout` | 30000 ms | Upper bound of a single blocking read / write (socket timeout). |
| `MaxHeaderSize` | 64 kB | Request line + header. |
| `MaxContentLength` | 100 MB | Request body; 0 = unlimited. |
| `StopTimeout` | 5000 ms | Grace period for requests in progress on `Active := False`. |
| `NoDelay` | `True` | `TCP_NODELAY` on accepted sockets. |
| `AdjustModulePool` | `True` | Raise `WebRequestHandler.MaxConnections` to `PoolSize`. |
| `ServerSoftware` | `SynHTTPWebBrokerBridge` | `Server` response header. |
| `UseSSL`, `CertFile`, `KeyFile`, `KeyPassword`, `CipherList` | | HTTPS. |

---

## Usage

```pascal
uses
  Web.WebReq, SynHTTPWebBrokerBridge;

var
  Server: TSynHTTPWebBrokerBridge;
begin
  if WebRequestHandler <> nil then
    WebRequestHandler.WebModuleClass := TMyWebModule;   // or the DMVC web module

  Server := TSynHTTPWebBrokerBridge.Create(nil);
  Server.DefaultPort := 8080;
  Server.PoolSize := 32;
  Server.MaxQueue := 1000;
  Server.MaxContentLength := 50 * 1024 * 1024;
  Server.UseSSL := True;
  Server.CertFile := 'server.crt';
  Server.KeyFile := 'server.key';
  Server.KeyPassword := '...';
  Server.OnLog := ServerLog;        // called from server threads
  Server.Active := True;
  ...
  Server.Active := False;
  Server.Free;
end;
```

Switching an existing Indy based server is usually limited to the server creation code
(`TIdHTTPWebBrokerBridge` → `TSynHTTPWebBrokerBridge`, the TaurusTLS / `TIdServerIOHandler`
setup → `UseSSL` + `CertFile` / `KeyFile` / `KeyPassword`). Indy specific hooks such as
`OnParseAuthentication`, `OnQuerySSLPort` or `OnConnect` are not needed.

Required files: Synapse (`blcksock`, `synsock`, `ssl_openssl3`, `ssl_openssl3_lib`) and the
OpenSSL 3 DLLs (`libssl-3.dll` / `libcrypto-3.dll`, `-x64` variants for Win64) next to the exe.

---

## Limitations and known gaps

**Protocol**

- **No keep-alive**: one request per connection, always `Connection: close`
  (the waiting room is the base for adding it later). Behind a reverse proxy (IIS ARR, nginx)
  this costs a new TCP connection – and over HTTPS a TLS handshake – per request.
- No HTTP/2, no WebSockets, no Server-Sent Events. DMVC's `TMVCSSEController` accesses Indy
  objects directly and does not work with this bridge.
- Streaming responses (`TWebResponseStream`, Delphi 13) are not supported.
- One listening socket, IPv4 (`BindIP`); no IPv6.
- A request with both `Transfer-Encoding` and `Content-Length` is accepted (chunked wins) instead
  of being rejected.
- For duplicate header fields only the first value is returned.
- Error responses produced by the bridge (`400`, `413`, `431`, `503`, ...) are plain text, not JSON.
  An unhandled exception produces `500` with the exception message in the body.

**Memory**

- The request body is kept completely in memory (as with the Indy bridge). Size
  `MaxContentLength` × `PoolSize` for Win32.
- `RawContent` is shared, the request body must be treated as read-only.

**Robustness**

- The waiting room protects against idle connections. A client that sends one byte and then
  stops still occupies a worker for `HeaderTimeout` (TLS: `HandshakeTimeout`); `PoolSize` such
  connections delay normal clients for that time. Full protection would require the waiting room
  to receive the complete header (as `http.sys` does).
- No per-IP limits (behind a reverse proxy all requests come from one address).
- A dripping TLS handshake and slow-reading clients are covered by the watchdog
  (`shutdown()` of the socket); that this wakes every blocking call inside OpenSSL was **not**
  verified by a test.
- Every failed TLS handshake is logged via `OnLog` (a scanner can flood the log).
- `Active := False` cannot abort application code (e.g. a long database call); it waits
  `StopTimeout`, then shuts the sockets down and waits for the workers.
- HTTPS connections rejected because of a full queue are only closed (no `503`).

**Environment**

- Windows only, OpenSSL 3 required (`SSL_CTX_up_ref`, `SSL_CTX_use_PrivateKey_file`).
- Removing the Indy bridge does not remove Indy from a DMVC application: DMVC itself uses
  `IdGlobal`, `IdURI`, `IdCoderMIME`, `IdHashMessageDigest` and others.
- `Web.ReqMulti` (RTL) decodes text fields of `multipart/form-data` strictly as UTF-8; a field in
  another encoding ends with `500` – with any bridge.

**Not tested**

- Real network (LAN latency, packet loss), reverse proxy (IIS ARR), long soak tests,
  Release builds, clients other than Synapse `THTTPSend`, Delphi `THTTPClient` and Chrome (HTTP only).

---

## Test program SynWebTest

![SynWebTest](test.png)

A VCL application with a WebBroker server and an HTTP client / load generator in one process.

**Server (left)**
- Engine **Synapse** (`TSynHTTPWebBrokerBridge`) or **Indy** (`TIdHTTPWebBrokerBridge` + TaurusTLS,
  configured like a typical production server: no keep-alive, Nagle off, `MaxConnections` = pool).
- HTTP or HTTPS, certificate / key / password, pool, queue, max. body size.
- Live statistics (accepted, rejected, requests, errors, busy workers, queue, waiting room,
  connections closed without data, watchdog aborts, web modules).

**Client (right)** – Synapse `THTTPSend` and raw sockets.

| Scenario | What it does |
|---|---|
| `functional` | 21 checks: GET/HEAD, JSON, echo 1 MB and empty, multipart upload, 5 MB `ContentStream`, status codes, redirect, cookies, headers / query / path decoding, `500` from an exception, `404`; raw sockets: chunked body, `Expect: 100-continue`, bad request line (`400`), 70 kB header (`431`), body over limit (`413`); 50 parallel requests with a pool of 16 (queueing). |
| `uploads` | 20 multipart checks against `/upload2` (size + MD5 of every file and all fields): sizes 0 B … 9.4 MB incl. the 64 kB block boundaries, binary data full of `CRLF`, `--` and boundary fragments, files ending with `CRLF` / `--`, UTF-8 file names, several files and fields, `Expect: 100-continue`, chunked, a slow client, over-limit upload, 16 × 10 parallel 1 MB uploads with memory figures. |
| `dos` | 200 idle connections, 16 connections sending one byte, dripping header (one line per second), slow body (100 B/s), each while normal clients are measured; recovery check. |
| `hello`, `json`, `echo`, `upload`, `big`, `sleep`, `mix` | Load test: *threads* × *requests*, payload size; avg / p50 / p90 / p99 / max latency, req/s, error kinds. |

Server endpoints of the demo web module: `/hello`, `/engine`, `/json?n=`, `/echo`, `/upload`,
`/upload2`, `/big?size=`, `/sleep?ms=`, `/status?code=`, `/cookie`, `/redirect`, `/headers`,
`/error`, `/api/swagger.json` and `/swagger/*` (static files served as `TFileStream`, used to
check a real Swagger UI in a browser).

**Files**
- `SynWebTest.log` – log of all runs; result lines start with `RESULT`.
- `SynWebTest.csv` – one line per load run (engine, TLS, scenario, threads, req/s, latencies).
- `cert\make-cert.cmd` – creates the self-signed test certificate `cert\server.crt` / `cert\server.key`
  for `localhost` / `127.0.0.1`, key password `test` (requires `openssl` in `PATH`). Run it once
  before the HTTPS tests; the certificate is not part of the repository.
- OpenSSL 3 DLLs next to the exe.

**Notes**
- *timeBeginPeriod(1) client*: the Synapse client calls `Sleep(1)` when closing a socket; with
  the default timer resolution that adds ~15.6 ms to every measured request. The option only
  affects this process.
- `/leaks` reports memory leaks on shutdown also outside the debugger; use **Exit** for a
  normal shutdown.
- The tests in this document were run by an external UI automation agent (not included; its units
  are commented out in `SynWebTest.dpr`). All controls have names, so any UI automation tool can
  drive the program: select the scenario, click `btnRun` and wait until `btnRun.Enabled` is `True`;
  the summary is in `lblResult.Caption` (`DONE ...`).
- The Indy engine needs TaurusTLS; add its `Source` folder to the project search path if it is not in the global library path.

---

## Results: Synapse bridge vs. Indy bridge

All numbers: Win32 Debug build, localhost, client and server in the same process
(numbers are relative, not absolute server capacity).

### Load (16 threads × 300 requests, pool 32, client with `timeBeginPeriod(1)`)

| | Synapse | Indy |
|---|---|---|
| HTTP hello | **3193 req/s**, p99 24 ms | 2051 req/s, p99 35 ms |
| HTTP mix | **2747 req/s**, p99 24 ms | 1682 req/s, p99 52 ms |
| HTTPS hello | **1189 req/s**, p99 25 ms | 997 req/s, p99 35 ms |
| HTTPS mix | **1075 req/s**, p99 26 ms | 918 req/s, p99 41 ms |

`mix` = hello, JSON, 10 kB echo, 10 kB download, 10 kB multipart upload. No errors in any run
(4 800 requests each).

### Functional test

| | Synapse | Indy |
|---|---|---|
| HTTP and HTTPS | 21 passed, 0 failed | 16 passed, 2 failed |

Differences found on the Indy side:
- `Set-Cookie` is sent with `Expires=Thu, 28-Dec-1899` – browsers drop the cookie immediately;
  `Request.Cookie` is empty.
- Bad request line and a 70 kB header: Indy closes the connection without a response.
- 50 parallel requests with `MaxConnections` = 16: Indy refuses the extra connections
  (30 resp. 17 of 50 failed), the Synapse bridge queues them (all done in ~0.9 s = 4 × 200 ms).

### Uploads (`uploads` scenario)

| | Synapse | Indy |
|---|---|---|
| HTTP | 20 passed, 488 MB/s | 19 passed, upload over the limit accepted (Indy has no limit) |
| HTTPS | 20 passed, 346 MB/s | 18 passed, 1 failed: 4 of 160 parallel uploads failed (not analysed, probably `MaxConnections` = 16) |
| Memory peak, parallel 1 MB uploads | 98–106 MB | 110–117 MB |

### DoS (pool 16)

| Attack | Synapse HTTP | Synapse HTTPS | Indy HTTP |
|---|---|---|---|
| 200 idle connections | clients served (max 24 ms), closed within 5 s | same | **all 40 client requests failed** |
| 16 connections × 1 byte | closed after 10.0 s, clients waited ≤ 9.7 s | closed after 5.0 s, clients waited ≤ 4.7 s | **clients failed**, connections still open after 25 s |
| dripping header | closed after 10.0 s | – | not closed within 30 s |
| body at 100 B/s | closed after 12.0 s | – | not closed within 30 s |
| recovery | OK | OK | OK |

### Real DMVC application

The bridge was also checked in an existing DelphiMVCFramework application (HTTPS, Win32 and Win64)
with the application's own API test suite: about 260 requests covering CRUD of ~40 entities,
multipart file upload, download with byte comparison, public file links and rejected uploads.
Each build was run once with the Indy bridge and once with the Synapse bridge:

| Build | Result |
|---|---|
| Win32 | identical with both bridges: 222 OK, 17 errors, 24 skipped |
| Win64 | every executed step with the same status code with both bridges |

The errors are the same application-level responses (`405` / `500` from the application's own
logic) with both bridges, not HTTP layer problems. The application log showed no error of the
bridge; a ~900 kB `swagger.json` was served on every run.

### What the comparison shows

- Same functional behaviour for a real DMVC application, incl. multipart uploads and binary
  downloads.
- Higher throughput and lower tail latency, mainly thanks to the shared TLS context, a single
  `send` for small responses and closing sockets without Synapse's `Sleep(1)`.
- A fixed pool with a queue and phase deadlines instead of a thread per connection: bursts
  above the pool size wait instead of failing, idle and slow connections are closed.
- Weak spot compared to a full HTTP stack: no keep-alive yet.

---

## License

BSD 3-Clause License (the same terms as Ararat Synapse), Copyright (c) 2026, Radek Cervinka,
delphi.cz – see [LICENSE](LICENSE).

Third-party components keep their own licenses: Ararat Synapse (BSD-style, Lukas Gebauer),
OpenSSL (Apache License 2.0); Indy and TaurusTLS are used only by the test program.
