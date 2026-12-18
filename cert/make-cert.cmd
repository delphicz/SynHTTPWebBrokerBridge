@echo off
rem Creates the self-signed test certificate for SynWebTest (key password: test).
rem Requires openssl.exe in PATH.
cd /d "%~dp0"
openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -subj "/CN=localhost" ^
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" ^
  -keyout server.key -passout pass:test -out server.crt
