# windows.ps1: the two ways to serve TLS with Windows' own library (Schannel): .NET's SslStream, and HTTP.sys, which is the TLS part of IIS.
param([string]$Kind, [int]$Port, [string]$Cert, [string]$Version = "")
$ErrorActionPreference = "Stop"
$x = Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -like "*O=$Cert*" | Select-Object -First 1
if (-not $x) { throw "no certificate O=$Cert" }
if ($Kind -eq "sslstream") {
    Add-Type -TypeDefinition @"
using System; using System.Net; using System.Net.Security; using System.Net.Sockets; using System.Security.Authentication; using System.Security.Cryptography.X509Certificates; using System.Threading.Tasks;
public static class TlsServer {
    public static void Run(int port, X509Certificate2 cert, SslProtocols versions) {
        var l = new TcpListener(IPAddress.Loopback, port); l.Start();
        while (true) {
            var c = l.AcceptTcpClient();
            Task.Run(() => { try { using (c) using (var s = new SslStream(c.GetStream())) {
                s.AuthenticateAsServer(new SslServerAuthenticationOptions { ServerCertificate = cert, EnabledSslProtocols = versions });
                s.Write(System.Text.Encoding.ASCII.GetBytes("HTTP/1.0 200 OK\r\n\r\nok\n")); } } catch (Exception) { } });
        }
    }
}
"@
    $versions = switch ($Version) { "1.2" { "Tls12" } "1.3" { "Tls13" } default { "None" } }       # None: Windows chooses
    [TlsServer]::Run($Port, $x, $versions)
}
else {
    $more = @(); if ($Version -eq "1.2") { $more = @("disabletls13=enable") }
    netsh http add sslcert ipport=127.0.0.1:$Port certhash=$($x.Thumbprint) appid='{5b1c7f0e-3a52-4c60-9a0f-6d2f7a1f2b11}' certstorename=MY @more
    if ($LASTEXITCODE) { exit 1 }
    netsh http show sslcert ipport=127.0.0.1:$Port
    $l = [Net.HttpListener]::new(); $l.Prefixes.Add("https://127.0.0.1:$Port/"); $l.Prefixes.Add("https://tls.example.test:$Port/"); $l.Start()
    while ($true) { $c = $l.GetContext(); $c.Response.StatusCode = 200; $c.Response.Close() }
}
