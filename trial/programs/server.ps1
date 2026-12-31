# A server with the TLS of Windows and its defaults. SslStream: .NET. HttpSys: http.sys, the web server of the kernel that IIS uses too.
param([string]$Kind, [int]$Port, [string]$Pfx)
$ErrorActionPreference = 'Stop'
$flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]
$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Pfx, 'trial', $flags::MachineKeySet -bor $flags::PersistKeySet)

if ($Kind -eq 'HttpSys') {
    $store = [System.Security.Cryptography.X509Certificates.X509Store]::new('My', 'LocalMachine')
    $store.Open('ReadWrite')
    $store.Add($cert)
    $store.Close()
    netsh http delete sslcert "ipport=0.0.0.0:$Port" | Out-Null
    netsh http add sslcert "ipport=0.0.0.0:$Port" "certhash=$($cert.Thumbprint)" 'appid={7d6d1a0e-9d0f-4a55-8a53-1f0c5a3e4804}'
    $listener = [System.Net.HttpListener]::new()
    $listener.Prefixes.Add("https://+:$Port/")
    $listener.Start()
    $body = [Text.Encoding]::ASCII.GetBytes("ok`n")
    while ($true) {
        $context = $listener.GetContext()
        $context.Response.OutputStream.Write($body, 0, $body.Length)
        $context.Response.Close()
    }
}

$answer = [Text.Encoding]::ASCII.GetBytes("HTTP/1.0 200 OK`r`nContent-Length: 3`r`n`r`nok`n")
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
$listener.Start()
while ($true) {
    $client = $listener.AcceptTcpClient()
    try {
        $client.ReceiveTimeout = 5000
        $stream = [System.Net.Security.SslStream]::new($client.GetStream(), $false)
        $stream.AuthenticateAsServer($cert)
        [void]$stream.Read([byte[]]::new(4096), 0, 4096)
        $stream.Write($answer, 0, $answer.Length)
        $stream.ShutdownAsync().Wait()
    } catch {
        Write-Output "connection ended: $_"
    } finally {
        $client.Dispose()
    }
}
