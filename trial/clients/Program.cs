using DotPulsar;
using DotPulsar.Extensions;
using System.Security.Cryptography.X509Certificates;
try
{
    var ca = X509CertificateLoader.LoadCertificateFromFile(args[1]);
    await using var client = PulsarClient.Builder().ServiceUrl(new Uri(args[0])).TrustedCertificateAuthority(ca).VerifyCertificateName(true).Build();
    await using var producer = client.NewProducer(Schema.String).Topic("persistent://public/default/dotnet").Create();
    using var timeout = new CancellationTokenSource(12000);
    await producer.Send("x", timeout.Token);
    Console.WriteLine("sent");
}
catch (Exception e) { Console.WriteLine("FAIL " + e.GetType().Name); }
