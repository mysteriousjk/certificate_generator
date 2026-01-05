using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

// Simple RSA keypair and self-signed certificate generator
// CLI options:
//   --subject "CN=Name"      Subject/Distinguished Name (default: CN=Sample Cert)
//   --key-size 2048          RSA key size (default: 2048)
//   --years 1                Validity in years (default: 1)
//   --out ./out              Output directory (default: ./out)
//   --pfx-pass secret        Optional PFX password

if (args.Contains("--help") || args.Contains("-h"))
{
    PrintHelp();
    return;
}

var config = ParseArgs(args);
string subjectName = config.SubjectName;
int keySize = config.KeySize;
int validityYears = config.ValidityYears;
string outputDir = config.OutputDirectory;
string? pfxPassword = config.PfxPassword;

Directory.CreateDirectory(outputDir);

using RSA rsa = RSA.Create(keySize);

var distinguishedName = new X500DistinguishedName(subjectName);
var request = new CertificateRequest(
    distinguishedName,
    rsa,
    HashAlgorithmName.SHA256,
    RSASignaturePadding.Pkcs1
);

// Basic Constraints: Subject is allowed to sign (CA=false here), path length not allowed
request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));

// Key Usage: digitalSignature and keyEncipherment are common for TLS certs
request.CertificateExtensions.Add(
    new X509KeyUsageExtension(
        X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
        true
    )
);

// Enhanced Key Usage: serverAuth and clientAuth
request.CertificateExtensions.Add(
    new X509EnhancedKeyUsageExtension(
        new OidCollection
        {
            new Oid("1.3.6.1.5.5.7.3.1"), // Server Authentication
            new Oid("1.3.6.1.5.5.7.3.2")  // Client Authentication
        },
        false
    )
);

DateTimeOffset notBefore = DateTimeOffset.UtcNow.AddDays(-1);
DateTimeOffset notAfter = notBefore.AddYears(validityYears);

using X509Certificate2 certificate = request.CreateSelfSigned(notBefore, notAfter);

// Export keys and certificate in PEM formats
string privateKeyPem = rsa.ExportPkcs8PrivateKeyPem();
string publicKeyPem = rsa.ExportSubjectPublicKeyInfoPem();
string certificatePem = certificate.ExportCertificatePem();

// Also export a PFX containing the private key and certificate
byte[] pfxBytes = pfxPassword is null
    ? certificate.Export(X509ContentType.Pfx)
    : certificate.Export(X509ContentType.Pfx, pfxPassword);

string privateKeyPath = Path.Combine(outputDir, "private_key.pem");
string publicKeyPath = Path.Combine(outputDir, "public_key.pem");
string certPemPath = Path.Combine(outputDir, "certificate.crt");
string certDerPath = Path.Combine(outputDir, "certificate.cer");
string pfxPath = Path.Combine(outputDir, "certificate.pfx");

await File.WriteAllTextAsync(privateKeyPath, privateKeyPem);
await File.WriteAllTextAsync(publicKeyPath, publicKeyPem);
await File.WriteAllTextAsync(certPemPath, certificatePem);
await File.WriteAllBytesAsync(certDerPath, certificate.Export(X509ContentType.Cert));
await File.WriteAllBytesAsync(pfxPath, pfxBytes);

Console.WriteLine($"Generated files in: {outputDir}");
Console.WriteLine("- private_key.pem (PKCS#8)");
Console.WriteLine("- public_key.pem (SubjectPublicKeyInfo)");
Console.WriteLine("- certificate.crt (PEM)");
Console.WriteLine("- certificate.cer (DER)");
Console.WriteLine(pfxPassword is null
    ? "- certificate.pfx (no password)"
    : "- certificate.pfx (password protected)");

static void PrintHelp()
{
    Console.WriteLine("Certificate Generator");
    Console.WriteLine("Usage: certficategenerator [options]");
    Console.WriteLine("Options:");
    Console.WriteLine("  --subject \"CN=Name\"      Subject/Distinguished Name (default: CN=Sample Cert)");
    Console.WriteLine("  --key-size 2048          RSA key size (default: 2048)");
    Console.WriteLine("  --years 1                Validity in years (default: 1)");
    Console.WriteLine("  --out ./out              Output directory (default: ./out)");
    Console.WriteLine("  --pfx-pass secret        Optional PFX password");
    Console.WriteLine("  -h, --help               Show help");
}

static (string SubjectName, int KeySize, int ValidityYears, string OutputDirectory, string? PfxPassword) ParseArgs(string[] args)
{
    string subjectName = "CN=Sample Cert";
    int keySize = 2048;
    int validityYears = 1;
    string outputDir = Path.Combine(Environment.CurrentDirectory, "out");
    string? pfxPassword = null;

    var queue = new Queue<string>(args);
    while (queue.Count > 0)
    {
        string option = queue.Dequeue();
        switch (option)
        {
            case "--subject":
                if (queue.Count == 0) throw new ArgumentException("--subject requires a value");
                subjectName = queue.Dequeue();
                break;
            case "--key-size":
                if (queue.Count == 0) throw new ArgumentException("--key-size requires a value");
                if (!int.TryParse(queue.Dequeue(), out keySize) || keySize < 1024)
                    throw new ArgumentException("--key-size must be an integer >= 1024");
                break;
            case "--years":
                if (queue.Count == 0) throw new ArgumentException("--years requires a value");
                if (!int.TryParse(queue.Dequeue(), out validityYears) || validityYears <= 0)
                    throw new ArgumentException("--years must be a positive integer");
                break;
            case "--out":
                if (queue.Count == 0) throw new ArgumentException("--out requires a value");
                outputDir = Path.GetFullPath(queue.Dequeue());
                break;
            case "--pfx-pass":
                if (queue.Count == 0) throw new ArgumentException("--pfx-pass requires a value");
                pfxPassword = queue.Dequeue();
                break;
            default:
                throw new ArgumentException($"Unknown option: {option}");
        }
    }

    return (subjectName, keySize, validityYears, outputDir, pfxPassword);
}
