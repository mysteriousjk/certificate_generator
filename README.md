Certificate Generator (.NET 9)

This console app creates an RSA key pair and a self-signed X.509 certificate, exporting:

- private_key.pem (PKCS#8)
- public_key.pem (SubjectPublicKeyInfo)
- certificate.crt (PEM)
- certificate.cer (DER)
- certificate.pfx (with or without password)

Build

1. Prerequisite: .NET SDK 9.0+
2. From the project directory:
   - dotnet build

Run

Default run (uses CN=Sample Cert, 2048-bit, 1 year, outputs to ./out):

dotnet run --

With options:

dotnet run -- --subject "CN=My Test" --key-size 3072 --years 2 --out ./out --pfx-pass secret

Options

- --subject "CN=Name"      Subject/Distinguished Name (default: CN=Sample Cert)
- --key-size 2048          RSA key size (default: 2048)
- --years 1                Validity in years (default: 1)
- --out ./out              Output directory (default: ./out)
- --pfx-pass secret        Optional PFX password
- -h, --help               Show help

Notes

- The PFX file includes the private key. Protect it appropriately.
- Generated cert includes EKUs for server and client authentication and basic key usages.

