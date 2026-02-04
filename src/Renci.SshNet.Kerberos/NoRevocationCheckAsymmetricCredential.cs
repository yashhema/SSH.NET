using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

using Kerberos.NET.Credentials;

namespace Renci.SshNet.Kerberos
{
    /// <summary>
    /// A KerberosAsymmetricCredential that skips revocation checking on the KDC's certificate.
    /// Use this when CRL distribution points are not accessible.
    /// </summary>
    internal class NoRevocationCheckAsymmetricCredential : KerberosAsymmetricCredential
    {
        public NoRevocationCheckAsymmetricCredential(X509Certificate2 certificate, string? username = null)
            : base(certificate, username)
        {
        }

        /// <summary>
        /// Override to skip CRL revocation checking on KDC certificate.
        /// </summary>
        protected override void VerifyKdcSignature(SignedCms signedMessage)
        {
            // Skip revocation checking - call with verifySignatureOnly: true
            // The base class calls signedMessage.CheckSignature(verifySignatureOnly: false)
            // which does full chain validation including revocation.
            signedMessage.CheckSignature(verifySignatureOnly: true);
        }
    }
}
