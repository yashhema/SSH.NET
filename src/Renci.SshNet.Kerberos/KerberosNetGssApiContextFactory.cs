using System;
using System.Globalization;
using System.Security.Cryptography.X509Certificates;

using Kerberos.NET.Client;
using Kerberos.NET.Configuration;
using Kerberos.NET.Credentials;

using Renci.SshNet.Security.Gssapi;

namespace Renci.SshNet.Kerberos
{
    /// <summary>
    /// Factory for creating GSS-API contexts using Kerberos.NET library.
    /// </summary>
    /// <remarks>
    /// This factory provides full control over Kerberos authentication,
    /// including explicit KDC configuration that is not dependent on
    /// system configuration or DNS.
    /// </remarks>
    public sealed class KerberosNetGssApiContextFactory : IGssApiContextFactory
    {
        private readonly Func<string, KerberosClient> _clientFactory;
        private readonly KerberosCredential _credential;

        private KerberosNetGssApiContextFactory(Func<string, KerberosClient> clientFactory, KerberosCredential credential)
        {
            _clientFactory = clientFactory ?? throw new ArgumentNullException(nameof(clientFactory));
            _credential = credential ?? throw new ArgumentNullException(nameof(credential));
        }

        /// <summary>
        /// Creates a factory using username and password authentication.
        /// </summary>
        /// <param name="username">The Kerberos principal (e.g., "user@DOMAIN.COM").</param>
        /// <param name="password">The password.</param>
        /// <param name="kdcHost">The KDC hostname or IP address.</param>
        /// <param name="kdcPort">The KDC port (default: 88).</param>
        /// <returns>A new factory instance.</returns>
        public static KerberosNetGssApiContextFactory CreateFromPassword(
            string username,
            string password,
            string kdcHost,
            int kdcPort = 88)
        {
            ArgumentNullException.ThrowIfNullOrEmpty(username);
            ArgumentNullException.ThrowIfNullOrEmpty(password);
            ArgumentNullException.ThrowIfNullOrEmpty(kdcHost);

            // Extract realm from username (e.g., "Administrator@PAMLAB.LOCAL" -> "PAMLAB.LOCAL")
            var realm = ExtractRealm(username);

            var credential = new KerberosPasswordCredential(username, password);
            var clientFactory = CreateClientFactory(realm, kdcHost, kdcPort);

            return new KerberosNetGssApiContextFactory(clientFactory, credential);
        }

        /// <summary>
        /// Creates a factory using certificate (PKINIT) authentication.
        /// </summary>
        /// <param name="username">The Kerberos principal (e.g., "user@DOMAIN.COM").</param>
        /// <param name="certificate">The X.509 certificate with private key.</param>
        /// <param name="kdcHost">The KDC hostname or IP address.</param>
        /// <param name="kdcPort">The KDC port (default: 88).</param>
        /// <returns>A new factory instance.</returns>
        public static KerberosNetGssApiContextFactory CreateFromCertificate(
            string username,
            X509Certificate2 certificate,
            string kdcHost,
            int kdcPort = 88)
        {
            ArgumentNullException.ThrowIfNullOrEmpty(username);
            ArgumentNullException.ThrowIfNull(certificate);
            ArgumentNullException.ThrowIfNullOrEmpty(kdcHost);

            // Extract realm from username (e.g., "Administrator@PAMLAB.LOCAL" -> "PAMLAB.LOCAL")
            var realm = ExtractRealm(username);

            // Use NoRevocationCheckAsymmetricCredential to skip CRL checking
            // which may not be accessible in all environments
            var credential = new NoRevocationCheckAsymmetricCredential(certificate, username);
            var clientFactory = CreateClientFactory(realm, kdcHost, kdcPort);

            return new KerberosNetGssApiContextFactory(clientFactory, credential);
        }

        /// <inheritdoc />
        public IGssApiContext CreateContext(string targetName, GssApiContextOptions? options = null)
        {
            var client = _clientFactory(targetName);
            return new KerberosNetGssApiContext(client, _credential, targetName);
        }

        private static Func<string, KerberosClient> CreateClientFactory(string realm, string kdcHost, int kdcPort)
        {
            return _ =>
            {
                var config = Krb5Config.Default();

                // Set the default realm
                config.Defaults.DefaultRealm = realm;

                // Disable DNS lookup - we're providing explicit KDC
                config.Defaults.DnsLookupKdc = false;

                var client = new KerberosClient(config);

                // Pin the KDC for this realm - format is "host:port" or just "host"
                var kdcAddress = kdcPort == 88 ? kdcHost : string.Format(CultureInfo.InvariantCulture, "{0}:{1}", kdcHost, kdcPort);
                client.PinKdc(realm, kdcAddress);

                return client;
            };
        }

        private static string ExtractRealm(string principal)
        {
            // Extract realm from principal (e.g., "user@REALM" -> "REALM")
            var atIndex = principal.IndexOf('@', StringComparison.Ordinal);
            if (atIndex < 0 || atIndex == principal.Length - 1)
            {
                throw new ArgumentException($"Principal '{principal}' must include realm (e.g., 'user@DOMAIN.COM')", nameof(principal));
            }

            return principal.Substring(atIndex + 1).ToUpperInvariant();
        }
    }
}
