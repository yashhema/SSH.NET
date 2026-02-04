using System;
using System.Globalization;

using Kerberos.NET.Client;
using Kerberos.NET.Configuration;
using Kerberos.NET.Credentials;

using Renci.SshNet.Security.Gssapi;

namespace Renci.SshNet.Kerberos
{
    /// <summary>
    /// Factory for creating GSS-API contexts using S4U (Service for User) constrained delegation.
    /// </summary>
    /// <remarks>
    /// This factory enables a service account to authenticate on behalf of another user
    /// using Kerberos constrained delegation (S4U2Self and S4U2Proxy).
    /// </remarks>
    public sealed class S4UGssApiContextFactory : IGssApiContextFactory
    {
        private readonly string _serviceUsername;
        private readonly string _servicePassword;
        private readonly string _serviceSpn;
        private readonly string _impersonateUser;
        private readonly string _realm;
        private readonly string _kdcHost;
        private readonly int _kdcPort;

        private S4UGssApiContextFactory(
            string serviceUsername,
            string servicePassword,
            string serviceSpn,
            string impersonateUser,
            string realm,
            string kdcHost,
            int kdcPort)
        {
            _serviceUsername = serviceUsername;
            _servicePassword = servicePassword;
            _serviceSpn = serviceSpn;
            _impersonateUser = impersonateUser;
            _realm = realm;
            _kdcHost = kdcHost;
            _kdcPort = kdcPort;
        }

        /// <summary>
        /// Creates a factory for S4U constrained delegation.
        /// </summary>
        /// <param name="serviceUsername">The service account principal (e.g., "svc@DOMAIN.COM").</param>
        /// <param name="servicePassword">The service account password.</param>
        /// <param name="impersonateUser">The user to impersonate (e.g., "targetuser@DOMAIN.COM").</param>
        /// <param name="kdcHost">The KDC hostname or IP address.</param>
        /// <param name="kdcPort">The KDC port (default: 88).</param>
        /// <returns>A new factory instance.</returns>
        /// <remarks>
        /// The service account must be configured in Active Directory with constrained delegation
        /// permissions to the target service principal.
        /// </remarks>
        public static S4UGssApiContextFactory Create(
            string serviceUsername,
            string servicePassword,
            string impersonateUser,
            string kdcHost,
            int kdcPort = 88)
        {
            ArgumentNullException.ThrowIfNullOrEmpty(serviceUsername);
            ArgumentNullException.ThrowIfNullOrEmpty(servicePassword);
            ArgumentNullException.ThrowIfNullOrEmpty(impersonateUser);
            ArgumentNullException.ThrowIfNullOrEmpty(kdcHost);

            // Extract realm from service username (e.g., "PAMProxy@PAMLAB.LOCAL" -> "PAMLAB.LOCAL")
            var realm = ExtractRealm(serviceUsername);

            // Use krbtgt as service SPN for S4U2Self when no explicit SPN is provided
            // This allows S4U2Self to work without the service account having an SPN registered
            var serviceSpn = $"krbtgt/{realm}";

            return new S4UGssApiContextFactory(
                serviceUsername,
                servicePassword,
                serviceSpn,
                impersonateUser,
                realm,
                kdcHost,
                kdcPort);
        }

        /// <summary>
        /// Creates a factory for S4U constrained delegation with explicit service SPN.
        /// </summary>
        /// <param name="serviceUsername">The service account principal (e.g., "svc@DOMAIN.COM").</param>
        /// <param name="servicePassword">The service account password.</param>
        /// <param name="serviceSpn">The service account's own SPN (e.g., "PAMSvc/proxy.domain.com").</param>
        /// <param name="impersonateUser">The user to impersonate (e.g., "targetuser@DOMAIN.COM").</param>
        /// <param name="kdcHost">The KDC hostname or IP address.</param>
        /// <param name="kdcPort">The KDC port (default: 88).</param>
        /// <returns>A new factory instance.</returns>
        public static S4UGssApiContextFactory CreateWithServiceSpn(
            string serviceUsername,
            string servicePassword,
            string serviceSpn,
            string impersonateUser,
            string kdcHost,
            int kdcPort = 88)
        {
            ArgumentNullException.ThrowIfNullOrEmpty(serviceUsername);
            ArgumentNullException.ThrowIfNullOrEmpty(servicePassword);
            ArgumentNullException.ThrowIfNullOrEmpty(serviceSpn);
            ArgumentNullException.ThrowIfNullOrEmpty(impersonateUser);
            ArgumentNullException.ThrowIfNullOrEmpty(kdcHost);

            var realm = ExtractRealm(serviceUsername);

            return new S4UGssApiContextFactory(
                serviceUsername,
                servicePassword,
                serviceSpn,
                impersonateUser,
                realm,
                kdcHost,
                kdcPort);
        }

        /// <inheritdoc />
        public IGssApiContext CreateContext(string targetName, GssApiContextOptions? options = null)
        {
            var config = Krb5Config.Default();

            // Set the default realm
            config.Defaults.DefaultRealm = _realm;

            // Disable DNS lookup - we're providing explicit KDC
            config.Defaults.DnsLookupKdc = false;

            var client = new KerberosClient(config);

            // Pin the KDC for this realm - PinKdc takes (realm, kdcAddress)
            var kdcAddress = _kdcPort == 88 ? _kdcHost : string.Format(CultureInfo.InvariantCulture, "{0}:{1}", _kdcHost, _kdcPort);
            client.PinKdc(_realm, kdcAddress);

            // Authenticate as service account
            var serviceCredential = new KerberosPasswordCredential(_serviceUsername, _servicePassword);

            return new S4UGssApiContext(client, serviceCredential, _serviceSpn, _impersonateUser, targetName);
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
