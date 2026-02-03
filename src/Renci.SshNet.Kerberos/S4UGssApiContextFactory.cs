using System;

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
        private readonly string _impersonateUser;
        private readonly string _kdcHost;
        private readonly int _kdcPort;

        private S4UGssApiContextFactory(
            string serviceUsername,
            string servicePassword,
            string impersonateUser,
            string kdcHost,
            int kdcPort)
        {
            _serviceUsername = serviceUsername;
            _servicePassword = servicePassword;
            _impersonateUser = impersonateUser;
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

            return new S4UGssApiContextFactory(
                serviceUsername,
                servicePassword,
                impersonateUser,
                kdcHost,
                kdcPort);
        }

        /// <inheritdoc />
        public IGssApiContext CreateContext(string targetName, GssApiContextOptions? options = null)
        {
            var config = Krb5Config.Default();
            var client = new KerberosClient(config);

            // Configure KDC address - PinKdc takes host:port as string
            client.PinKdc(_kdcHost, _kdcPort.ToString(System.Globalization.CultureInfo.InvariantCulture));

            // Authenticate as service account
            var serviceCredential = new KerberosPasswordCredential(_serviceUsername, _servicePassword);

            return new S4UGssApiContext(client, serviceCredential, _impersonateUser, targetName);
        }
    }
}
