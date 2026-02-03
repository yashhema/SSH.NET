#if NET8_0_OR_GREATER
using System.Net;

namespace Renci.SshNet.Security.Gssapi
{
    /// <summary>
    /// Factory for creating GSS-API contexts using .NET's NegotiateAuthentication.
    /// </summary>
    /// <remarks>
    /// This factory uses the system's Kerberos infrastructure (SSPI on Windows,
    /// native GSS-API on Linux/macOS). It requires a valid Kerberos ticket in the
    /// credential cache, which can be obtained via Windows logon or the kinit command.
    /// </remarks>
    public sealed class NegotiateGssApiContextFactory : IGssApiContextFactory
    {
        private readonly NetworkCredential _credential;

        /// <summary>
        /// Initializes a new instance of the <see cref="NegotiateGssApiContextFactory"/> class
        /// using default (cached) credentials.
        /// </summary>
        public NegotiateGssApiContextFactory()
            : this(credential: null)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="NegotiateGssApiContextFactory"/> class
        /// with explicit credentials.
        /// </summary>
        /// <param name="credential">The network credentials to use, or null for cached credentials.</param>
        public NegotiateGssApiContextFactory(NetworkCredential credential)
        {
            _credential = credential;
        }

        /// <summary>
        /// Creates a factory using explicit username and password.
        /// </summary>
        /// <param name="username">The username (e.g., "user" or "user@DOMAIN.COM").</param>
        /// <param name="password">The password.</param>
        /// <param name="domain">The domain (optional if included in username).</param>
        /// <returns>A new factory instance.</returns>
        public static NegotiateGssApiContextFactory Create(string username, string password, string domain = null)
        {
            return new NegotiateGssApiContextFactory(new NetworkCredential(username, password, domain));
        }

        /// <inheritdoc />
        public IGssApiContext CreateContext(string targetName, GssApiContextOptions options = null)
        {
            return new NegotiateGssApiContext(targetName, _credential, options);
        }
    }
}
#endif
