namespace Renci.SshNet.Security.Gssapi
{
    /// <summary>
    /// Configuration options for GSS-API authentication contexts.
    /// </summary>
    public class GssApiContextOptions
    {
        /// <summary>
        /// Gets or sets a value indicating whether to delegate credentials to the server.
        /// </summary>
        /// <remarks>
        /// Credential delegation allows the SSH server to authenticate on your behalf to other services.
        /// This requires a forwardable Kerberos ticket.
        /// </remarks>
        public bool DelegateCredentials { get; set; }

        /// <summary>
        /// Gets or sets a value indicating whether mutual authentication is required.
        /// </summary>
        /// <remarks>
        /// When true, both client and server must authenticate to each other.
        /// This is recommended for security but may not be supported by all servers.
        /// </remarks>
        public bool MutualAuthentication { get; set; } = true;

        /// <summary>
        /// Gets default options with mutual authentication enabled and no credential delegation.
        /// </summary>
        public static GssApiContextOptions Default { get; } = new GssApiContextOptions();
    }
}
