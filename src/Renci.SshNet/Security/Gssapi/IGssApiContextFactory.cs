namespace Renci.SshNet.Security.Gssapi
{
    /// <summary>
    /// Factory interface for creating GSS-API authentication contexts.
    /// </summary>
    public interface IGssApiContextFactory
    {
        /// <summary>
        /// Creates a new GSS-API context for authentication.
        /// </summary>
        /// <param name="targetName">The target service principal name (SPN), e.g., "host/server.domain.com".</param>
        /// <param name="options">Optional configuration options for the context.</param>
        /// <returns>A new GSS-API context.</returns>
        IGssApiContext CreateContext(string targetName, GssApiContextOptions options = null);
    }
}
