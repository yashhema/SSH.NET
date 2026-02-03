using System;

namespace Renci.SshNet.Security.Gssapi
{
    /// <summary>
    /// Represents a stateful GSS-API authentication context.
    /// </summary>
    public interface IGssApiContext : IDisposable
    {
        /// <summary>
        /// Gets a value indicating whether the authentication exchange has been completed.
        /// </summary>
        bool IsEstablished { get; }

        /// <summary>
        /// Gets a value indicating whether MIC (Message Integrity Code) is available.
        /// When false, the authentication method will send EXCHANGE_COMPLETE instead of MIC.
        /// </summary>
        bool IsMicAvailable { get; }

        /// <summary>
        /// Gets the next token to send to the server based on the incoming token.
        /// </summary>
        /// <param name="incomingToken">The token received from the server, or empty on first call.</param>
        /// <param name="statusCode">The status code indicating the state of the authentication.</param>
        /// <returns>The token to send to the server, or null if no token needs to be sent.</returns>
        byte[] GetToken(ReadOnlySpan<byte> incomingToken, out GssApiStatusCode statusCode);

        /// <summary>
        /// Computes the Message Integrity Code (MIC) for the given message.
        /// </summary>
        /// <param name="message">The message to compute the MIC for.</param>
        /// <returns>The computed MIC.</returns>
        /// <remarks>
        /// This method should only be called when <see cref="IsMicAvailable"/> is true.
        /// </remarks>
        byte[] ComputeMic(ReadOnlySpan<byte> message);
    }

    /// <summary>
    /// Status codes returned by GSS-API operations.
    /// </summary>
    public enum GssApiStatusCode
    {
        /// <summary>
        /// The authentication exchange needs to continue.
        /// </summary>
        ContinueNeeded,

        /// <summary>
        /// The authentication exchange has completed successfully.
        /// </summary>
        Completed,

        /// <summary>
        /// An error occurred during the authentication exchange.
        /// </summary>
        Error
    }
}
