#if NET8_0_OR_GREATER
using System;
using System.Buffers;
using System.Net;
using System.Net.Security;
#if NET8_0
using System.Runtime.CompilerServices;
#endif
using System.Security.Principal;

namespace Renci.SshNet.Security.Gssapi
{
    /// <summary>
    /// GSS-API context implementation using .NET's NegotiateAuthentication.
    /// </summary>
    /// <remarks>
    /// This implementation uses the system's Kerberos infrastructure (SSPI on Windows,
    /// native GSS-API on Linux/macOS).
    /// </remarks>
    public sealed class NegotiateGssApiContext : IGssApiContext
    {
#if NET8_0
        // This API was made public in .NET 9 through ComputeIntegrityCheck.
        [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "GetMIC")]
        private static extern void GetMICMethod(NegotiateAuthentication context, ReadOnlySpan<byte> data, IBufferWriter<byte> writer);
#endif

        private readonly NegotiateAuthentication _negotiateAuthentication;
        private bool _isDisposed;

        /// <summary>
        /// Initializes a new instance of the <see cref="NegotiateGssApiContext"/> class.
        /// </summary>
        /// <param name="targetName">The target service principal name.</param>
        /// <param name="credential">The credentials to use, or null for default credentials.</param>
        /// <param name="options">The context options.</param>
        public NegotiateGssApiContext(string targetName, NetworkCredential credential = null, GssApiContextOptions options = null)
        {
            options ??= GssApiContextOptions.Default;

            var negotiateOptions = new NegotiateAuthenticationClientOptions
            {
                AllowedImpersonationLevel = options.DelegateCredentials
                    ? TokenImpersonationLevel.Delegation
                    : TokenImpersonationLevel.Impersonation,
                Credential = credential ?? CredentialCache.DefaultNetworkCredentials,
                Package = "Kerberos",

#if NET10_0_OR_GREATER
                RequiredProtectionLevel = ProtectionLevel.Sign,
#else
                // While only Sign is needed we need to set EncryptAndSign for
                // Windows client support. Sign only will pass in SECQOP_WRAP_NO_ENCRYPT
                // to MakeSignature which fails.
                // https://github.com/dotnet/runtime/issues/103461
                RequiredProtectionLevel = ProtectionLevel.EncryptAndSign,
#endif

                // While RFC states this should be set to "false", Win32-OpenSSH
                // fails if it's not true.
                RequireMutualAuthentication = options.MutualAuthentication,
                TargetName = targetName
            };

            _negotiateAuthentication = new NegotiateAuthentication(negotiateOptions);
        }

        /// <inheritdoc />
        public bool IsEstablished
        {
            get { return _negotiateAuthentication.IsAuthenticated; }
        }

        /// <inheritdoc />
        public bool IsMicAvailable
        {
            get { return _negotiateAuthentication.IsSigned; }
        }

        /// <inheritdoc />
        public byte[] GetToken(ReadOnlySpan<byte> incomingToken, out GssApiStatusCode statusCode)
        {
            var outgoingBlob = _negotiateAuthentication.GetOutgoingBlob(incomingToken, out var code);

#pragma warning disable IDE0010 // Add missing cases
            switch (code)
            {
                case NegotiateAuthenticationStatusCode.ContinueNeeded:
                    statusCode = GssApiStatusCode.ContinueNeeded;
                    break;
                case NegotiateAuthenticationStatusCode.Completed:
                    statusCode = GssApiStatusCode.Completed;
                    break;
                default:
                    statusCode = GssApiStatusCode.Error;
                    break;
            }
#pragma warning restore IDE0010 // Add missing cases

            return outgoingBlob;
        }

        /// <inheritdoc />
        public byte[] ComputeMic(ReadOnlySpan<byte> message)
        {
            var signatureWriter = new ArrayBufferWriter<byte>();
#if NET8_0
            GetMICMethod(
                _negotiateAuthentication,
                message,
                signatureWriter);
#else
            _negotiateAuthentication.ComputeIntegrityCheck(
                message,
                signatureWriter);
#endif

            return signatureWriter.WrittenSpan.ToArray();
        }

        /// <inheritdoc />
        public void Dispose()
        {
            if (!_isDisposed)
            {
                _negotiateAuthentication.Dispose();
                _isDisposed = true;
            }
        }
    }
}
#endif
