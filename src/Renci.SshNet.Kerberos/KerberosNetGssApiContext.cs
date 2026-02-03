using System;

using Kerberos.NET.Client;
using Kerberos.NET.Credentials;

using Renci.SshNet.Security.Gssapi;

namespace Renci.SshNet.Kerberos
{
    /// <summary>
    /// GSS-API context implementation using Kerberos.NET library.
    /// </summary>
    /// <remarks>
    /// This implementation provides full control over Kerberos authentication,
    /// including explicit KDC configuration and S4U delegation support.
    /// </remarks>
    public sealed class KerberosNetGssApiContext : IGssApiContext
    {
        private readonly KerberosClient _client;
        private readonly KerberosCredential _credential;
        private readonly string _spn;
        private byte[]? _apReq;
        private bool _isDisposed;

        /// <summary>
        /// Initializes a new instance of the <see cref="KerberosNetGssApiContext"/> class.
        /// </summary>
        /// <param name="client">The Kerberos client to use for authentication.</param>
        /// <param name="credential">The Kerberos credentials.</param>
        /// <param name="spn">The target service principal name.</param>
        public KerberosNetGssApiContext(KerberosClient client, KerberosCredential credential, string spn)
        {
            _client = client ?? throw new ArgumentNullException(nameof(client));
            _credential = credential ?? throw new ArgumentNullException(nameof(credential));
            _spn = spn ?? throw new ArgumentNullException(nameof(spn));
        }

        /// <inheritdoc />
        public bool IsEstablished { get; private set; }

        /// <inheritdoc />
        /// <remarks>
        /// Kerberos.NET does not have built-in MIC support, so this returns false.
        /// The authentication method will send EXCHANGE_COMPLETE instead of MIC.
        /// </remarks>
        public bool IsMicAvailable
        {
            get { return false; }
        }

        /// <inheritdoc />
        public byte[] GetToken(ReadOnlySpan<byte> incomingToken, out GssApiStatusCode statusCode)
        {
            if (_apReq == null)
            {
                try
                {
                    // First call - authenticate and get service ticket
                    _client.Authenticate(_credential).GetAwaiter().GetResult();
                    var ticket = _client.GetServiceTicket(_spn).GetAwaiter().GetResult();
                    _apReq = ticket.EncodeGssApi().ToArray();

                    statusCode = GssApiStatusCode.ContinueNeeded;
                    return _apReq;
                }
                catch (Exception)
                {
                    statusCode = GssApiStatusCode.Error;
                    return Array.Empty<byte>();
                }
            }

            // Second call - mark as established
            IsEstablished = true;
            statusCode = GssApiStatusCode.Completed;
            return Array.Empty<byte>();
        }

        /// <inheritdoc />
        /// <remarks>
        /// Not supported by Kerberos.NET implementation. The authentication method
        /// should check <see cref="IsMicAvailable"/> and send EXCHANGE_COMPLETE instead.
        /// </remarks>
        public byte[] ComputeMic(ReadOnlySpan<byte> message)
        {
            throw new NotSupportedException("MIC computation is not supported by Kerberos.NET backend. Use IsMicAvailable to check availability.");
        }

        /// <inheritdoc />
        public void Dispose()
        {
            if (!_isDisposed)
            {
                _client.Dispose();
                _isDisposed = true;
            }
        }
    }
}
