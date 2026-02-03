using System;

using Kerberos.NET.Client;
using Kerberos.NET.Credentials;
using Kerberos.NET.Entities;

using Renci.SshNet.Security.Gssapi;

namespace Renci.SshNet.Kerberos
{
    /// <summary>
    /// GSS-API context that performs S4U constrained delegation.
    /// </summary>
    internal sealed class S4UGssApiContext : IGssApiContext
    {
        private readonly KerberosClient _client;
        private readonly KerberosPasswordCredential _serviceCredential;
        private readonly string _impersonateUser;
        private readonly string _targetSpn;
        private byte[]? _apReq;
        private bool _isDisposed;

        public S4UGssApiContext(
            KerberosClient client,
            KerberosPasswordCredential serviceCredential,
            string impersonateUser,
            string targetSpn)
        {
            _client = client;
            _serviceCredential = serviceCredential;
            _impersonateUser = impersonateUser;
            _targetSpn = targetSpn;
        }

        public bool IsEstablished { get; private set; }

        public bool IsMicAvailable
        {
            get { return false; }
        }

        public byte[] GetToken(ReadOnlySpan<byte> incomingToken, out GssApiStatusCode statusCode)
        {
            if (_apReq == null)
            {
                try
                {
                    // Authenticate as service account
                    _client.Authenticate(_serviceCredential).GetAwaiter().GetResult();

                    // Get service ticket using S4U2Proxy
                    // The s4u parameter triggers the S4U2Self/S4U2Proxy flow
                    var ticket = _client.GetServiceTicket(
                        _targetSpn,
                        ApOptions.MutualRequired,
                        s4u: _impersonateUser).GetAwaiter().GetResult();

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

        public byte[] ComputeMic(ReadOnlySpan<byte> message)
        {
            throw new NotSupportedException("MIC computation is not supported by Kerberos.NET S4U backend.");
        }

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
