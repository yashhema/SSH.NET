using System;
using System.Buffers.Binary;
using System.IO;
using System.Threading;

using Kerberos.NET;
using Kerberos.NET.Client;
using Kerberos.NET.Credentials;
using Kerberos.NET.Crypto;
using Kerberos.NET.Entities;

using Renci.SshNet.Security.Gssapi;

namespace Renci.SshNet.Kerberos
{
    /// <summary>
    /// GSS-API context that performs S4U constrained delegation with MIC support.
    /// </summary>
    internal sealed class S4UGssApiContext : IGssApiContext
    {
        // Default GSS context flags for SSH (mutual auth, replay/sequence detection, integrity)
        private const GssContextEstablishmentFlag DefaultGssFlags =
            GssContextEstablishmentFlag.GSS_C_MUTUAL_FLAG |
            GssContextEstablishmentFlag.GSS_C_REPLAY_FLAG |
            GssContextEstablishmentFlag.GSS_C_SEQUENCE_FLAG |
            GssContextEstablishmentFlag.GSS_C_INTEG_FLAG;

        // Kerberos 5 OID: 1.2.840.113554.1.2.2
        private static readonly byte[] Kerberos5Oid = new byte[] { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02 };

        private readonly KerberosClient _client;
        private readonly KerberosPasswordCredential _serviceCredential;
        private readonly string _serviceSpn;
        private readonly string _impersonateUser;
        private readonly string _targetSpn;
        private byte[]? _apReqToken;
        private ApplicationSessionContext? _sessionContext;
        private KerberosKey? _sessionKey;
        private long _sequenceNumber;
        private bool _useAcceptorSubkey;
        private bool _isDisposed;

        public S4UGssApiContext(
            KerberosClient client,
            KerberosPasswordCredential serviceCredential,
            string serviceSpn,
            string impersonateUser,
            string targetSpn)
        {
            _client = client ?? throw new ArgumentNullException(nameof(client));
            _serviceCredential = serviceCredential ?? throw new ArgumentNullException(nameof(serviceCredential));
            _serviceSpn = serviceSpn ?? throw new ArgumentNullException(nameof(serviceSpn));
            _impersonateUser = impersonateUser ?? throw new ArgumentNullException(nameof(impersonateUser));
            _targetSpn = targetSpn ?? throw new ArgumentNullException(nameof(targetSpn));
        }

        public bool IsEstablished { get; private set; }

        public bool IsMicAvailable
        {
            get { return _sessionKey != null; }
        }

        public byte[] GetToken(ReadOnlySpan<byte> incomingToken, out GssApiStatusCode statusCode)
        {
            if (_apReqToken == null)
            {
                try
                {
                    // Authenticate as service account
                    Console.Error.WriteLine($"[S4U-GSSAPI] Authenticating as service account: {_serviceCredential.UserName}");
                    _client.Authenticate(_serviceCredential).GetAwaiter().GetResult();
                    Console.Error.WriteLine($"[S4U-GSSAPI] Service account TGT obtained");

                    Console.Error.WriteLine($"[S4U-GSSAPI] Requesting S4U ticket for SPN: {_targetSpn}, impersonating: {_impersonateUser}");

                    // Get service ticket using S4U2Self/S4U2Proxy with GSSAPI checksum
                    _apReqToken = CreateS4UGssApiToken(_targetSpn, _impersonateUser);
                    Console.Error.WriteLine($"[S4U-GSSAPI] S4U GSSAPI token size: {_apReqToken.Length} bytes");

                    statusCode = GssApiStatusCode.ContinueNeeded;
                    return _apReqToken;
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"[S4U-GSSAPI] Error: {ex.Message}");
                    Console.Error.WriteLine($"[S4U-GSSAPI] Full exception: {ex}");
                    statusCode = GssApiStatusCode.Error;
                    return Array.Empty<byte>();
                }
            }

            // Second call - validate the server's AP-REP response (mutual authentication)
            try
            {
                Console.Error.WriteLine($"[S4U-GSSAPI] Received server response token: {incomingToken.Length} bytes");

                if (incomingToken.Length > 0 && _sessionContext != null)
                {
                    // Parse the GSSAPI-wrapped AP-REP
                    var apRepBytes = ExtractApRepFromGssApiToken(incomingToken);
                    Console.Error.WriteLine($"[S4U-GSSAPI] Extracted AP-REP: {apRepBytes.Length} bytes");

                    // Validate the AP-REP for mutual authentication
                    try
                    {
                        var finalKey = _sessionContext.AuthenticateServiceResponse(apRepBytes);
                        _sessionKey = finalKey.AsKey();

                        // Check if acceptor provided a subkey
                        var hasAcceptorSubkey = finalKey != _sessionContext.SessionKey;
                        Console.Error.WriteLine($"[S4U-GSSAPI] AP-REP validated - mutual authentication complete");
                        Console.Error.WriteLine($"[S4U-GSSAPI] Using acceptor subkey: {hasAcceptorSubkey}");

                        _useAcceptorSubkey = hasAcceptorSubkey;
                    }
                    catch (Exception apRepEx)
                    {
                        Console.Error.WriteLine($"[S4U-GSSAPI] AP-REP validation failed: {apRepEx.Message}");
                        Console.Error.WriteLine($"[S4U-GSSAPI] Proceeding with session key from service ticket");
                        _sessionKey = _sessionContext.SessionKey.AsKey();
                        _useAcceptorSubkey = false;
                    }

                    _sequenceNumber = 0;
                    Console.Error.WriteLine($"[S4U-GSSAPI] Session key type: {_sessionKey.EncryptionType}, MIC available: true");
                }

                IsEstablished = true;
                statusCode = GssApiStatusCode.Completed;
                return Array.Empty<byte>();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[S4U-GSSAPI] Error validating server response: {ex.Message}");
                statusCode = GssApiStatusCode.Error;
                return Array.Empty<byte>();
            }
        }

        /// <summary>
        /// Computes a Message Integrity Code (MIC) per RFC 4121.
        /// </summary>
        public byte[] ComputeMic(ReadOnlySpan<byte> message)
        {
            if (_sessionKey == null)
            {
                throw new InvalidOperationException("Cannot compute MIC: security context not established.");
            }

            Console.Error.WriteLine($"[S4U-GSSAPI] Computing MIC for {message.Length} bytes");

            // RFC 4121 MIC token header (16 bytes)
            var header = new byte[16];

            // TOK_ID: 04 04 (MIC token)
            header[0] = 0x04;
            header[1] = 0x04;

            // Flags
            byte flags = 0x00;
            if (_useAcceptorSubkey)
            {
                flags |= 0x04; // AcceptorSubkey bit
            }

            header[2] = flags;
            Console.Error.WriteLine($"[S4U-GSSAPI] MIC flags: 0x{flags:X2} (AcceptorSubkey: {_useAcceptorSubkey})");

            // Filler: 5 bytes of 0xFF
            header[3] = 0xFF;
            header[4] = 0xFF;
            header[5] = 0xFF;
            header[6] = 0xFF;
            header[7] = 0xFF;

            // SND_SEQ: 8-byte sequence number in big-endian
            var seqNum = Interlocked.Increment(ref _sequenceNumber);
            BinaryPrimitives.WriteInt64BigEndian(header.AsSpan(8), seqNum);

            Console.Error.WriteLine($"[S4U-GSSAPI] MIC sequence number: {seqNum}");

            // Compute checksum over: message || header (RFC 4121)
            var dataToSign = new byte[message.Length + header.Length];
            message.CopyTo(dataToSign.AsSpan(0, message.Length));
            header.CopyTo(dataToSign, message.Length);

            // Use KeyUsage.InitiatorSign (25) for MIC from initiator
            var checksum = KrbChecksum.Create(
                dataToSign,
                _sessionKey,
                KeyUsage.InitiatorSign);

            Console.Error.WriteLine($"[S4U-GSSAPI] MIC checksum type: {checksum.Type}, size: {checksum.Checksum.Length} bytes");

            // Build final MIC token: header || checksum
            var micToken = new byte[header.Length + checksum.Checksum.Length];
            header.CopyTo(micToken, 0);
            checksum.Checksum.CopyTo(micToken.AsMemory(header.Length));

            Console.Error.WriteLine($"[S4U-GSSAPI] Final MIC token size: {micToken.Length} bytes");

            return micToken;
        }

        /// <summary>
        /// Creates a GSSAPI token for S4U authentication with proper GSSAPI checksum.
        /// Uses two-step S4U flow: S4U2Self then S4U2Proxy.
        /// </summary>
        private byte[] CreateS4UGssApiToken(string targetSpn, string impersonateUser)
        {
            Console.Error.WriteLine($"[S4U-GSSAPI] Starting two-step S4U flow");
            Console.Error.WriteLine($"[S4U-GSSAPI]   Service SPN: {_serviceSpn}");
            Console.Error.WriteLine($"[S4U-GSSAPI]   Impersonate: {impersonateUser}");
            Console.Error.WriteLine($"[S4U-GSSAPI]   Target SPN:  {targetSpn}");

            // Step 1: S4U2Self - Get a ticket to our own SPN on behalf of the target user
            // This requires TRUSTED_TO_AUTH_FOR_DELEGATION on the service account
            Console.Error.WriteLine($"[S4U-GSSAPI] Step 1: S4U2Self - getting ticket to {_serviceSpn} on behalf of {impersonateUser}");
            var s4uSelfTicket = _client.GetServiceTicket(
                _serviceSpn,
                ApOptions.MutualRequired,
                s4u: impersonateUser).GetAwaiter().GetResult();
            Console.Error.WriteLine($"[S4U-GSSAPI] S4U2Self ticket obtained");

            // Step 2: S4U2Proxy with GSSAPI checksum
            // Use RequestServiceTicket with S4uTicket to get ticket with proper GSSAPI authenticator
            Console.Error.WriteLine($"[S4U-GSSAPI] Step 2: S4U2Proxy - getting ticket to {targetSpn}");

            var rst = new RequestServiceTicket
            {
                ServicePrincipalName = targetSpn,
                ApOptions = ApOptions.MutualRequired,
                GssContextFlags = DefaultGssFlags,
                S4uTicket = s4uSelfTicket.Ticket  // Pass S4U2Self ticket for S4U2Proxy
            };

            Console.Error.WriteLine($"[S4U-GSSAPI] Requesting S4U2Proxy ticket with GssContextFlags: {rst.GssContextFlags}");

            // Get service ticket with GSSAPI-compatible authenticator
            _sessionContext = _client.GetServiceTicket(rst, CancellationToken.None).GetAwaiter().GetResult();
            Console.Error.WriteLine($"[S4U-GSSAPI] S4U2Proxy ticket obtained");

            // Get the raw AP-REQ
            var rawApReq = _sessionContext.ApReq.EncodeApplication().ToArray();
            Console.Error.WriteLine($"[S4U-GSSAPI] Raw AP-REQ size: {rawApReq.Length} bytes");

            // Wrap in GSSAPI format with Kerberos 5 OID (not SPNEGO)
            return CreateKerberos5GssApiToken(rawApReq);
        }

        /// <summary>
        /// Creates a GSSAPI token with the Kerberos 5 OID.
        /// </summary>
        private static byte[] CreateKerberos5GssApiToken(byte[] rawApReq)
        {
            var innerLength = 11 + 2 + rawApReq.Length;

            using var ms = new MemoryStream(innerLength + 6);

            // APPLICATION 0 tag
            ms.WriteByte(0x60);

            // Length (DER encoding)
            WriteDerLength(ms, innerLength);

            // OID tag and length
            ms.WriteByte(0x06);
            ms.WriteByte(0x09);

            // OID value: 1.2.840.113554.1.2.2
            ms.Write(Kerberos5Oid, 0, Kerberos5Oid.Length);

            // Token type: KRB_AP_REQ = 0x01 0x00
            ms.WriteByte(0x01);
            ms.WriteByte(0x00);

            // Raw AP-REQ
            ms.Write(rawApReq, 0, rawApReq.Length);

            return ms.ToArray();
        }

        /// <summary>
        /// Extracts the AP-REP from a GSSAPI-wrapped token.
        /// </summary>
        private static ReadOnlyMemory<byte> ExtractApRepFromGssApiToken(ReadOnlySpan<byte> gssApiToken)
        {
            int pos = 0;
            if (gssApiToken[pos++] != 0x60)
            {
                throw new InvalidOperationException("Invalid GSSAPI token: missing APPLICATION 0 tag");
            }

            // Skip length
            if (gssApiToken[pos] >= 0x80)
            {
                int numLenBytes = gssApiToken[pos++] & 0x7F;
                pos += numLenBytes;
            }
            else
            {
                pos++;
            }

            // Skip OID (06 09 + 9 bytes)
            if (gssApiToken[pos] != 0x06 || gssApiToken[pos + 1] != 0x09)
            {
                throw new InvalidOperationException("Invalid GSSAPI token: missing OID");
            }

            pos += 11;

            // Skip token type (02 00 for AP-REP)
            if (gssApiToken[pos] != 0x02 || gssApiToken[pos + 1] != 0x00)
            {
                throw new InvalidOperationException($"Invalid GSSAPI token: expected AP-REP (02 00), got {gssApiToken[pos]:X2} {gssApiToken[pos + 1]:X2}");
            }

            pos += 2;

            return gssApiToken.Slice(pos).ToArray();
        }

        private static void WriteDerLength(Stream stream, int length)
        {
            if (length < 0x80)
            {
                stream.WriteByte((byte)length);
            }
            else if (length < 0x100)
            {
                stream.WriteByte(0x81);
                stream.WriteByte((byte)length);
            }
            else if (length < 0x10000)
            {
                stream.WriteByte(0x82);
                stream.WriteByte((byte)(length >> 8));
                stream.WriteByte((byte)(length & 0xFF));
            }
            else
            {
                stream.WriteByte(0x83);
                stream.WriteByte((byte)(length >> 16));
                stream.WriteByte((byte)((length >> 8) & 0xFF));
                stream.WriteByte((byte)(length & 0xFF));
            }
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
