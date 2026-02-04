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
    /// GSS-API context implementation using Kerberos.NET library.
    /// </summary>
    /// <remarks>
    /// This implementation provides full control over Kerberos authentication,
    /// including explicit KDC configuration and S4U delegation support.
    /// </remarks>
    public sealed class KerberosNetGssApiContext : IGssApiContext
    {
        // Default GSS context flags for SSH (mutual auth, replay/sequence detection, integrity)
        private const GssContextEstablishmentFlag DefaultGssFlags =
            GssContextEstablishmentFlag.GSS_C_MUTUAL_FLAG |
            GssContextEstablishmentFlag.GSS_C_REPLAY_FLAG |
            GssContextEstablishmentFlag.GSS_C_SEQUENCE_FLAG |
            GssContextEstablishmentFlag.GSS_C_INTEG_FLAG;

        // Kerberos 5 OID: 1.2.840.113554.1.2.2
        // SSH GSSAPI requires this OID, NOT SPNEGO (1.3.6.1.5.5.2)
        private static readonly byte[] Kerberos5Oid = new byte[] { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02 };

        private readonly KerberosClient _client;
        private readonly KerberosCredential _credential;
        private readonly string _spn;
        private byte[]? _apReqToken;
        private ApplicationSessionContext? _sessionContext;
        private KerberosKey? _sessionKey;
        private long _sequenceNumber;
        private bool _useAcceptorSubkey;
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
        /// MIC (Message Integrity Code) is available once the security context is established
        /// and we have a session key for computing the checksum.
        /// </remarks>
        public bool IsMicAvailable
        {
            get { return _sessionKey != null; }
        }

        /// <inheritdoc />
        public byte[] GetToken(ReadOnlySpan<byte> incomingToken, out GssApiStatusCode statusCode)
        {
            if (_apReqToken == null)
            {
                try
                {
                    // First call - authenticate and get service ticket
                    Console.Error.WriteLine($"[GSSAPI] Authenticating to KDC for credential: {_credential.UserName}");
                    _client.Authenticate(_credential).GetAwaiter().GetResult();
                    Console.Error.WriteLine($"[GSSAPI] TGT obtained successfully");

                    Console.Error.WriteLine($"[GSSAPI] Requesting service ticket for SPN: {_spn}");

                    // Get the service ticket with GSSAPI-compatible authenticator
                    _apReqToken = CreateSshGssApiToken(_spn);
                    Console.Error.WriteLine($"[GSSAPI] SSH GSSAPI token size: {_apReqToken.Length} bytes");

                    statusCode = GssApiStatusCode.ContinueNeeded;
                    return _apReqToken;
                }
                catch (Exception ex)
                {
                    System.Diagnostics.Debug.WriteLine($"[KerberosNetGssApiContext] Error: {ex}");
                    Console.Error.WriteLine($"[GSSAPI] Kerberos error getting ticket for SPN '{_spn}': {ex.Message}");
                    Console.Error.WriteLine($"[GSSAPI] Full exception: {ex}");
                    statusCode = GssApiStatusCode.Error;
                    return Array.Empty<byte>();
                }
            }

            // Second call - validate the server's AP-REP response (mutual authentication)
            try
            {
                Console.Error.WriteLine($"[GSSAPI] Received server response token: {incomingToken.Length} bytes");

                // Debug: print the full incoming token
                Console.Error.WriteLine("[GSSAPI] Incoming token bytes:");
                for (var i = 0; i < Math.Min(64, incomingToken.Length); i += 16)
                {
                    Console.Error.Write("  ");
                    for (var j = i; j < Math.Min(i + 16, incomingToken.Length); j++)
                    {
                        Console.Error.Write($"{incomingToken[j]:X2} ");
                    }

                    Console.Error.WriteLine();
                }

                if (incomingToken.Length > 0 && _sessionContext != null)
                {
                    // Parse the GSSAPI-wrapped AP-REP
                    var apRepBytes = ExtractApRepFromGssApiToken(incomingToken);
                    Console.Error.WriteLine($"[GSSAPI] Extracted AP-REP: {apRepBytes.Length} bytes");

                    // Debug: print the extracted AP-REP
                    Console.Error.WriteLine("[GSSAPI] AP-REP bytes:");
                    for (var i = 0; i < Math.Min(64, apRepBytes.Length); i += 16)
                    {
                        Console.Error.Write("  ");
                        for (var j = i; j < Math.Min(i + 16, apRepBytes.Length); j++)
                        {
                            Console.Error.Write($"{apRepBytes.Span[j]:X2} ");
                        }

                        Console.Error.WriteLine();
                    }

                    // Debug: print the session key we have
                    Console.Error.WriteLine($"[GSSAPI] SessionKey type: {_sessionContext.SessionKey?.EType}");

                    // Try to validate the AP-REP for mutual authentication
                    // This returns the key to use for MIC (either acceptor subkey or session key)
                    try
                    {
                        var finalKey = _sessionContext.AuthenticateServiceResponse(apRepBytes);
                        _sessionKey = finalKey.AsKey();

                        // Check if acceptor provided a subkey - this affects MIC computation
                        var hasAcceptorSubkey = finalKey != _sessionContext.SessionKey;
                        Console.Error.WriteLine($"[GSSAPI] AP-REP validated successfully - mutual authentication complete");
                        Console.Error.WriteLine($"[GSSAPI] Using acceptor subkey: {hasAcceptorSubkey}");

                        // If acceptor provided a subkey, we need to set the AcceptorSubkey flag in MIC
                        _useAcceptorSubkey = hasAcceptorSubkey;
                    }
                    catch (Exception apRepEx)
                    {
                        // AP-REP validation failed - use the session key from service ticket
                        Console.Error.WriteLine($"[GSSAPI] AP-REP validation failed: {apRepEx.Message}");
                        Console.Error.WriteLine($"[GSSAPI] Proceeding with session key from service ticket");
                        _sessionKey = _sessionContext.SessionKey.AsKey();
                        _useAcceptorSubkey = false;
                    }

                    // Initialize sequence number from the context (start from 0 for MIC)
                    _sequenceNumber = 0;

                    Console.Error.WriteLine($"[GSSAPI] Session key type: {_sessionKey.EncryptionType}, MIC available: true");
                }

                IsEstablished = true;
                statusCode = GssApiStatusCode.Completed;
                return Array.Empty<byte>();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[GSSAPI] Error validating server response: {ex.Message}");
                Console.Error.WriteLine($"[GSSAPI] Full exception: {ex}");
                statusCode = GssApiStatusCode.Error;
                return Array.Empty<byte>();
            }
        }

        /// <summary>
        /// Extracts the AP-REP from a GSSAPI-wrapped token.
        /// </summary>
        /// <remarks>
        /// The GSSAPI token format is: 60 [length] 06 09 [OID] 02 00 [AP-REP].
        /// Token type 02 00 indicates AP-REP.
        /// </remarks>
        private static ReadOnlyMemory<byte> ExtractApRepFromGssApiToken(ReadOnlySpan<byte> gssApiToken)
        {
            // Skip APPLICATION 0 tag (0x60)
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

            pos += 11; // 06 09 + 9 bytes of OID

            // Skip token type (02 00 for AP-REP)
            if (gssApiToken[pos] != 0x02 || gssApiToken[pos + 1] != 0x00)
            {
                throw new InvalidOperationException($"Invalid GSSAPI token: expected AP-REP (02 00), got {gssApiToken[pos]:X2} {gssApiToken[pos + 1]:X2}");
            }

            pos += 2;

            // The rest is the AP-REP
            return gssApiToken.Slice(pos).ToArray();
        }

        /// <inheritdoc />
        /// <remarks>
        /// Computes a Message Integrity Code (MIC) per RFC 4121 section 4.2.6.1.
        /// The MIC token format is:
        /// - Bytes 0-1: TOK_ID (04 04 for MIC)
        /// - Byte 2: Flags (0x00 for initiator)
        /// - Bytes 3-7: Filler (0xFF)
        /// - Bytes 8-15: SND_SEQ (sequence number in big-endian)
        /// - Bytes 16+: SGN_CKSUM (checksum)
        /// </remarks>
        public byte[] ComputeMic(ReadOnlySpan<byte> message)
        {
            if (_sessionKey == null)
            {
                throw new InvalidOperationException("Cannot compute MIC: security context not established. Check IsMicAvailable before calling.");
            }

            Console.Error.WriteLine($"[GSSAPI] Computing MIC for {message.Length} bytes");

            // RFC 4121 MIC token header (16 bytes)
            var header = new byte[16];

            // TOK_ID: 04 04 (MIC token)
            header[0] = 0x04;
            header[1] = 0x04;

            // Flags per RFC 4121 section 4.2.2:
            // - Bit 0: SentByAcceptor (0 = initiator, which we are)
            // - Bit 1: Sealed (0 for MIC tokens)
            // - Bit 2: AcceptorSubkey (1 if using acceptor's subkey from AP-REP)
            byte flags = 0x00;
            if (_useAcceptorSubkey)
            {
                flags |= 0x04; // Set AcceptorSubkey bit
            }

            header[2] = flags;
            Console.Error.WriteLine($"[GSSAPI] MIC flags: 0x{flags:X2} (AcceptorSubkey: {_useAcceptorSubkey})");

            // Filler: 5 bytes of 0xFF
            header[3] = 0xFF;
            header[4] = 0xFF;
            header[5] = 0xFF;
            header[6] = 0xFF;
            header[7] = 0xFF;

            // SND_SEQ: 8-byte sequence number in big-endian
            var seqNum = Interlocked.Increment(ref _sequenceNumber);
            BinaryPrimitives.WriteInt64BigEndian(header.AsSpan(8), seqNum);

            Console.Error.WriteLine($"[GSSAPI] MIC sequence number: {seqNum}");

            // Compute checksum over: message || header
            // Per RFC 4121 section 4.2.4, for MIC tokens the checksum is computed
            // over the plaintext message followed by the 16-byte token header
            var dataToSign = new byte[message.Length + header.Length];
            message.CopyTo(dataToSign.AsSpan(0, message.Length));
            header.CopyTo(dataToSign, message.Length);

            // Use KeyUsage.InitiatorSign (25) for MIC from initiator per RFC 4121
            var checksum = KrbChecksum.Create(
                dataToSign,
                _sessionKey,
                KeyUsage.InitiatorSign);

            Console.Error.WriteLine($"[GSSAPI] MIC checksum type: {checksum.Type}, size: {checksum.Checksum.Length} bytes");

            // Build final MIC token: header || checksum
            var micToken = new byte[header.Length + checksum.Checksum.Length];
            header.CopyTo(micToken, 0);
            checksum.Checksum.CopyTo(micToken.AsMemory(header.Length));

            Console.Error.WriteLine($"[GSSAPI] Final MIC token size: {micToken.Length} bytes");

            // Debug: print MIC token
            Console.Error.WriteLine("[GSSAPI] MIC token:");
            for (int i = 0; i < Math.Min(48, micToken.Length); i += 16)
            {
                Console.Error.Write("  ");
                for (int j = i; j < Math.Min(i + 16, micToken.Length); j++)
                {
                    Console.Error.Write($"{micToken[j]:X2} ");
                }
                Console.Error.WriteLine();
            }

            return micToken;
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

        /// <summary>
        /// Creates a GSSAPI token with the Kerberos 5 OID (1.2.840.113554.1.2.2).
        /// </summary>
        /// <remarks>
        /// <para>
        /// SSH GSSAPI (RFC 4462) requires the raw Kerberos 5 mechanism, NOT SPNEGO.
        /// Kerberos.NET's EncodeGssApi() wraps in SPNEGO which SSH servers reject.
        /// </para>
        /// <para>
        /// Token format per RFC 2743 section 3.1:
        /// 60 [length] 06 09 [OID] 01 00 [AP-REQ].
        /// </para>
        /// </remarks>
        /// <param name="rawApReq">The raw ASN.1 encoded AP-REQ.</param>
        /// <returns>The GSSAPI-wrapped token with Kerberos 5 OID.</returns>
        private static byte[] CreateKerberos5GssApiToken(byte[] rawApReq)
        {
            // Calculate total inner length: OID header (11) + token type (2) + AP-REQ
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

            // Token type: KRB_AP_REQ = 0x01 0x00 (big endian)
            ms.WriteByte(0x01);
            ms.WriteByte(0x00);

            // Raw AP-REQ
            ms.Write(rawApReq, 0, rawApReq.Length);

            return ms.ToArray();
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

        /// <summary>
        /// Creates a GSSAPI token for SSH authentication with proper GSSAPI checksum.
        /// </summary>
        /// <remarks>
        /// <para>
        /// SSH GSSAPI requires the authenticator to contain a checksum of type 0x8003
        /// with channel binding information and GSS context flags per RFC 1964/4121.
        /// </para>
        /// <para>
        /// By using <see cref="RequestServiceTicket"/> with <see cref="GssContextEstablishmentFlag"/>,
        /// Kerberos.NET automatically includes the proper GSSAPI delegation checksum in the authenticator.
        /// </para>
        /// </remarks>
        private byte[] CreateSshGssApiToken(string spn)
        {
            // Create a RequestServiceTicket with GSS context flags and AP options
            // This tells Kerberos.NET to include:
            // 1. The GSSAPI checksum (type 0x8003) in the authenticator (from GssContextFlags)
            // 2. The MUTUAL-REQUIRED flag in the AP-REQ (from ApOptions)
            var rst = new RequestServiceTicket
            {
                ServicePrincipalName = spn,
                ApOptions = ApOptions.MutualRequired,
                GssContextFlags = DefaultGssFlags
            };

            Console.Error.WriteLine($"[GSSAPI] Requesting service ticket with GssContextFlags: {rst.GssContextFlags}");

            // Get service ticket with GSSAPI-compatible authenticator
            // The GetServiceTicket overload that takes RequestServiceTicket will create an AP-REQ
            // with the GSSAPI checksum when GssContextFlags is set
            _sessionContext = _client.GetServiceTicket(rst, CancellationToken.None).GetAwaiter().GetResult();

            // Get the raw AP-REQ (which now contains the GSSAPI checksum in the authenticator)
            var rawApReq = _sessionContext.ApReq.EncodeApplication().ToArray();
            Console.Error.WriteLine($"[GSSAPI] Raw AP-REQ size: {rawApReq.Length} bytes (with GSSAPI checksum)");

            // Debug: Print first 100 bytes of raw AP-REQ
            Console.Error.WriteLine("[GSSAPI] Raw AP-REQ first 100 bytes:");
            for (int i = 0; i < Math.Min(100, rawApReq.Length); i += 16)
            {
                Console.Error.Write("  ");
                for (int j = i; j < Math.Min(i + 16, rawApReq.Length); j++)
                {
                    Console.Error.Write($"{rawApReq[j]:X2} ");
                }
                Console.Error.WriteLine();
            }

            // Wrap in GSSAPI format with Kerberos 5 OID (not SPNEGO)
            var token = CreateKerberos5GssApiToken(rawApReq);

            // Debug: Print first 100 bytes of final token
            Console.Error.WriteLine("[GSSAPI] Final GSSAPI token first 100 bytes:");
            for (int i = 0; i < Math.Min(100, token.Length); i += 16)
            {
                Console.Error.Write("  ");
                for (int j = i; j < Math.Min(i + 16, token.Length); j++)
                {
                    Console.Error.Write($"{token[j]:X2} ");
                }
                Console.Error.WriteLine();
            }

            return token;
        }
    }
}
