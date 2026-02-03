using System;
using System.Linq;
using System.Text;
using System.Threading;

using Renci.SshNet.Common;
using Renci.SshNet.Messages;
using Renci.SshNet.Messages.Authentication;
using Renci.SshNet.Messages.Transport;
using Renci.SshNet.Security.Gssapi;

namespace Renci.SshNet
{
    /// <summary>
    /// Provides functionality to perform GSSAPI (Kerberos) authentication.
    /// </summary>
    /// <remarks>
    /// This authentication method implements the "gssapi-with-mic" SSH authentication
    /// as defined in RFC 4462. It supports pluggable backends through the
    /// <see cref="IGssApiContextFactory"/> interface.
    /// </remarks>
    public class GssApiAuthenticationMethod : AuthenticationMethod
    {
        // Kerberos OID: 1.2.840.113554.1.2.2 in DER encoding
        private static readonly byte[] Krb5Oid = { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02 };

        private readonly IGssApiContextFactory _contextFactory;
        private readonly GssApiContextOptions _options;
        private readonly string _targetNameOverride;
        private readonly RequestMessageGssApi _requestMessage;
        private readonly EventWaitHandle _mechanismSelectionCompleted = new AutoResetEvent(initialState: false);
        private readonly EventWaitHandle _tokenExchangeCompleted = new AutoResetEvent(initialState: false);
        private readonly EventWaitHandle _authenticationCompleted = new AutoResetEvent(initialState: false);

        private AuthenticationResult? _authenticationResult;
        private IGssApiContext _context;
        private Session _session;
        private bool _isDisposed;

        /// <summary>
        /// Gets the name of the authentication method.
        /// </summary>
        public override string Name
        {
            get { return _requestMessage.MethodName; }
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="GssApiAuthenticationMethod"/> class.
        /// </summary>
        /// <param name="username">The username.</param>
        /// <param name="contextFactory">The factory for creating GSS-API contexts.</param>
        /// <param name="targetName">Optional SPN override. If null, uses "host/{ConnectionInfo.Host}".</param>
        /// <param name="options">Optional context options. If null, uses defaults.</param>
        /// <exception cref="ArgumentException"><paramref name="username"/> is whitespace or null.</exception>
        /// <exception cref="ArgumentNullException"><paramref name="contextFactory"/> is null.</exception>
        public GssApiAuthenticationMethod(
            string username,
            IGssApiContextFactory contextFactory,
            string targetName = null,
            GssApiContextOptions options = null)
            : base(username)
        {
            ArgumentNullException.ThrowIfNull(contextFactory);

            _contextFactory = contextFactory;
            _targetNameOverride = targetName;
            _options = options ?? GssApiContextOptions.Default;
            _requestMessage = new RequestMessageGssApi(ServiceName.Connection, Username, Krb5Oid);
        }

        /// <inheritdoc />
        public override AuthenticationResult Authenticate(Session session)
        {
            ArgumentNullException.ThrowIfNull(session);
            _session = session;

            // Phase 1: Mechanism Selection
            session.UserAuthenticationFailureReceived += Session_UserAuthenticationFailureReceived;
            session.UserAuthenticationGssApiResponseReceived += Session_UserAuthenticationGssApiResponseReceived;
            session.RegisterMessage("SSH_MSG_USERAUTH_GSSAPI_RESPONSE");

            try
            {
                session.SendMessage(_requestMessage);
                session.WaitOnHandle(_mechanismSelectionCompleted);
            }
            finally
            {
                session.UnRegisterMessage("SSH_MSG_USERAUTH_GSSAPI_RESPONSE");
                session.UserAuthenticationGssApiResponseReceived -= Session_UserAuthenticationGssApiResponseReceived;
                session.UserAuthenticationFailureReceived -= Session_UserAuthenticationFailureReceived;
            }

            if (_authenticationResult.HasValue)
            {
                return _authenticationResult.Value;
            }

            // Phase 2: Token Exchange
            // RFC uses hostbased SPN format "service@host" but Windows SSPI needs the service/host format.
            // .NET converts this format to the hostbased format expected by GSSAPI for us.
            var targetName = !string.IsNullOrEmpty(_targetNameOverride)
                ? _targetNameOverride
                : $"host/{_session.ConnectionInfo.Host}";

            _context = _contextFactory.CreateContext(targetName, _options);
            var outgoingToken = _context.GetToken(ReadOnlySpan<byte>.Empty, out var statusCode);

            if (outgoingToken == null)
            {
                return AuthenticationResult.Failure;
            }

            var tokenMessage = new GssApiTokenMessage { Token = outgoingToken };

            session.UserAuthenticationFailureReceived += Session_UserAuthenticationFailureReceived;
            session.UserAuthenticationGssApiTokenReceived += Session_UserAuthenticationGssApiTokenReceived;
            session.RegisterMessage("SSH_MSG_USERAUTH_GSSAPI_TOKEN");

            try
            {
                session.SendMessage(tokenMessage);
                session.WaitOnHandle(_tokenExchangeCompleted);
            }
            finally
            {
                session.UnRegisterMessage("SSH_MSG_USERAUTH_GSSAPI_TOKEN");
                session.UserAuthenticationGssApiTokenReceived -= Session_UserAuthenticationGssApiTokenReceived;
                session.UserAuthenticationFailureReceived -= Session_UserAuthenticationFailureReceived;
            }

            if (_authenticationResult.HasValue)
            {
                return _authenticationResult.Value;
            }

            // Phase 3: MIC or Exchange Complete
            // While we request signing, the server may not so we need to check if MIC is available.
            Message finalExchangeMessage;
            if (_context.IsMicAvailable)
            {
                var micDataStream = new SshDataStream(256);
                micDataStream.WriteBinary(_session.SessionId);
                micDataStream.WriteByte(RequestMessage.AuthenticationMessageCode);
                micDataStream.Write(session.ConnectionInfo.Username, Encoding.UTF8);
                micDataStream.Write("ssh-connection", Encoding.UTF8);
                micDataStream.Write("gssapi-with-mic", Encoding.UTF8);

                var mic = _context.ComputeMic(micDataStream.ToArray());
                finalExchangeMessage = new GssApiMicMessage(mic);
            }
            else
            {
                finalExchangeMessage = new GssApiExchangeCompleteMessage();
            }

            session.UserAuthenticationFailureReceived += Session_UserAuthenticationFailureReceived;
            session.UserAuthenticationSuccessReceived += Session_UserAuthenticationSuccessReceived;

            try
            {
                session.SendMessage(finalExchangeMessage);
                session.WaitOnHandle(_authenticationCompleted);
            }
            finally
            {
                session.UserAuthenticationSuccessReceived -= Session_UserAuthenticationSuccessReceived;
                session.UserAuthenticationFailureReceived -= Session_UserAuthenticationFailureReceived;
            }

            return _authenticationResult.Value;
        }

        private void Session_UserAuthenticationGssApiResponseReceived(object sender, MessageEventArgs<GssApiResponseMessage> e)
        {
            if (!Krb5Oid.SequenceEqual(e.Message.SelectedMechanismOid))
            {
                throw new SshConnectionException("The server selected an unexpected GSSAPI mechanism.", DisconnectReason.ProtocolError);
            }

            _ = _mechanismSelectionCompleted.Set();
        }

        private void Session_UserAuthenticationGssApiTokenReceived(object sender, MessageEventArgs<GssApiTokenMessage> e)
        {
            var incomingToken = e.Message.Token;
            var outgoingToken = _context.GetToken(incomingToken, out var statusCode);

            if (statusCode == GssApiStatusCode.ContinueNeeded)
            {
                var tokenMessage = new GssApiTokenMessage { Token = outgoingToken };
                _session.SendMessage(tokenMessage);
            }
            else if (statusCode == GssApiStatusCode.Completed)
            {
                _ = _tokenExchangeCompleted.Set();
            }
            else
            {
                throw new SshException($"Failed to generate GSSAPI token. Status code: {statusCode}");
            }
        }

        private void Session_UserAuthenticationSuccessReceived(object sender, MessageEventArgs<SuccessMessage> e)
        {
            _authenticationResult = AuthenticationResult.Success;
            _ = _authenticationCompleted.Set();
        }

        private void Session_UserAuthenticationFailureReceived(object sender, MessageEventArgs<FailureMessage> e)
        {
            if (e.Message.PartialSuccess)
            {
                _authenticationResult = AuthenticationResult.PartialSuccess;
            }
            else
            {
                _authenticationResult = AuthenticationResult.Failure;
            }

            // Copy allowed authentication methods
            AllowedAuthentications = e.Message.AllowedAuthentications;

            _ = _mechanismSelectionCompleted.Set();
            _ = _tokenExchangeCompleted.Set();
            _ = _authenticationCompleted.Set();
        }

        /// <summary>
        /// Releases unmanaged and - optionally - managed resources.
        /// </summary>
        /// <param name="disposing"><see langword="true"/> to release both managed and unmanaged resources; <see langword="false"/> to release only unmanaged resources.</param>
        protected override void Dispose(bool disposing)
        {
            if (_isDisposed)
            {
                return;
            }

            if (disposing)
            {
                _context?.Dispose();
                _mechanismSelectionCompleted.Dispose();
                _tokenExchangeCompleted.Dispose();
                _authenticationCompleted.Dispose();

                _isDisposed = true;
            }

            base.Dispose(disposing);
        }
    }
}
