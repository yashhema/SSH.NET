using System;
using System.Collections.Generic;
using System.Text;

using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

using Moq;

using Renci.SshNet.Channels;
using Renci.SshNet.Common;

namespace Renci.SshNet.Tests.Classes
{
    /// <summary>
    /// PAM fork (#764): the subsystem-channel constructor behind <see cref="SshClient.CreateSubsystemStream"/>.
    /// Opens the channel, requests exactly the named subsystem (no pty, no shell), relays bytes both ways,
    /// reports EOF when the channel closes, and disposes the channel when the server refuses the request.
    /// </summary>
    [TestClass]
    public class ShellStreamTest_Subsystem
    {
        private SubsystemChannelStub _channel;
        private Mock<ISession> _session;

        [TestInitialize]
        public void Initialize()
        {
            _channel = new SubsystemChannelStub();
            var connectionInfo = new Mock<IConnectionInfo>();
            connectionInfo.Setup(p => p.Encoding).Returns(Encoding.UTF8);
            _session = new Mock<ISession>();
            _session.Setup(p => p.SessionLoggerFactory).Returns(NullLoggerFactory.Instance);
            _session.Setup(p => p.ConnectionInfo).Returns(connectionInfo.Object);
            _session.Setup(p => p.CreateChannelSession()).Returns(_channel);
        }

        [TestMethod]
        public void Requests_only_the_named_subsystem_and_relays_both_ways()
        {
            using var stream = new ShellStream(_session.Object, "sftp", 1024);

            Assert.IsTrue(_channel.Opened);
            Assert.AreEqual("sftp", _channel.SubsystemRequested);
            Assert.IsFalse(_channel.ShellRequested, "a subsystem channel must not request a shell");
            Assert.IsFalse(_channel.PtyRequested, "a subsystem channel must not request a pty");

            // Server -> client: bytes arrive on the channel and come out of Read, in order.
            _channel.Receive(new byte[] { 0, 0, 0, 5, 1 });
            _channel.Receive(new byte[] { 3, 0, 0, 0, 3 });
            var buffer = new byte[10];
            var n = stream.Read(buffer, 0, 10);
            Assert.AreEqual(10, n);
            CollectionAssert.AreEqual(new byte[] { 0, 0, 0, 5, 1, 3, 0, 0, 0, 3 }, buffer);

            // Client -> server: Write + Flush lands on the channel as sent data.
            stream.Write(new byte[] { 9, 8, 7 }, 0, 3);
            stream.Flush();
            CollectionAssert.AreEqual(new byte[] { 9, 8, 7 }, _channel.Sent.ToArray());
        }

        [TestMethod]
        public void Read_returns_zero_after_the_channel_closes()
        {
            using var stream = new ShellStream(_session.Object, "sftp", 1024);
            _channel.Receive(new byte[] { 1 });
            _channel.Close();

            var buffer = new byte[4];
            Assert.AreEqual(1, stream.Read(buffer, 0, 4));
            Assert.AreEqual(0, stream.Read(buffer, 0, 4), "EOF once the channel is closed and drained");
        }

        [TestMethod]
        public void Refused_subsystem_throws_and_disposes_the_channel()
        {
            _channel.AcceptSubsystem = false;

            var ex = Assert.ThrowsExactly<SshException>(() => new ShellStream(_session.Object, "nope", 1024));

            StringAssert.Contains(ex.Message, "nope");
            Assert.IsTrue(_channel.Disposed, "the channel is released on refusal");
        }

        private sealed class SubsystemChannelStub : IChannelSession
        {
            public bool Opened, ShellRequested, PtyRequested, Disposed;
            public bool AcceptSubsystem = true;
            public string SubsystemRequested;
            public readonly List<byte> Sent = new List<byte>();

            public void Receive(byte[] data) => DataReceived?.Invoke(this, new ChannelDataEventArgs(channelNumber: 0, data));
            public void Close() => Closed?.Invoke(this, new ChannelEventArgs(channelNumber: 0));

            public void Open() => Opened = true;
            public bool SendSubsystemRequest(string subsystem) { SubsystemRequested = subsystem; return AcceptSubsystem; }
            public bool SendShellRequest() { ShellRequested = true; return true; }
            public bool SendPseudoTerminalRequest(string environmentVariable, uint columns, uint rows, uint width, uint height, IDictionary<TerminalModes, uint> terminalModeValues) { PtyRequested = true; return true; }
            public void SendData(byte[] data) => Sent.AddRange(data);
            public void SendData(byte[] data, int offset, int size) { for (var i = 0; i < size; i++) Sent.Add(data[offset + i]); }
            public void Dispose() => Disposed = true;

            public event EventHandler<ChannelDataEventArgs> DataReceived;
            public event EventHandler<ChannelEventArgs> Closed;
#pragma warning disable 0067
            public event EventHandler<ExceptionEventArgs> Exception;
            public event EventHandler<ChannelExtendedDataEventArgs> ExtendedDataReceived;
            public event EventHandler<ChannelRequestEventArgs> RequestReceived;
#pragma warning restore 0067

#pragma warning disable IDE0025, IDE0022
            public uint LocalChannelNumber => 0;
            public uint LocalPacketSize => 32768;
            public uint RemoteChannelNumber => 0;
            public uint RemotePacketSize => 32768;
            public bool IsOpen => Opened && !Disposed;
            public bool SendBreakRequest(uint breakLength) => throw new NotImplementedException();
            public bool SendEndOfWriteRequest() => throw new NotImplementedException();
            public bool SendEnvironmentVariableRequest(string variableName, string variableValue) => throw new NotImplementedException();
            public void SendEof() { }
            public bool SendExecRequest(string command) => throw new NotImplementedException();
            public bool SendKeepAliveRequest() => throw new NotImplementedException();
            public void SendLocalFlowRequest(bool clientCanDo) => throw new NotImplementedException();
            public bool SendSignalRequest(string signalName) => throw new NotImplementedException();
            public void SendWindowChangeRequest(uint columns, uint rows, uint width, uint height) => throw new NotImplementedException();
            public bool SendX11ForwardingRequest(bool isSingleConnection, string protocol, byte[] cookie, uint screenNumber) => throw new NotImplementedException();
#pragma warning restore IDE0025, IDE0022
        }
    }
}
