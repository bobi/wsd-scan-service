using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Xml;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using WsdScanService.Common.Extensions;
using WsdScanService.Contracts.Discovery;
using WsdScanService.Discovery.Protocol;
using WsdScanService.Discovery.Services;
using WsdScanService.Discovery.Services.SoapMessageActions;
using WsdScanService.Discovery.SoapMessages;

namespace WsdScanService.Tests.Discovery;

public class SoapMessageHandlersTests
{
    private sealed class RecordingDeviceManager : IDeviceManager
    {
        public List<(string DeviceId, string MexAddress, string Type, uint InstanceId, uint MetadataVersion)> Added { get; } = [];
        public List<(string DeviceId, uint InstanceId, uint MetadataVersion)> Removed { get; } = [];

        public Task AddDevice(string deviceId, string mexAddress, string type, uint instanceId, uint metadataVersion)
        {
            Added.Add((deviceId, mexAddress, type, instanceId, metadataVersion));
            return Task.CompletedTask;
        }

        public Task RemoveDevice(string deviceId, uint instanceId, uint metadataVersion = 0)
        {
            Removed.Add((deviceId, instanceId, metadataVersion));
            return Task.CompletedTask;
        }

        public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class FakeActionHandler(Func<ReadOnlyMemory<byte>, Task> callback) : ISoapActionHandler
    {
        public Task HandleAsync(ReadOnlyMemory<byte> data) => callback(data);
    }

    [Fact]
    public async Task HelloMessageHandler_AddsScanDevice()
    {
        const string xml = """
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"
                          xmlns:dp="http://schemas.xmlsoap.org/ws/2006/02/devprof"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</wsa:Action>
                <wsa:MessageID>urn:uuid:11111111-1111-1111-1111-111111111111</wsa:MessageID>
                <wsd:AppSequence InstanceId="42" MessageNumber="1" />
              </env:Header>
              <env:Body>
                <wsd:Hello>
                  <wsa:EndpointReference>
                    <wsa:Address>urn:uuid:scanner-1</wsa:Address>
                  </wsa:EndpointReference>
                  <wsd:Types>dp:Device wscn:ScanDeviceType</wsd:Types>
                  <wsd:XAddrs>http://192.168.1.50:80/wsd/mex http://192.168.1.50:80/alt</wsd:XAddrs>
                  <wsd:MetadataVersion>7</wsd:MetadataVersion>
                </wsd:Hello>
              </env:Body>
            </env:Envelope>
            """;

        var deviceManager = new RecordingDeviceManager();
        var handler = new HelloMessageHandler(NullLogger<UdpListener>.Instance, deviceManager);

        await handler.HandleAsync(Encoding.UTF8.GetBytes(xml));

        var added = Assert.Single(deviceManager.Added);
        Assert.Equal("urn:uuid:scanner-1", added.DeviceId);
        Assert.Equal("http://192.168.1.50:80/wsd/mex", added.MexAddress);
        Assert.Equal("ScanDeviceType", added.Type);
        Assert.Equal(42u, added.InstanceId);
        Assert.Equal(7u, added.MetadataVersion);
    }

    [Fact]
    public async Task HelloMessageHandler_IgnoresNonScannerDevice()
    {
        const string xml = """
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"
                          xmlns:nprt="http://schemas.microsoft.com/windows/2006/08/wdp/print">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</wsa:Action>
                <wsa:MessageID>urn:uuid:22222222-2222-2222-2222-222222222222</wsa:MessageID>
                <wsd:AppSequence InstanceId="10" MessageNumber="1" />
              </env:Header>
              <env:Body>
                <wsd:Hello>
                  <wsa:EndpointReference>
                    <wsa:Address>urn:uuid:printer-only</wsa:Address>
                  </wsa:EndpointReference>
                  <wsd:Types>nprt:PrintDeviceType</wsd:Types>
                  <wsd:XAddrs>http://192.168.1.60:80/wsd/mex</wsd:XAddrs>
                  <wsd:MetadataVersion>1</wsd:MetadataVersion>
                </wsd:Hello>
              </env:Body>
            </env:Envelope>
            """;

        var deviceManager = new RecordingDeviceManager();
        var handler = new HelloMessageHandler(NullLogger<UdpListener>.Instance, deviceManager);

        await handler.HandleAsync(Encoding.UTF8.GetBytes(xml));

        Assert.Empty(deviceManager.Added);
    }

    [Fact]
    public async Task ByeMessageHandler_RemovesDevice()
    {
        const string xml = """
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Bye</wsa:Action>
                <wsa:MessageID>urn:uuid:33333333-3333-3333-3333-333333333333</wsa:MessageID>
                <wsd:AppSequence InstanceId="99" MessageNumber="2" />
              </env:Header>
              <env:Body>
                <wsd:Bye>
                  <wsa:EndpointReference>
                    <wsa:Address>urn:uuid:scanner-1</wsa:Address>
                  </wsa:EndpointReference>
                </wsd:Bye>
              </env:Body>
            </env:Envelope>
            """;

        var deviceManager = new RecordingDeviceManager();
        var handler = new ByeMessageHandler(deviceManager);

        await handler.HandleAsync(Encoding.UTF8.GetBytes(xml));

        var removed = Assert.Single(deviceManager.Removed);
        Assert.Equal("urn:uuid:scanner-1", removed.DeviceId);
        Assert.Equal(99u, removed.InstanceId);
    }

    [Fact]
    public async Task ProbeMatchesActionHandler_AddsOnlyScannerMatches()
    {
        const string xml = """
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan"
                          xmlns:nprt="http://schemas.microsoft.com/windows/2006/08/wdp/print">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action>
                <wsa:MessageID>urn:uuid:44444444-4444-4444-4444-444444444444</wsa:MessageID>
                <wsd:AppSequence InstanceId="5" MessageNumber="3" />
              </env:Header>
              <env:Body>
                <wsd:ProbeMatches>
                  <wsd:ProbeMatch>
                    <wsa:EndpointReference><wsa:Address>urn:uuid:printer-1</wsa:Address></wsa:EndpointReference>
                    <wsd:Types>nprt:PrintDeviceType</wsd:Types>
                    <wsd:XAddrs>http://192.168.1.10/mex</wsd:XAddrs>
                    <wsd:MetadataVersion>1</wsd:MetadataVersion>
                  </wsd:ProbeMatch>
                  <wsd:ProbeMatch>
                    <wsa:EndpointReference><wsa:Address>urn:uuid:scanner-2</wsa:Address></wsa:EndpointReference>
                    <wsd:Types>wscn:ScanDeviceType</wsd:Types>
                    <wsd:XAddrs>http://192.168.1.20/mex</wsd:XAddrs>
                    <wsd:MetadataVersion>3</wsd:MetadataVersion>
                  </wsd:ProbeMatch>
                </wsd:ProbeMatches>
              </env:Body>
            </env:Envelope>
            """;

        var deviceManager = new RecordingDeviceManager();
        var handler = new ProbeMatchesActionHandler(NullLogger<ProbeMatchesActionHandler>.Instance, deviceManager);

        await handler.HandleAsync(Encoding.UTF8.GetBytes(xml));

        var added = Assert.Single(deviceManager.Added);
        Assert.Equal("urn:uuid:scanner-2", added.DeviceId);
        Assert.Equal("http://192.168.1.20/mex", added.MexAddress);
        Assert.Equal(5u, added.InstanceId);
        Assert.Equal(3u, added.MetadataVersion);
    }

    [Fact]
    public async Task ResolveMatchesActionHandler_AddsScannerMatch()
    {
        const string xml = """
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ResolveMatches</wsa:Action>
                <wsa:MessageID>urn:uuid:55555555-5555-5555-5555-555555555555</wsa:MessageID>
                <wsd:AppSequence InstanceId="12" MessageNumber="1" />
              </env:Header>
              <env:Body>
                <wsd:ResolveMatches>
                  <wsd:ResolveMatch>
                    <wsa:EndpointReference><wsa:Address>urn:uuid:scanner-3</wsa:Address></wsa:EndpointReference>
                    <wsd:Types>wscn:ScanDeviceType</wsd:Types>
                    <wsd:XAddrs>http://192.168.1.30/mex</wsd:XAddrs>
                    <wsd:MetadataVersion>9</wsd:MetadataVersion>
                  </wsd:ResolveMatch>
                </wsd:ResolveMatches>
              </env:Body>
            </env:Envelope>
            """;

        var deviceManager = new RecordingDeviceManager();
        var handler = new ResolveMatchesActionHandler(NullLogger<ResolveMatchesActionHandler>.Instance, deviceManager);

        await handler.HandleAsync(Encoding.UTF8.GetBytes(xml));

        var added = Assert.Single(deviceManager.Added);
        Assert.Equal("urn:uuid:scanner-3", added.DeviceId);
        Assert.Equal("http://192.168.1.30/mex", added.MexAddress);
        Assert.Equal(12u, added.InstanceId);
        Assert.Equal(9u, added.MetadataVersion);
    }

    [Fact]
    public void ProbeMessage_SerializesWithExpectedDiscoveryNamespaces()
    {
        var probe = SoapMessage<ProbeBody>.Create(
            SoapHeader.Create(ProtocolConstants.Actions.ProbeAction, "urn:uuid:probe-1", 100),
            ProbeBody.Create([new XmlQualifiedName("Device", ProtocolConstants.Namespaces.DevicesProfile)])
        );

        var bytes = probe.SerializeToXml(DiscoveryXmlSerializerNamespaces.Namespaces);
        var xml = Encoding.UTF8.GetString(bytes.Span).TrimEnd('\0');

        Assert.Contains(ProtocolConstants.Actions.ProbeAction, xml);
        Assert.Contains("urn:uuid:probe-1", xml);
        Assert.Contains("devprof:Device", xml);
    }

    [Fact]
    public async Task UdpMessagesProcessor_DeduplicatesMessagesAndContinuesAfterErrors()
    {
        var handledCount = 0;
        var secondHandled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var services = new ServiceCollection();
        services.AddKeyedSingleton<ISoapActionHandler>(
            ProtocolConstants.Actions.HelloAction,
            new FakeActionHandler(_ =>
            {
                var count = Interlocked.Increment(ref handledCount);
                if (count == 1)
                {
                    throw new InvalidOperationException("Simulated handler failure");
                }

                secondHandled.TrySetResult();
                return Task.CompletedTask;
            })
        );
        using var provider = services.BuildServiceProvider();

        var processor = new UdpMessagesProcessor(NullLogger<UdpMessagesProcessor>.Instance, provider);
        await processor.StartAsync(CancellationToken.None);

        try
        {
            var remote = new IPEndPoint(IPAddress.Loopback, 3702);

            static byte[] BuildHello(string messageId) => Encoding.UTF8.GetBytes($"""
                <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                              xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                              xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">
                  <env:Header>
                    <wsa:Action>{ProtocolConstants.Actions.HelloAction}</wsa:Action>
                    <wsa:MessageID>{messageId}</wsa:MessageID>
                    <wsd:AppSequence InstanceId="1" MessageNumber="1" />
                  </env:Header>
                  <env:Body />
                </env:Envelope>
                """);

            // Invalid XML should not crash processor loop
            processor.ProcessMessage(new UdpReceiveResult("not-xml"u8.ToArray(), remote));

            // First valid message (handler throws) + duplicate (must be ignored)
            var msg1 = BuildHello("urn:uuid:dup-1");
            processor.ProcessMessage(new UdpReceiveResult(msg1, remote));
            processor.ProcessMessage(new UdpReceiveResult(msg1, remote));

            // Second distinct message must still be processed
            var msg2 = BuildHello("urn:uuid:unique-2");
            processor.ProcessMessage(new UdpReceiveResult(msg2, remote));

            await secondHandled.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(2, Volatile.Read(ref handledCount));
        }
        finally
        {
            await processor.StopAsync(CancellationToken.None);
        }
    }
}
