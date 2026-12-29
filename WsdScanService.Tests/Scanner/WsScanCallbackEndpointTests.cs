using System.Net;
using System.Text;
using System.Xml.Linq;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using WsdScanService.Contracts.Scanner;
using WsdScanService.Scanner.Contracts;
using WsdScanService.Scanner.Services;
using WsdScanService.Scanner.Soap;

namespace WsdScanService.Tests.Scanner;

public class WsScanCallbackEndpointTests
{
    private sealed class RecordingScanJobManager : IScanJobManager
    {
        public List<(string DeviceAddress, string ClientContext, string ScanIdentifier, string? InputSource)> Started { get; } = [];

        public void StartNewJob(string deviceAddress, string clientContext, string scanIdentifier, string? inputSource)
        {
            Started.Add((deviceAddress, clientContext, scanIdentifier, inputSource));
        }

        public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private static DefaultHttpContext CreateHttpContext(string body, IPAddress? remoteIp = null)
    {
        var context = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider()
        };
        context.Connection.RemoteIpAddress = remoteIp ?? IPAddress.Parse("::ffff:192.168.8.166");
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        context.Response.Body = new MemoryStream();
        return context;
    }

    [Fact]
    public async Task HandleAsync_CanonScanAvailableEvent_StartsJobAndReturnsSoap200()
    {
        const string canonEventXml = """
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
              <env:Header>
                <wsa:MessageID>urn:uuid:0e597f4c-49ef-11f0-8a39-f80d6068849b</wsa:MessageID>
                <wsa:Action>http://schemas.microsoft.com/windows/2006/08/wdp/scan/ScanAvailableEvent</wsa:Action>
                <wsa:To>http://192.168.8.175:5000/wsd/scan</wsa:To>
                <wse:Identifier>urn:uuid:974c545b-55f5-4929-b413-2cda327ef874</wse:Identifier>
              </env:Header>
              <env:Body>
                <wscn:ScanAvailableEvent>
                  <wscn:ClientContext>Scan</wscn:ClientContext>
                  <wscn:ScanIdentifier>Scan to OMC</wscn:ScanIdentifier>
                </wscn:ScanAvailableEvent>
              </env:Body>
            </env:Envelope>
            """;

        var context = CreateHttpContext(canonEventXml);
        var jobManager = new RecordingScanJobManager();

        var result = await WsScanCallbackEndpoint.HandleAsync(
            context,
            jobManager,
            NullLogger<WsScanCallbackEndpoint>.Instance
        );
        await result.ExecuteAsync(context);

        Assert.Equal(StatusCodes.Status200OK, context.Response.StatusCode);
        Assert.StartsWith(Xd.Soap12.MediaType, context.Response.ContentType);

        var started = Assert.Single(jobManager.Started);
        Assert.Equal("192.168.8.166", started.DeviceAddress);
        Assert.Equal("Scan", started.ClientContext);
        Assert.Equal("Scan to OMC", started.ScanIdentifier);
        Assert.Null(started.InputSource);

        context.Response.Body.Position = 0;
        var responseDoc = XDocument.Load(context.Response.Body);
        Assert.Equal(
            "urn:uuid:0e597f4c-49ef-11f0-8a39-f80d6068849b",
            responseDoc.Root!.Element(SoapEnvelope.S + "Header")!.Element(SoapEnvelope.Wsa + "RelatesTo")!.Value
        );
    }

    [Fact]
    public async Task HandleAsync_OneWayEvent_Returns202Accepted()
    {
        const string oneWayEventXml = """
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">
              <env:Header>
                <wsa:Action>http://schemas.microsoft.com/windows/2006/08/wdp/scan/ScannerStatusSummaryEvent</wsa:Action>
              </env:Header>
              <env:Body />
            </env:Envelope>
            """;

        var context = CreateHttpContext(oneWayEventXml);
        var jobManager = new RecordingScanJobManager();

        var result = await WsScanCallbackEndpoint.HandleAsync(
            context,
            jobManager,
            NullLogger<WsScanCallbackEndpoint>.Instance
        );
        await result.ExecuteAsync(context);

        Assert.Equal(StatusCodes.Status202Accepted, context.Response.StatusCode);
        Assert.Empty(jobManager.Started);
    }

    [Fact]
    public async Task HandleAsync_MalformedXml_Returns400BadRequest()
    {
        var context = CreateHttpContext("not valid xml");
        var jobManager = new RecordingScanJobManager();

        var result = await WsScanCallbackEndpoint.HandleAsync(
            context,
            jobManager,
            NullLogger<WsScanCallbackEndpoint>.Instance
        );
        await result.ExecuteAsync(context);

        Assert.Equal(StatusCodes.Status400BadRequest, context.Response.StatusCode);
        Assert.Empty(jobManager.Started);
    }
}
