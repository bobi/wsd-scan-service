using System.Net;
using System.Text;
using System.Xml.Linq;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using WsdScanService.Common.Configuration;
using WsdScanService.Contracts.Scanner.Entities;
using WsdScanService.Scanner.Contracts;
using WsdScanService.Scanner.Services;
using WsdScanService.Scanner.Soap;

namespace WsdScanService.Tests.Scanner;

public class WsEventingClientServiceTests
{
    private static IOptions<ScanServiceConfiguration> CreateOptions() =>
        Options.Create(
            new ScanServiceConfiguration
            {
                Ip = "192.168.8.175",
                Port = 5000,
                OutputDir = Path.GetTempPath(),
                ScanEndpoint = "/wsd/scan",
                ScanProfiles = [],
                SubscriptionRenewInterval = 3600
            }
        );

    [Fact]
    public async Task SubscribeAsync_SendsDestinationsAndParsesCanonResponse()
    {
        const string canonSubscribeResponse = """
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
              <env:Header>
                <wsa:Action>http://schemas.xmlsoap.org/ws/2004/08/eventing/SubscribeResponse</wsa:Action>
              </env:Header>
              <env:Body>
                <wse:SubscribeResponse>
                  <wse:SubscriptionManager>
                    <wsa:Address>http://192.168.8.166:80/wsd/scan</wsa:Address>
                    <wsa:ReferenceParameters>
                      <wse:Identifier>urn:uuid:ab214434-406b-11f0-8a39-f80d6068849b</wse:Identifier>
                    </wsa:ReferenceParameters>
                  </wse:SubscriptionManager>
                  <wse:Expires>PT1H</wse:Expires>
                  <wscn:DestinationResponses>
                    <wscn:DestinationResponse>
                      <wscn:ClientContext>profile-300</wscn:ClientContext>
                      <wscn:DestinationToken>1:1:profile-300</wscn:DestinationToken>
                    </wscn:DestinationResponse>
                    <wscn:DestinationResponse>
                      <wscn:ClientContext>profile-600</wscn:ClientContext>
                      <wscn:DestinationToken>1:1:profile-600</wscn:DestinationToken>
                    </wscn:DestinationResponse>
                  </wscn:DestinationResponses>
                </wse:SubscribeResponse>
              </env:Body>
            </env:Envelope>
            """;

        XDocument? captured = null;
        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            captured = XDocument.Parse(await req.Content!.ReadAsStringAsync(ct));
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(canonSubscribeResponse, Encoding.UTF8, Xd.Soap12.MediaType)
            };
        });

        using var httpClient = new HttpClient(handler);
        var service = new WsEventingClientService(
            new SoapHttpClient(httpClient, NullLogger<SoapHttpClient>.Instance),
            CreateOptions()
        );

        var before = DateTime.UtcNow;
        var sub = await service.SubscribeAsync(
            "http://192.168.8.166:80/wsd/scan",
            SubscriptionEventType.ScanAvailableEvent,
            [
                new ScanDestination { Id = "profile-300", DisplayName = "Scan 300" },
                new ScanDestination { Id = "profile-600", DisplayName = "Scan 600" }
            ]
        );

        Assert.NotNull(captured);
        Assert.Equal(Xd.Eventing.Actions.Subscribe, SoapEnvelope.GetHeaderAction(captured));
        var subscribeEl = SoapEnvelope.GetBody(captured).Element(SoapEnvelope.Wse + "Subscribe")!;
        Assert.Equal("http://192.168.8.175:5000/wsd/scan", subscribeEl.Element(SoapEnvelope.Wse + "EndTo")!.Element(SoapEnvelope.Wsa + "Address")!.Value);
        Assert.Equal("PT1H", subscribeEl.Element(SoapEnvelope.Wse + "Expires")!.Value);
        Assert.Equal(2, subscribeEl.Element(SoapEnvelope.Wscn + "ScanDestinations")!.Elements(SoapEnvelope.Wscn + "ScanDestination").Count());

        Assert.Equal("urn:uuid:ab214434-406b-11f0-8a39-f80d6068849b", sub.Identifier);
        Assert.True(sub.Expires >= before.AddMinutes(59) && sub.Expires <= DateTime.UtcNow.AddMinutes(61));
        Assert.Equal("1:1:profile-300", sub.DestinationTokens["profile-300"]);
        Assert.Equal("1:1:profile-600", sub.DestinationTokens["profile-600"]);
    }

    [Fact]
    public async Task RenewSubscriptionAsync_SendsIdentifierHeaderAndParsesNewExpiry()
    {
        const string renewResponse = """
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wse="http://schemas.xmlsoap.org/ws/2004/08/eventing">
              <env:Body>
                <wse:RenewResponse>
                  <wse:Expires>PT30M</wse:Expires>
                </wse:RenewResponse>
              </env:Body>
            </env:Envelope>
            """;

        XDocument? captured = null;
        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            captured = XDocument.Parse(await req.Content!.ReadAsStringAsync(ct));
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(renewResponse, Encoding.UTF8, Xd.Soap12.MediaType)
            };
        });

        using var httpClient = new HttpClient(handler);
        var service = new WsEventingClientService(
            new SoapHttpClient(httpClient, NullLogger<SoapHttpClient>.Instance),
            CreateOptions()
        );

        var before = DateTime.UtcNow;
        var newExpires = await service.RenewSubscriptionAsync("http://192.168.8.166:80/wsd/scan", "urn:uuid:sub-1");

        Assert.NotNull(captured);
        Assert.Equal(Xd.Eventing.Actions.Renew, SoapEnvelope.GetHeaderAction(captured));
        Assert.Equal(
            "urn:uuid:sub-1",
            captured.Root!.Element(SoapEnvelope.S + "Header")!.Element(SoapEnvelope.Wse + "Identifier")!.Value
        );
        Assert.True(newExpires >= before.AddMinutes(29) && newExpires <= DateTime.UtcNow.AddMinutes(31));
    }

    [Fact]
    public async Task UnsubscribeAsync_SendsIdentifierHeaderAndAcceptsEmptyResponse()
    {
        XDocument? captured = null;
        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            captured = XDocument.Parse(await req.Content!.ReadAsStringAsync(ct));
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([]) };
        });

        using var httpClient = new HttpClient(handler);
        var service = new WsEventingClientService(
            new SoapHttpClient(httpClient, NullLogger<SoapHttpClient>.Instance),
            CreateOptions()
        );

        await service.UnsubscribeAsync("http://192.168.8.166:80/wsd/scan", "urn:uuid:sub-1");

        Assert.NotNull(captured);
        Assert.Equal(Xd.Eventing.Actions.Unsubscribe, SoapEnvelope.GetHeaderAction(captured));
        Assert.Equal(
            "urn:uuid:sub-1",
            captured.Root!.Element(SoapEnvelope.S + "Header")!.Element(SoapEnvelope.Wse + "Identifier")!.Value
        );
        Assert.NotNull(SoapEnvelope.GetBody(captured).Element(SoapEnvelope.Wse + "Unsubscribe"));
    }
}
