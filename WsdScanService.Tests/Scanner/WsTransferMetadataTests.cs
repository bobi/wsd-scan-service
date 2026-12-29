using System.Net;
using System.Text;
using System.Xml.Linq;
using Microsoft.Extensions.Logging.Abstractions;
using WsdScanService.Scanner.Contracts;
using WsdScanService.Scanner.Services;
using WsdScanService.Scanner.Soap;

namespace WsdScanService.Tests.Scanner;

public class WsTransferMetadataTests
{
    private const string CanonMf220MetadataEnvelope = """
        <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                      xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                      xmlns:nprt="http://schemas.microsoft.com/windows/2006/08/wdp/print"
                      xmlns:devprof="http://schemas.xmlsoap.org/ws/2006/02/devprof"
                      xmlns:mex="http://schemas.xmlsoap.org/ws/2004/09/mex"
                      xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan"
                      xmlns:msu="http://www.canon.com/ns/active/msu">
          <env:Body>
            <mex:Metadata>
              <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice">
                <devprof:ThisDevice>
                  <devprof:FriendlyName>Canon MF220 Series</devprof:FriendlyName>
                  <devprof:FirmwareVersion>CFC-001-01</devprof:FirmwareVersion>
                  <devprof:SerialNumber>RUV39748</devprof:SerialNumber>
                </devprof:ThisDevice>
              </mex:MetadataSection>
              <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel">
                <devprof:ThisModel>
                  <devprof:Manufacturer>Canon</devprof:Manufacturer>
                  <devprof:ModelName>Canon MF220 Series</devprof:ModelName>
                </devprof:ThisModel>
              </mex:MetadataSection>
              <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/Relationship">
                <devprof:Relationship Type="http://schemas.xmlsoap.org/ws/2006/02/devprof/host">
                  <devprof:Hosted>
                    <wsa:EndpointReference>
                      <wsa:Address>http://192.168.8.166:80/wsd/print</wsa:Address>
                    </wsa:EndpointReference>
                    <devprof:Types>nprt:PrinterServiceType</devprof:Types>
                    <devprof:ServiceId>uri:print-1</devprof:ServiceId>
                  </devprof:Hosted>
                  <devprof:Hosted>
                    <wsa:EndpointReference>
                      <wsa:Address>http://192.168.8.166:80/active/msu/scan</wsa:Address>
                    </wsa:EndpointReference>
                    <devprof:Types>msu:ScannerServiceType</devprof:Types>
                    <devprof:ServiceId>uri:msu-1</devprof:ServiceId>
                  </devprof:Hosted>
                  <devprof:Hosted>
                    <wsa:EndpointReference>
                      <wsa:Address>http://192.168.8.166:80/wsd/scan</wsa:Address>
                    </wsa:EndpointReference>
                    <devprof:Types>wscn:ScannerServiceType</devprof:Types>
                    <devprof:ServiceId>uri:scan-1</devprof:ServiceId>
                  </devprof:Hosted>
                </devprof:Relationship>
              </mex:MetadataSection>
            </mex:Metadata>
          </env:Body>
        </env:Envelope>
        """;

    [Fact]
    public void ParseMetadata_ExtractsCanonModelSerialAndWscnScannerEndpoint()
    {
        var doc = XDocument.Parse(CanonMf220MetadataEnvelope);

        var metadata = WsTransferClientService.ParseMetadata(doc, "urn:uuid:canon-1");

        Assert.Equal("RUV39748", metadata.SerialNumber);
        Assert.Equal("Canon MF220 Series", metadata.ModelName);
        Assert.Equal("http://192.168.8.166:80/wsd/scan", metadata.ScanServiceAddress);
    }

    [Fact]
    public async Task GetScanDeviceMetadataAsync_SendsWsTransferGetWithDeviceIdAsTo()
    {
        XDocument? sentRequest = null;
        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            var body = await req.Content!.ReadAsStringAsync(ct);
            sentRequest = XDocument.Parse(body);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(CanonMf220MetadataEnvelope, Encoding.UTF8, Xd.Soap12.MediaType)
            };
        });

        using var httpClient = new HttpClient(handler);
        var soapClient = new SoapHttpClient(httpClient, NullLogger<SoapHttpClient>.Instance);
        var service = new WsTransferClientService(soapClient);

        var metadata = await service.GetScanDeviceMetadataAsync(
            "urn:uuid:canon-1",
            "http://192.168.8.166:80/wsd/mex"
        );

        Assert.NotNull(sentRequest);
        Assert.Equal(Xd.Transfer.Actions.Get, SoapEnvelope.GetHeaderAction(sentRequest));
        Assert.Equal(
            "urn:uuid:canon-1",
            sentRequest.Root!.Element(SoapEnvelope.S + "Header")!.Element(SoapEnvelope.Wsa + "To")!.Value
        );
        Assert.Equal("Canon MF220 Series", metadata.ModelName);
        Assert.Equal("http://192.168.8.166:80/wsd/scan", metadata.ScanServiceAddress);
    }

    [Fact]
    public void ParseMetadata_ThrowsWhenScannerHostedServiceMissing()
    {
        const string printerOnlyEnvelope = """
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
                          xmlns:nprt="http://schemas.microsoft.com/windows/2006/08/wdp/print"
                          xmlns:devprof="http://schemas.xmlsoap.org/ws/2006/02/devprof"
                          xmlns:mex="http://schemas.xmlsoap.org/ws/2004/09/mex">
              <env:Body>
                <mex:Metadata>
                  <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice">
                    <devprof:ThisDevice><devprof:SerialNumber>SN</devprof:SerialNumber></devprof:ThisDevice>
                  </mex:MetadataSection>
                  <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel">
                    <devprof:ThisModel><devprof:ModelName>Printer</devprof:ModelName></devprof:ThisModel>
                  </mex:MetadataSection>
                  <mex:MetadataSection Dialect="http://schemas.xmlsoap.org/ws/2006/02/devprof/Relationship">
                    <devprof:Relationship Type="http://schemas.xmlsoap.org/ws/2006/02/devprof/host">
                      <devprof:Hosted>
                        <wsa:EndpointReference><wsa:Address>http://192.168.8.166/print</wsa:Address></wsa:EndpointReference>
                        <devprof:Types>nprt:PrinterServiceType</devprof:Types>
                        <devprof:ServiceId>uri:p1</devprof:ServiceId>
                      </devprof:Hosted>
                    </devprof:Relationship>
                  </mex:MetadataSection>
                </mex:Metadata>
              </env:Body>
            </env:Envelope>
            """;

        var doc = XDocument.Parse(printerOnlyEnvelope);

        Assert.Throws<InvalidOperationException>(() => WsTransferClientService.ParseMetadata(doc, "urn:uuid:p1"));
    }

    [Fact]
    public void ParseMetadata_ThrowsWhenRequiredSectionMissing()
    {
        var doc = XDocument.Parse("""
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:mex="http://schemas.xmlsoap.org/ws/2004/09/mex">
              <env:Body>
                <mex:Metadata />
              </env:Body>
            </env:Envelope>
            """);

        Assert.Throws<InvalidOperationException>(() => WsTransferClientService.ParseMetadata(doc, "urn:uuid:empty"));
    }
}
