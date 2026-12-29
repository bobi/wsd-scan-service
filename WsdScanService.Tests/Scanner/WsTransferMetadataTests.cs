using System.Xml;
using Ws.Mex;
using WsdScanService.Common.Extensions;
using WsdScanService.Scanner.Services;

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

    private static (Metadata metadata, XmlDocument xmlDoc) LoadMetadata(string envelopeXml)
    {
        var xmlDoc = new XmlDocument();
        xmlDoc.LoadXml(envelopeXml);

        var metadataNode = xmlDoc.GetElementsByTagName("Metadata", "http://schemas.xmlsoap.org/ws/2004/09/mex")[0]
                           ?? throw new InvalidOperationException("Metadata element not found");

        return (metadataNode.Deserialize<Metadata>(), xmlDoc);
    }

    [Fact]
    public void ParseMetadata_ExtractsCanonModelSerialAndWscnScannerEndpoint()
    {
        var (metadata, xmlDoc) = LoadMetadata(CanonMf220MetadataEnvelope);

        var (device, model, hosted) = WsTransferClientService.ParseMetadata(metadata, xmlDoc);

        Assert.Equal("RUV39748", device.SerialNumber);
        Assert.Equal("Canon MF220 Series", model.ModelName.Single().Value);
        Assert.Equal("http://192.168.8.166:80/wsd/scan", hosted.EndpointReference.Single().Address.Value);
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

        var (metadata, xmlDoc) = LoadMetadata(printerOnlyEnvelope);

        Assert.Throws<InvalidOperationException>(() => WsTransferClientService.ParseMetadata(metadata, xmlDoc));
    }

    [Fact]
    public void ParseMetadata_ThrowsWhenRequiredSectionMissing()
    {
        var (metadata, xmlDoc) = LoadMetadata("""
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:mex="http://schemas.xmlsoap.org/ws/2004/09/mex">
              <env:Body>
                <mex:Metadata />
              </env:Body>
            </env:Envelope>
            """);

        Assert.Throws<Exception>(() => WsTransferClientService.ParseMetadata(metadata, xmlDoc));
    }
}
