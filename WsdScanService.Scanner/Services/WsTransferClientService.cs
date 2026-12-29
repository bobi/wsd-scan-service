using System.Xml;
using System.Xml.Linq;
using WsdScanService.Contracts.Scanner.Entities;
using WsdScanService.Scanner.Contracts;
using WsdScanService.Scanner.Soap;

namespace WsdScanService.Scanner.Services;

internal class WsTransferClientService(SoapHttpClient soapHttpClient)
{
    public async Task<ScanDeviceMetadata> GetScanDeviceMetadataAsync(string deviceId, string mexAddress)
    {
        var request = SoapEnvelope.CreateRequest(Xd.Transfer.Actions.Get, to: deviceId);
        var response = await soapHttpClient.SendAsync(mexAddress, request);

        return ParseMetadata(response.Envelope, deviceId);
    }

    internal static ScanDeviceMetadata ParseMetadata(XDocument envelope, string deviceId)
    {
        var body = SoapEnvelope.GetBody(envelope);
        var metadata = body.Element(SoapEnvelope.Mex + "Metadata")
                       ?? throw new InvalidOperationException("Failed to parse metadata: Metadata element is missing.");

        XElement? thisDevice = null;
        XElement? thisModel = null;
        XElement? relationship = null;

        foreach (var section in metadata.Elements(SoapEnvelope.Mex + "MetadataSection"))
        {
            var dialect = section.Attribute("Dialect")?.Value;

            if (dialect == Xd.DeviceProfile.DialectThisDevice)
            {
                thisDevice = section.Element(SoapEnvelope.Devprof + "ThisDevice");
            }
            else if (dialect == Xd.DeviceProfile.DialectThisModel)
            {
                thisModel = section.Element(SoapEnvelope.Devprof + "ThisModel");
            }
            else if (dialect == Xd.DeviceProfile.DialectRelationship)
            {
                relationship = section.Element(SoapEnvelope.Devprof + "Relationship");
            }
        }

        if (thisDevice == null || thisModel == null
            || relationship?.Attribute("Type")?.Value != Xd.DeviceProfile.RelationshipTypeHost)
        {
            throw new InvalidOperationException("Failed to parse metadata sections.");
        }

        var hostedScanner = relationship.Elements(SoapEnvelope.Devprof + "Hosted")
                                .FirstOrDefault(IsScannerHostedService)
                            ?? throw new InvalidOperationException(
                                "Device metadata has no Hosted service of type ScannerServiceType"
                            );

        var scanServiceAddress = hostedScanner
                                     .Element(SoapEnvelope.Wsa + "EndpointReference")
                                     ?.Element(SoapEnvelope.Wsa + "Address")
                                     ?.Value.Trim();

        if (string.IsNullOrEmpty(scanServiceAddress))
        {
            throw new InvalidOperationException(
                $"Device {deviceId} scan service has no EndpointReference address"
            );
        }

        var modelName = thisModel.Elements(SoapEnvelope.Devprof + "ModelName").FirstOrDefault()?.Value.Trim()
                        ?? "Unknown";
        var serialNumber = thisDevice.Element(SoapEnvelope.Devprof + "SerialNumber")?.Value.Trim()
                           ?? string.Empty;

        return new ScanDeviceMetadata
        {
            ModelName = modelName,
            SerialNumber = serialNumber,
            ScanServiceAddress = scanServiceAddress
        };
    }

    private static bool IsScannerHostedService(XElement hosted)
    {
        var typesElement = hosted.Element(SoapEnvelope.Devprof + "Types");
        if (typesElement == null)
        {
            return false;
        }

        foreach (var token in typesElement.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var colon = token.IndexOf(':');
            if (colon <= 0 || colon == token.Length - 1)
            {
                continue;
            }

            var prefix = token[..colon];
            var localName = token[(colon + 1)..];
            var ns = typesElement.GetNamespaceOfPrefix(prefix)?.NamespaceName ?? string.Empty;

            if (new XmlQualifiedName(localName, ns) == Xd.ScanService.ScannerServiceTypeQName)
            {
                return true;
            }
        }

        return false;
    }
}
