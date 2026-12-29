using System.Globalization;
using System.Xml.Linq;
using Microsoft.Extensions.Options;
using WsdScanService.Common.Configuration;
using WsdScanService.Contracts.Scanner.Entities;
using WsdScanService.Scanner.Contracts;
using WsdScanService.Scanner.Soap;

namespace WsdScanService.Scanner.Services;

internal class WsScanClientService(
    SoapHttpClient soapHttpClient,
    IOptions<ScanServiceConfiguration> configuration)
{
    private TimeSpan Timeout =>
        TimeSpan.FromSeconds(configuration.Value.Wsd?.TimeoutSeconds ?? WsdConfiguration.DefaultTimeoutSeconds);

    public async Task<ScanJob> CreateScanJobAsync(
        string scanServiceAddress,
        string scanIdentifier,
        string destinationToken,
        ScanTicket scanTicket
    )
    {
        var wscn = SoapEnvelope.Wscn;

        // Element order follows WSD Scan XSD (DocumentParametersType sequence)
        var body = new XElement(
            wscn + "CreateScanJobRequest",
            new XElement(wscn + "ScanIdentifier", scanIdentifier),
            new XElement(wscn + "DestinationToken", destinationToken),
            new XElement(
                wscn + "ScanTicket",
                new XElement(
                    wscn + "JobDescription",
                    new XElement(wscn + "JobName", "Scan Job")
                ),
                new XElement(
                    wscn + "DocumentParameters",
                    new XElement(wscn + "Format", scanTicket.Format),
                    new XElement(
                        wscn + "CompressionQualityFactor",
                        scanTicket.Quality.ToString(CultureInfo.InvariantCulture)
                    ),
                    new XElement(
                        wscn + "ImagesToTransfer",
                        scanTicket.ImagesToTransfer.ToString(CultureInfo.InvariantCulture)
                    ),
                    new XElement(wscn + "InputSource", scanTicket.InputSource),
                    new XElement(wscn + "ContentType", scanTicket.ContentType),
                    new XElement(
                        wscn + "InputSize",
                        new XElement(
                            wscn + "DocumentSizeAutoDetect",
                            scanTicket.SizeAutoDetect ? "true" : "false"
                        )
                    ),
                    new XElement(
                        wscn + "MediaSides",
                        new XElement(
                            wscn + "MediaFront",
                            new XElement(
                                wscn + "Resolution",
                                new XElement(wscn + "Width", scanTicket.Resolution.ToString(CultureInfo.InvariantCulture)),
                                new XElement(wscn + "Height", scanTicket.Resolution.ToString(CultureInfo.InvariantCulture))
                            )
                        )
                    )
                )
            )
        );

        var request = SoapEnvelope.CreateRequest(
            Xd.ScanService.Actions.CreateScanJob,
            to: scanServiceAddress,
            bodyContent: body,
            extraNamespaces: [("wscn", wscn)]
        );

        var response = await soapHttpClient.SendAsync(scanServiceAddress, request, Timeout);
        var createResponse = SoapEnvelope.GetBody(response.Envelope).Element(wscn + "CreateScanJobResponse")
                             ?? throw new InvalidOperationException("Missing CreateScanJobResponse element");

        var jobIdText = createResponse.Element(wscn + "JobId")?.Value.Trim()
                        ?? throw new InvalidOperationException("CreateScanJobResponse is missing JobId");
        var jobToken = createResponse.Element(wscn + "JobToken")?.Value.Trim()
                       ?? throw new InvalidOperationException("CreateScanJobResponse is missing JobToken");
        var imagesText = createResponse
                             .Element(wscn + "DocumentFinalParameters")
                             ?.Element(wscn + "ImagesToTransfer")
                             ?.Value.Trim()
                         ?? throw new InvalidOperationException(
                             "CreateScanJobResponse is missing DocumentFinalParameters/ImagesToTransfer"
                         );

        return new ScanJob
        {
            JobId = int.Parse(jobIdText, CultureInfo.InvariantCulture),
            JobToken = jobToken,
            ImagesToTransfer = int.Parse(imagesText, CultureInfo.InvariantCulture)
        };
    }

    public async Task CancelScanJobAsync(string scanServiceAddress, ScanJob scanJob)
    {
        var wscn = SoapEnvelope.Wscn;
        var body = new XElement(
            wscn + "CancelJobRequest",
            new XElement(wscn + "JobId", scanJob.JobId.ToString(CultureInfo.InvariantCulture))
        );

        var request = SoapEnvelope.CreateRequest(
            Xd.ScanService.Actions.CancelJob,
            to: scanServiceAddress,
            bodyContent: body,
            extraNamespaces: [("wscn", wscn)]
        );

        await soapHttpClient.SendAsync(scanServiceAddress, request, Timeout, allowEmptyResponse: true);
    }

    // Returns path to a temp file with the image; caller owns and must delete it
    public async Task<string> RetrieveImage(string scanServiceAddress, ScanJob scanJob)
    {
        var wscn = SoapEnvelope.Wscn;
        var body = new XElement(
            wscn + "RetrieveImageRequest",
            new XElement(wscn + "JobId", scanJob.JobId.ToString(CultureInfo.InvariantCulture)),
            new XElement(wscn + "JobToken", scanJob.JobToken)
        );

        var request = SoapEnvelope.CreateRequest(
            Xd.ScanService.Actions.RetrieveImage,
            to: scanServiceAddress,
            bodyContent: body,
            extraNamespaces: [("wscn", wscn)]
        );

        var response = await soapHttpClient.SendAsync(scanServiceAddress, request, Timeout);
        var retrieveResponse = SoapEnvelope.GetBody(response.Envelope).Element(wscn + "RetrieveImageResponse")
                               ?? throw new InvalidOperationException("Missing RetrieveImageResponse element");

        var scanDataElement = retrieveResponse.Element(wscn + "ScanData");
        var imageData = scanDataElement != null
            ? MtomMessageParser.ExtractBinaryData(scanDataElement, response.Attachments)
            : null;

        if (imageData is not { Length: > 0 })
        {
            throw new InvalidOperationException("Scanner returned no image data");
        }

        var path = Path.Combine(Path.GetTempPath(), $"scan-wsd-image-{Guid.NewGuid()}");

        await File.WriteAllBytesAsync(path, imageData);

        return path;
    }

    public async Task GetActiveJobsAsync(string scanServiceAddress)
    {
        var wscn = SoapEnvelope.Wscn;
        var request = SoapEnvelope.CreateRequest(
            Xd.ScanService.Actions.GetActiveJobs,
            to: scanServiceAddress,
            bodyContent: new XElement(wscn + "GetActiveJobsRequest"),
            extraNamespaces: [("wscn", wscn)]
        );

        await soapHttpClient.SendAsync(scanServiceAddress, request, Timeout);
    }

    public async Task GetJobHistoryAsync(string scanServiceAddress)
    {
        var wscn = SoapEnvelope.Wscn;
        var request = SoapEnvelope.CreateRequest(
            Xd.ScanService.Actions.GetJobHistory,
            to: scanServiceAddress,
            bodyContent: new XElement(wscn + "GetJobHistoryRequest"),
            extraNamespaces: [("wscn", wscn)]
        );

        await soapHttpClient.SendAsync(scanServiceAddress, request, Timeout);
    }
}
