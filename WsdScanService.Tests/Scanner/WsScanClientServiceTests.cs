using System.Net;
using System.Net.Http.Headers;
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

public class WsScanClientServiceTests
{
    private static IOptions<ScanServiceConfiguration> CreateOptions() =>
        Options.Create(
            new ScanServiceConfiguration
            {
                Ip = "127.0.0.1",
                OutputDir = Path.GetTempPath(),
                ScanEndpoint = "/wsd/scan",
                ScanProfiles = [],
                Wsd = new WsdConfiguration { TimeoutSeconds = 30 }
            }
        );

    [Fact]
    public async Task CreateScanJobAsync_BuildsXsdOrderedRequestAndParsesResponse()
    {
        const string responseXml = """
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
              <env:Body>
                <wscn:CreateScanJobResponse>
                  <wscn:JobId>123</wscn:JobId>
                  <wscn:JobToken>tok-abc</wscn:JobToken>
                  <wscn:DocumentFinalParameters>
                    <wscn:ImagesToTransfer>2</wscn:ImagesToTransfer>
                  </wscn:DocumentFinalParameters>
                </wscn:CreateScanJobResponse>
              </env:Body>
            </env:Envelope>
            """;

        XDocument? captured = null;
        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            captured = XDocument.Parse(await req.Content!.ReadAsStringAsync(ct));
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(responseXml, Encoding.UTF8, Xd.Soap12.MediaType)
            };
        });

        using var httpClient = new HttpClient(handler);
        var service = new WsScanClientService(
            new SoapHttpClient(httpClient, NullLogger<SoapHttpClient>.Instance),
            CreateOptions()
        );

        var job = await service.CreateScanJobAsync(
            "http://192.168.8.166:80/wsd/scan",
            "scan-id",
            "dest-tok",
            new ScanTicket(ScanTicket.DefaultScanTicket) { Resolution = 600 }
        );

        Assert.Equal(123, job.JobId);
        Assert.Equal("tok-abc", job.JobToken);
        Assert.Equal(2, job.ImagesToTransfer);

        Assert.NotNull(captured);
        Assert.Equal(Xd.ScanService.Actions.CreateScanJob, SoapEnvelope.GetHeaderAction(captured));
        var docParams = SoapEnvelope.GetBody(captured)
            .Element(SoapEnvelope.Wscn + "CreateScanJobRequest")!
            .Element(SoapEnvelope.Wscn + "ScanTicket")!
            .Element(SoapEnvelope.Wscn + "DocumentParameters")!;

        // Verify strict WSD XSD element sequence
        Assert.Equal(
            [
                "Format",
                "CompressionQualityFactor",
                "ImagesToTransfer",
                "InputSource",
                "ContentType",
                "InputSize",
                "MediaSides"
            ],
            docParams.Elements().Select(e => e.Name.LocalName).ToArray()
        );
    }

    [Fact]
    public async Task RetrieveImage_ExtractsMtomBinaryAttachmentToTempFile()
    {
        var jpegPayload = new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0x11, 0x22, 0xFF, 0xD9 };
        var boundary = "----WSD-MTOM-BOUNDARY";
        var soapXml = """
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan"
                          xmlns:xop="http://www.w3.org/2004/08/xop/include">
              <env:Body>
                <wscn:RetrieveImageResponse>
                  <wscn:ScanData><xop:Include href="cid:scan-image-1" /></wscn:ScanData>
                </wscn:RetrieveImageResponse>
              </env:Body>
            </env:Envelope>
            """;

        using var bodyStream = new MemoryStream();
        bodyStream.Write(Encoding.ASCII.GetBytes($"--{boundary}\r\nContent-Type: application/xop+xml\r\nContent-ID: <soap>\r\n\r\n"));
        bodyStream.Write(Encoding.UTF8.GetBytes(soapXml));
        bodyStream.Write(Encoding.ASCII.GetBytes($"\r\n--{boundary}\r\nContent-Type: image/jpeg\r\nContent-ID: <scan-image-1>\r\n\r\n"));
        bodyStream.Write(jpegPayload);
        bodyStream.Write(Encoding.ASCII.GetBytes($"\r\n--{boundary}--\r\n"));
        var rawResponse = bodyStream.ToArray();

        var handler = new StubHttpMessageHandler((_, _) =>
        {
            var resp = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(rawResponse)
            };
            resp.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(
                $"multipart/related; boundary=\"{boundary}\"; type=\"application/xop+xml\"; start=\"<soap>\""
            );
            return Task.FromResult(resp);
        });

        using var httpClient = new HttpClient(handler);
        var service = new WsScanClientService(
            new SoapHttpClient(httpClient, NullLogger<SoapHttpClient>.Instance),
            CreateOptions()
        );

        var path = await service.RetrieveImage(
            "http://192.168.8.166:80/wsd/scan",
            new ScanJob { JobId = 1, JobToken = "tok", ImagesToTransfer = 1 }
        );

        try
        {
            Assert.True(File.Exists(path));
            Assert.Equal(jpegPayload, await File.ReadAllBytesAsync(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task CancelScanJobAsync_SendsCancelJobRequest()
    {
        XDocument? captured = null;
        var handler = new StubHttpMessageHandler(async (req, ct) =>
        {
            captured = XDocument.Parse(await req.Content!.ReadAsStringAsync(ct));
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([]) };
        });

        using var httpClient = new HttpClient(handler);
        var service = new WsScanClientService(
            new SoapHttpClient(httpClient, NullLogger<SoapHttpClient>.Instance),
            CreateOptions()
        );

        await service.CancelScanJobAsync(
            "http://192.168.8.166:80/wsd/scan",
            new ScanJob { JobId = 77, JobToken = "tok", ImagesToTransfer = 1 }
        );

        Assert.NotNull(captured);
        Assert.Equal(Xd.ScanService.Actions.CancelJob, SoapEnvelope.GetHeaderAction(captured));
        Assert.Equal(
            "77",
            SoapEnvelope.GetBody(captured)
                .Element(SoapEnvelope.Wscn + "CancelJobRequest")!
                .Element(SoapEnvelope.Wscn + "JobId")!.Value
        );
    }
}
