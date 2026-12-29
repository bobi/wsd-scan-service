using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Xml.Linq;
using Microsoft.Extensions.Logging.Abstractions;
using WsdScanService.Scanner.Contracts;
using WsdScanService.Scanner.Soap;

namespace WsdScanService.Tests.Scanner;

public class SoapAndMtomTests
{
    [Fact]
    public void SoapEnvelope_CreateRequest_ProducesValidSoap12WithWsAddressingHeaders()
    {
        var doc = SoapEnvelope.CreateRequest(
            Xd.Transfer.Actions.Get,
            to: "urn:uuid:device-1"
        );

        Assert.Equal(Xd.Transfer.Actions.Get, SoapEnvelope.GetHeaderAction(doc));
        Assert.StartsWith("urn:uuid:", SoapEnvelope.GetHeaderMessageId(doc));
        Assert.NotNull(SoapEnvelope.GetBody(doc));
    }

    [Fact]
    public void SoapEnvelope_ThrowIfFault_ExtractsCodeSubcodeAndReason()
    {
        var faultDoc = XDocument.Parse("""
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
              <s:Body>
                <s:Fault>
                  <s:Code>
                    <s:Value>s:Sender</s:Value>
                    <s:Subcode><s:Value>wscn:ClientErrorNoImagesAvailable</s:Value></s:Subcode>
                  </s:Code>
                  <s:Reason>
                    <s:Text xml:lang="en">No paper in ADF</s:Text>
                  </s:Reason>
                </s:Fault>
              </s:Body>
            </s:Envelope>
            """);

        var ex = Assert.Throws<SoapFaultException>(() => SoapEnvelope.ThrowIfFault(faultDoc));

        Assert.Equal("s:Sender", ex.Code);
        Assert.Equal("wscn:ClientErrorNoImagesAvailable", ex.Subcode);
        Assert.Equal("No paper in ADF", ex.Reason);
        Assert.Contains("No paper in ADF", ex.Message);
    }

    [Fact]
    public void MtomMessageParser_ParsesMultipartRelatedWithBinaryAttachment()
    {
        var jpegBytes = new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x0D, 0x0A, 0xFF, 0xD9 };
        var boundary = "MIME_boundary_123";
        var soapPartXml = """
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan"
                          xmlns:xop="http://www.w3.org/2004/08/xop/include">
              <env:Body>
                <wscn:RetrieveImageResponse>
                  <wscn:ScanData>
                    <xop:Include href="cid:img%40scanner.local" />
                  </wscn:ScanData>
                </wscn:RetrieveImageResponse>
              </env:Body>
            </env:Envelope>
            """;

        using var ms = new MemoryStream();
        ms.Write(Encoding.ASCII.GetBytes($"--{boundary}\r\n"));
        ms.Write(Encoding.ASCII.GetBytes("Content-Type: application/xop+xml; charset=utf-8; type=\"application/soap+xml\"\r\n"));
        ms.Write(Encoding.ASCII.GetBytes("Content-ID: <root@scanner.local>\r\n\r\n"));
        ms.Write(Encoding.UTF8.GetBytes(soapPartXml));
        ms.Write(Encoding.ASCII.GetBytes($"\r\n--{boundary}\r\n"));
        ms.Write(Encoding.ASCII.GetBytes("Content-Type: image/jpeg\r\n"));
        ms.Write(Encoding.ASCII.GetBytes("Content-Transfer-Encoding: binary\r\n"));
        ms.Write(Encoding.ASCII.GetBytes("Content-ID: <img@scanner.local>\r\n\r\n"));
        ms.Write(jpegBytes);
        ms.Write(Encoding.ASCII.GetBytes($"\r\n--{boundary}--\r\n"));

        var contentType =
            $"multipart/related; boundary=\"{boundary}\"; type=\"application/xop+xml\"; start=\"<root@scanner.local>\"";

        var parsed = MtomMessageParser.Parse(ms.ToArray(), contentType);
        var scanData = SoapEnvelope.GetBody(parsed.Envelope)
            .Element(SoapEnvelope.Wscn + "RetrieveImageResponse")!
            .Element(SoapEnvelope.Wscn + "ScanData")!;

        var extracted = MtomMessageParser.ExtractBinaryData(scanData, parsed.Attachments);

        Assert.Equal(jpegBytes, extracted);
    }

    [Fact]
    public void MtomMessageParser_FallsBackToInlineBase64()
    {
        var expected = new byte[] { 1, 2, 3, 4, 5 };
        var xml = $"""
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
                          xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
              <env:Body>
                <wscn:RetrieveImageResponse>
                  <wscn:ScanData>{Convert.ToBase64String(expected)}</wscn:ScanData>
                </wscn:RetrieveImageResponse>
              </env:Body>
            </env:Envelope>
            """;

        var parsed = MtomMessageParser.Parse(Encoding.UTF8.GetBytes(xml), "application/soap+xml; charset=utf-8");
        var scanData = SoapEnvelope.GetBody(parsed.Envelope)
            .Element(SoapEnvelope.Wscn + "RetrieveImageResponse")!
            .Element(SoapEnvelope.Wscn + "ScanData")!;

        var extracted = MtomMessageParser.ExtractBinaryData(scanData, parsed.Attachments);

        Assert.Equal(expected, extracted);
    }

    [Fact]
    public async Task SoapHttpClient_ThrowsSoapFaultExceptionOnHttp500WithSoapFault()
    {
        const string faultXml = """
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
              <s:Body>
                <s:Fault>
                  <s:Code><s:Value>s:Receiver</s:Value></s:Code>
                  <s:Reason><s:Text>Scanner busy</s:Text></s:Reason>
                </s:Fault>
              </s:Body>
            </s:Envelope>
            """;

        var handler = new StubHttpMessageHandler((_, _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.InternalServerError)
            {
                Content = new StringContent(faultXml, Encoding.UTF8, Xd.Soap12.MediaType)
            }
        ));

        using var httpClient = new HttpClient(handler);
        var client = new SoapHttpClient(httpClient, NullLogger<SoapHttpClient>.Instance);

        var ex = await Assert.ThrowsAsync<SoapFaultException>(() =>
            client.SendAsync("http://scanner.local/wsd/scan", SoapEnvelope.CreateRequest("urn:test", "http://scanner.local/wsd/scan"))
        );

        Assert.Equal("Scanner busy", ex.Reason);
    }

    [Fact]
    public async Task SoapHttpClient_AllowsEmptyResponseWhenConfigured()
    {
        var handler = new StubHttpMessageHandler((_, _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.Accepted) { Content = new ByteArrayContent([]) }
        ));

        using var httpClient = new HttpClient(handler);
        var client = new SoapHttpClient(httpClient, NullLogger<SoapHttpClient>.Instance);

        var response = await client.SendAsync(
            "http://scanner.local/wsd/scan",
            SoapEnvelope.CreateRequest("urn:unsub", "http://scanner.local/wsd/scan"),
            allowEmptyResponse: true
        );

        Assert.NotNull(response.Envelope.Root);
    }

    [Fact]
    public async Task SoapHttpClient_ThrowsHttpRequestExceptionOnNonXmlHttpError()
    {
        var handler = new StubHttpMessageHandler((_, _) =>
        {
            var msg = new HttpResponseMessage(HttpStatusCode.BadGateway)
            {
                Content = new StringContent("<html>502 Bad Gateway</html>", Encoding.UTF8, "text/html")
            };
            msg.Content.Headers.ContentType = new MediaTypeHeaderValue("text/html");
            return Task.FromResult(msg);
        });

        using var httpClient = new HttpClient(handler);
        var client = new SoapHttpClient(httpClient, NullLogger<SoapHttpClient>.Instance);

        await Assert.ThrowsAsync<HttpRequestException>(() =>
            client.SendAsync("http://scanner.local/wsd/scan", SoapEnvelope.CreateRequest("urn:test", "http://scanner.local/wsd/scan"))
        );
    }
}
