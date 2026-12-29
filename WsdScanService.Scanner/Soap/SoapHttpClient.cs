using System.Net.Http.Headers;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Extensions.Logging;
using WsdScanService.Scanner.Contracts;

namespace WsdScanService.Scanner.Soap;

internal sealed class SoapHttpClient(
    HttpClient httpClient,
    ILogger<SoapHttpClient> logger,
    bool ownsClient = false
) : IDisposable
{
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(60);

    public void Dispose()
    {
        if (ownsClient)
        {
            httpClient.Dispose();
        }
    }

    public async Task<SoapMessageResponse> SendAsync(
        string address,
        XDocument requestEnvelope,
        TimeSpan? timeout = null,
        bool allowEmptyResponse = false,
        CancellationToken cancellationToken = default
    )
    {
        var requestBytes = SoapEnvelope.Serialize(requestEnvelope);

        if (logger.IsEnabled(LogLevel.Trace))
        {
            logger.LogTrace(
                "SOAP request to {Address}:\n{Xml}",
                address,
                Encoding.UTF8.GetString(requestBytes)
            );
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, address)
        {
            Content = new ByteArrayContent(requestBytes)
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue(Xd.Soap12.MediaType) { CharSet = "utf-8" };

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout ?? DefaultTimeout);

        using var response = await httpClient.SendAsync(
            request,
            HttpCompletionOption.ResponseContentRead,
            timeoutCts.Token
        );

        var responseBytes = await response.Content.ReadAsByteArrayAsync(timeoutCts.Token);
        var responseContentType = response.Content.Headers.ContentType?.ToString();

        if (responseBytes.Length == 0)
        {
            response.EnsureSuccessStatusCode();

            if (allowEmptyResponse)
            {
                return new SoapMessageResponse(
                    SoapEnvelope.CreateResponse(),
                    new Dictionary<string, byte[]>(StringComparer.Ordinal)
                );
            }

            throw new InvalidOperationException($"Empty HTTP {(int)response.StatusCode} response from {address}");
        }

        SoapMessageResponse parsed;
        try
        {
            parsed = MtomMessageParser.Parse(responseBytes, responseContentType);
        }
        catch (Exception ex) when (!response.IsSuccessStatusCode && ex is XmlException or InvalidOperationException)
        {
            response.EnsureSuccessStatusCode();
            throw;
        }

        if (logger.IsEnabled(LogLevel.Trace))
        {
            logger.LogTrace(
                "SOAP response from {Address} (HTTP {StatusCode}, {AttachmentCount} attachment(s)):\n{Xml}",
                address,
                (int)response.StatusCode,
                parsed.Attachments.Count,
                parsed.Envelope.ToString()
            );
        }

        SoapEnvelope.ThrowIfFault(parsed.Envelope);
        response.EnsureSuccessStatusCode();

        return parsed;
    }
}
