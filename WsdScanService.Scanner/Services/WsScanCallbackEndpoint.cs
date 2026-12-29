using System.Text;
using System.Xml;
using System.Xml.Linq;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using WsdScanService.Contracts.Scanner;
using WsdScanService.Scanner.Contracts;
using WsdScanService.Scanner.Soap;

namespace WsdScanService.Scanner.Services;

internal sealed class WsScanCallbackEndpoint
{
    public static async Task<IResult> HandleAsync(
        HttpContext httpContext,
        IScanJobManager scanJobManager,
        ILogger<WsScanCallbackEndpoint> logger
    )
    {
        using var ms = new MemoryStream();
        await httpContext.Request.Body.CopyToAsync(ms, httpContext.RequestAborted);
        var payload = ms.ToArray();

        if (payload.Length == 0)
        {
            return Results.BadRequest("Empty SOAP request body");
        }

        if (logger.IsEnabled(LogLevel.Trace))
        {
            logger.LogTrace("Incoming SOAP callback:\n{Xml}", Encoding.UTF8.GetString(payload));
        }

        XDocument doc;
        try
        {
            ms.Position = 0;
            doc = XDocument.Load(ms);
        }
        catch (XmlException ex)
        {
            logger.LogWarning(ex, "Invalid XML in SOAP callback");
            return Results.BadRequest("Malformed SOAP XML");
        }

        var action = SoapEnvelope.GetHeaderAction(doc);
        if (string.IsNullOrEmpty(action))
        {
            logger.LogWarning("SOAP callback is missing wsa:Action header");
            return Results.BadRequest("Missing wsa:Action header");
        }

        if (action == Xd.ScanService.CallbackActions.ScanAvailableEvent)
        {
            return HandleScanAvailableEvent(httpContext, doc, scanJobManager, logger);
        }

        if (Xd.ScanService.CallbackActions.OneWay.Contains(action))
        {
            logger.LogDebug("Acknowledged one-way callback event: {Action}", action);
            return Results.Accepted();
        }

        logger.LogWarning("Unsupported SOAP callback action: {Action}", action);
        return Results.BadRequest($"Unsupported action: {action}");
    }

    private static IResult HandleScanAvailableEvent(
        HttpContext httpContext,
        XDocument doc,
        IScanJobManager scanJobManager,
        ILogger logger
    )
    {
        var remoteIp = httpContext.Connection.RemoteIpAddress;
        if (remoteIp == null)
        {
            logger.LogWarning("Remote IP address not available for ScanAvailableEvent");
            return Results.BadRequest("Remote endpoint not found");
        }

        var remoteAddress = (remoteIp.IsIPv4MappedToIPv6 ? remoteIp.MapToIPv4() : remoteIp).ToString();
        var body = SoapEnvelope.GetBody(doc);
        var scanEvent = body.Element(SoapEnvelope.Wscn + "ScanAvailableEvent");

        var clientContext = scanEvent?.Element(SoapEnvelope.Wscn + "ClientContext")?.Value.Trim();
        var scanIdentifier = scanEvent?.Element(SoapEnvelope.Wscn + "ScanIdentifier")?.Value.Trim();
        var inputSource = scanEvent?.Element(SoapEnvelope.Wscn + "InputSource")?.Value.Trim();

        if (string.IsNullOrEmpty(clientContext) || string.IsNullOrEmpty(scanIdentifier))
        {
            logger.LogWarning("ScanAvailableEvent is missing ClientContext or ScanIdentifier");
            return Results.BadRequest("Missing ClientContext or ScanIdentifier");
        }

        scanJobManager.StartNewJob(remoteAddress, clientContext, scanIdentifier, inputSource);

        var responseEnvelope = SoapEnvelope.CreateResponse(relatesTo: SoapEnvelope.GetHeaderMessageId(doc));
        var responseBytes = SoapEnvelope.Serialize(responseEnvelope);

        return Results.Bytes(responseBytes, $"{Xd.Soap12.MediaType}; charset=utf-8");
    }
}
