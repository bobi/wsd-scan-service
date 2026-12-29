using System.Collections.Immutable;
using System.Xml;
using System.Xml.Linq;
using Microsoft.Extensions.Options;
using WsdScanService.Common.Configuration;
using WsdScanService.Contracts.Scanner.Entities;
using WsdScanService.Scanner.Contracts;
using WsdScanService.Scanner.Soap;

namespace WsdScanService.Scanner.Services;

internal class WsEventingClientService(
    SoapHttpClient soapHttpClient,
    IOptions<ScanServiceConfiguration> hostConfiguration)
{
    private readonly Dictionary<SubscriptionEventType, string> _eventTypeToActionMap = new()
    {
        { SubscriptionEventType.ScanAvailableEvent, Xd.ScanService.CallbackActions.ScanAvailableEvent },
        { SubscriptionEventType.ScannerElementsChangeEvent, Xd.ScanService.CallbackActions.ScannerElementsChangeEvent },
        { SubscriptionEventType.ScannerStatusSummaryEvent, Xd.ScanService.CallbackActions.ScannerStatusSummaryEvent },
        {
            SubscriptionEventType.ScannerStatusConditionEvent,
            Xd.ScanService.CallbackActions.ScannerStatusConditionEvent
        },
        {
            SubscriptionEventType.ScannerStatusConditionClear,
            Xd.ScanService.CallbackActions.ScannerStatusConditionClear
        },
        { SubscriptionEventType.JobStatusEvent, Xd.ScanService.CallbackActions.JobStatusEvent },
        { SubscriptionEventType.JobEndStateEvent, Xd.ScanService.CallbackActions.JobEndStateEvent }
    };

    public async Task<Subscription> SubscribeAsync(
        string scanServiceAddress,
        SubscriptionEventType eventType,
        IEnumerable<ScanDestination> scanDestinations
    )
    {
        var request = CreateSubscribeEnvelope(
            scanServiceAddress,
            _eventTypeToActionMap[eventType],
            scanDestinations
        );

        var response = await soapHttpClient.SendAsync(scanServiceAddress, request);
        var subscribeResponse = SoapEnvelope.GetBody(response.Envelope).Element(SoapEnvelope.Wse + "SubscribeResponse")
                                ?? throw new InvalidOperationException("Missing SubscribeResponse element");

        var identifier = subscribeResponse
                             .Element(SoapEnvelope.Wse + "SubscriptionManager")
                             ?.Element(SoapEnvelope.Wsa + "ReferenceParameters")
                             ?.Element(SoapEnvelope.Wse + "Identifier")
                             ?.Value.Trim()
                         ?? throw new InvalidOperationException("SubscribeResponse is missing SubscriptionManager Identifier");

        var expiresText = subscribeResponse.Element(SoapEnvelope.Wse + "Expires")?.Value.Trim();
        var expires = !string.IsNullOrEmpty(expiresText)
            ? DateTime.UtcNow + XmlConvert.ToTimeSpan(expiresText)
            : DateTime.MaxValue;

        var tokens = subscribeResponse
                         .Element(SoapEnvelope.Wscn + "DestinationResponses")
                         ?.Elements(SoapEnvelope.Wscn + "DestinationResponse")
                         .Select(el => (
                             Context: el.Element(SoapEnvelope.Wscn + "ClientContext")?.Value.Trim(),
                             Token: el.Element(SoapEnvelope.Wscn + "DestinationToken")?.Value.Trim()
                         ))
                         .Where(e => !string.IsNullOrEmpty(e.Context) && !string.IsNullOrEmpty(e.Token))
                         .ToImmutableDictionary(e => e.Context!, e => e.Token!)
                     ?? ImmutableDictionary<string, string>.Empty;

        return new Subscription
        {
            Identifier = identifier,
            Expires = expires,
            DestinationTokens = tokens
        };
    }

    public async Task<DateTime> RenewSubscriptionAsync(string scanServiceAddress, string subscriptionIdentifier)
    {
        var expires = XmlConvert.ToString(TimeSpan.FromSeconds(hostConfiguration.Value.SubscriptionRenewInterval));
        var body = new XElement(
            SoapEnvelope.Wse + "Renew",
            new XElement(SoapEnvelope.Wse + "Expires", expires)
        );
        var identifierHeader = new XElement(
            SoapEnvelope.Wse + "Identifier",
            new XAttribute(SoapEnvelope.S + "mustUnderstand", "1"),
            subscriptionIdentifier
        );

        var request = SoapEnvelope.CreateRequest(
            Xd.Eventing.Actions.Renew,
            to: scanServiceAddress,
            bodyContent: body,
            extraHeaders: [identifierHeader],
            extraNamespaces: [("wse", SoapEnvelope.Wse)]
        );

        var response = await soapHttpClient.SendAsync(scanServiceAddress, request);
        var renewResponse = SoapEnvelope.GetBody(response.Envelope).Element(SoapEnvelope.Wse + "RenewResponse");
        var expiresText = renewResponse?.Element(SoapEnvelope.Wse + "Expires")?.Value.Trim();

        return !string.IsNullOrEmpty(expiresText)
            ? DateTime.UtcNow + XmlConvert.ToTimeSpan(expiresText)
            : DateTime.MaxValue;
    }

    public async Task UnsubscribeAsync(string scanServiceAddress, string subscriptionIdentifier)
    {
        var identifierHeader = new XElement(
            SoapEnvelope.Wse + "Identifier",
            new XAttribute(SoapEnvelope.S + "mustUnderstand", "1"),
            subscriptionIdentifier
        );

        var request = SoapEnvelope.CreateRequest(
            Xd.Eventing.Actions.Unsubscribe,
            to: scanServiceAddress,
            bodyContent: new XElement(SoapEnvelope.Wse + "Unsubscribe"),
            extraHeaders: [identifierHeader],
            extraNamespaces: [("wse", SoapEnvelope.Wse)]
        );

        await soapHttpClient.SendAsync(scanServiceAddress, request, allowEmptyResponse: true);
    }

    internal XDocument CreateSubscribeEnvelope(
        string scanServiceAddress,
        string subscriptionEventAction,
        IEnumerable<ScanDestination> destinations
    )
    {
        var hostIp = hostConfiguration.Value.Ip;
        var listenPort = hostConfiguration.Value.Port;
        var soapEndpointPath = hostConfiguration.Value.ScanEndpoint;

        var endpoint = $"http://{hostIp}:{listenPort}{soapEndpointPath}";
        var subscriptionClientId = $"urn:uuid:{Guid.NewGuid()}";
        var expires = XmlConvert.ToString(TimeSpan.FromSeconds(hostConfiguration.Value.SubscriptionRenewInterval));

        var scanDestinations = new XElement(
            SoapEnvelope.Wscn + "ScanDestinations",
            destinations.Select(d => new XElement(
                SoapEnvelope.Wscn + "ScanDestination",
                new XElement(SoapEnvelope.Wscn + "ClientDisplayName", d.DisplayName),
                new XElement(SoapEnvelope.Wscn + "ClientContext", d.Id)
            ))
        );

        var body = new XElement(
            SoapEnvelope.Wse + "Subscribe",
            new XElement(
                SoapEnvelope.Wse + "EndTo",
                new XElement(SoapEnvelope.Wsa + "Address", endpoint),
                new XElement(
                    SoapEnvelope.Wsa + "ReferenceParameters",
                    new XElement(SoapEnvelope.Wse + "Identifier", subscriptionClientId)
                )
            ),
            new XElement(
                SoapEnvelope.Wse + "Delivery",
                new XAttribute("Mode", Xd.Eventing.DeliveryModesPush),
                new XElement(
                    SoapEnvelope.Wse + "NotifyTo",
                    new XElement(SoapEnvelope.Wsa + "Address", endpoint),
                    new XElement(
                        SoapEnvelope.Wsa + "ReferenceParameters",
                        new XElement(SoapEnvelope.Wse + "Identifier", subscriptionClientId)
                    )
                )
            ),
            new XElement(SoapEnvelope.Wse + "Expires", expires),
            new XElement(
                SoapEnvelope.Wse + "Filter",
                new XAttribute("Dialect", Xd.DeviceProfile.DialectAction),
                subscriptionEventAction
            ),
            scanDestinations
        );

        return SoapEnvelope.CreateRequest(
            Xd.Eventing.Actions.Subscribe,
            to: scanServiceAddress,
            bodyContent: body,
            extraNamespaces: [("wse", SoapEnvelope.Wse), ("wscn", SoapEnvelope.Wscn)]
        );
    }
}
