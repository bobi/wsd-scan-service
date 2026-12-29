using System.Text;
using System.Xml;
using System.Xml.Linq;
using WsdScanService.Scanner.Contracts;

namespace WsdScanService.Scanner.Soap;

internal static class SoapEnvelope
{
    public static readonly XNamespace S = Xd.Soap12.Namespace;
    public static readonly XNamespace Wsa = Xd.Addressing200408.Namespace;
    public static readonly XNamespace Wse = Xd.Eventing.Namespace;
    public static readonly XNamespace Mex = Xd.MetadataExchange.Namespace;
    public static readonly XNamespace Devprof = Xd.DeviceProfile.Namespace;
    public static readonly XNamespace Wscn = Xd.ScanService.Namespace;
    public static readonly XNamespace Xop = Xd.Xop.Namespace;

    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    public static XDocument CreateRequest(
        string action,
        string to,
        XElement? bodyContent = null,
        IEnumerable<XElement>? extraHeaders = null,
        IEnumerable<(string Prefix, XNamespace Ns)>? extraNamespaces = null
    )
    {
        var header = new XElement(
            S + "Header",
            new XElement(Wsa + "Action", new XAttribute(S + "mustUnderstand", "1"), action),
            new XElement(Wsa + "MessageID", $"urn:uuid:{Guid.NewGuid()}"),
            new XElement(
                Wsa + "ReplyTo",
                new XElement(Wsa + "Address", Xd.Addressing200408.Anonymous)
            ),
            new XElement(Wsa + "To", new XAttribute(S + "mustUnderstand", "1"), to)
        );

        if (extraHeaders != null)
        {
            foreach (var extraHeader in extraHeaders)
            {
                header.Add(extraHeader);
            }
        }

        var body = bodyContent != null ? new XElement(S + "Body", bodyContent) : new XElement(S + "Body");

        var envelope = new XElement(
            S + "Envelope",
            new XAttribute(XNamespace.Xmlns + "s", S.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "a", Wsa.NamespaceName)
        );

        if (extraNamespaces != null)
        {
            foreach (var (prefix, ns) in extraNamespaces)
            {
                envelope.Add(new XAttribute(XNamespace.Xmlns + prefix, ns.NamespaceName));
            }
        }

        envelope.Add(header, body);

        return new XDocument(new XDeclaration("1.0", "utf-8", null), envelope);
    }

    public static XDocument CreateResponse(string? action = null, string? relatesTo = null, XElement? bodyContent = null)
    {
        var header = new XElement(S + "Header");

        if (!string.IsNullOrEmpty(action))
        {
            header.Add(new XElement(Wsa + "Action", new XAttribute(S + "mustUnderstand", "1"), action));
        }

        if (!string.IsNullOrEmpty(relatesTo))
        {
            header.Add(new XElement(Wsa + "RelatesTo", relatesTo));
        }

        var body = bodyContent != null ? new XElement(S + "Body", bodyContent) : new XElement(S + "Body");

        var envelope = new XElement(
            S + "Envelope",
            new XAttribute(XNamespace.Xmlns + "s", S.NamespaceName),
            new XAttribute(XNamespace.Xmlns + "a", Wsa.NamespaceName),
            header,
            body
        );

        return new XDocument(new XDeclaration("1.0", "utf-8", null), envelope);
    }

    public static byte[] Serialize(XDocument doc)
    {
        using var ms = new MemoryStream();
        using (var writer = XmlWriter.Create(ms, new XmlWriterSettings { Encoding = Utf8NoBom, Indent = false }))
        {
            doc.Save(writer);
        }

        return ms.ToArray();
    }

    public static string? GetHeaderAction(XDocument doc) =>
        doc.Root?.Element(S + "Header")?.Element(Wsa + "Action")?.Value.Trim();

    public static string? GetHeaderMessageId(XDocument doc) =>
        doc.Root?.Element(S + "Header")?.Element(Wsa + "MessageID")?.Value.Trim();

    public static XElement GetBody(XDocument doc) =>
        doc.Root?.Element(S + "Body")
        ?? throw new InvalidOperationException("SOAP response does not contain a Body element");

    public static void ThrowIfFault(XDocument doc)
    {
        var fault = doc.Root?.Element(S + "Body")?.Element(S + "Fault");
        if (fault == null)
        {
            return;
        }

        var code = fault.Element(S + "Code")?.Element(S + "Value")?.Value.Trim();
        var subcode = fault.Element(S + "Code")?.Element(S + "Subcode")?.Element(S + "Value")?.Value.Trim();
        var reason = fault.Element(S + "Reason")?.Element(S + "Text")?.Value.Trim();

        throw new SoapFaultException(code, subcode, reason);
    }
}
