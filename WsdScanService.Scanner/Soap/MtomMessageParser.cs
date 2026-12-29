using System.Net.Http.Headers;
using System.Text;
using System.Xml.Linq;

namespace WsdScanService.Scanner.Soap;

internal sealed record SoapMessageResponse(
    XDocument Envelope,
    IReadOnlyDictionary<string, byte[]> Attachments
);

internal static class MtomMessageParser
{
    private static readonly IReadOnlyDictionary<string, byte[]> EmptyAttachments =
        new Dictionary<string, byte[]>(StringComparer.Ordinal);

    public static SoapMessageResponse Parse(byte[] content, string? contentType)
    {
        if (content.Length == 0)
        {
            throw new InvalidOperationException("Empty SOAP response");
        }

        if (!string.IsNullOrWhiteSpace(contentType)
            && MediaTypeHeaderValue.TryParse(contentType, out var mediaType)
            && mediaType.MediaType?.StartsWith("multipart/", StringComparison.OrdinalIgnoreCase) == true)
        {
            return ParseMultipart(content, mediaType);
        }

        return new SoapMessageResponse(LoadXml(content), EmptyAttachments);
    }

    public static byte[]? ExtractBinaryData(XElement container, IReadOnlyDictionary<string, byte[]> attachments)
    {
        var include = container.Descendants(SoapEnvelope.Xop + "Include").FirstOrDefault();
        if (include != null)
        {
            var href = include.Attribute("href")?.Value;
            if (string.IsNullOrWhiteSpace(href))
            {
                throw new InvalidOperationException("xop:Include element is missing an href attribute");
            }

            var contentId = href.StartsWith("cid:", StringComparison.OrdinalIgnoreCase)
                ? Uri.UnescapeDataString(href[4..])
                : Uri.UnescapeDataString(href);

            contentId = TrimAngleBrackets(contentId);

            if (attachments.TryGetValue(contentId, out var partBytes))
            {
                return partBytes;
            }

            throw new InvalidOperationException($"MTOM attachment not found for Content-ID '{contentId}'");
        }

        var inlineText = container.Value.Trim();
        return inlineText.Length > 0 ? Convert.FromBase64String(inlineText) : null;
    }

    private static SoapMessageResponse ParseMultipart(byte[] content, MediaTypeHeaderValue mediaType)
    {
        var boundary = GetParameter(mediaType, "boundary");
        if (string.IsNullOrEmpty(boundary))
        {
            throw new InvalidOperationException("Multipart SOAP response is missing a boundary parameter");
        }

        var startId = GetParameter(mediaType, "start");
        if (!string.IsNullOrEmpty(startId))
        {
            startId = TrimAngleBrackets(startId);
        }

        var parts = SplitMultipart(content, boundary);
        if (parts.Count == 0)
        {
            throw new InvalidOperationException("Multipart SOAP response contains no parts");
        }

        MimePart? rootPart = null;
        var attachments = new Dictionary<string, byte[]>(StringComparer.Ordinal);

        foreach (var part in parts)
        {
            var isRoot = (!string.IsNullOrEmpty(startId) && string.Equals(part.ContentId, startId, StringComparison.Ordinal))
                         || (rootPart == null && string.IsNullOrEmpty(startId) && IsXmlPart(part.ContentType));

            if (isRoot && rootPart == null)
            {
                rootPart = part;
            }
            else if (!string.IsNullOrEmpty(part.ContentId))
            {
                attachments[part.ContentId] = part.Body;
            }
        }

        rootPart ??= parts[0];

        return new SoapMessageResponse(LoadXml(rootPart.Body), attachments);
    }

    private static List<MimePart> SplitMultipart(byte[] data, string boundary)
    {
        var delimiter = Encoding.ASCII.GetBytes("--" + boundary);
        var positions = FindAllOccurrences(data, delimiter);
        var parts = new List<MimePart>();

        for (var i = 0; i < positions.Count - 1; i++)
        {
            var partStart = positions[i] + delimiter.Length;

            // Closing boundary "--boundary--"
            if (partStart + 1 < data.Length && data[partStart] == (byte)'-' && data[partStart + 1] == (byte)'-')
            {
                break;
            }

            // Skip line ending immediately following the opening boundary
            if (partStart + 1 < data.Length && data[partStart] == (byte)'\r' && data[partStart + 1] == (byte)'\n')
            {
                partStart += 2;
            }
            else if (partStart < data.Length && data[partStart] == (byte)'\n')
            {
                partStart += 1;
            }

            // Strip the single line ending that precedes the next boundary
            var partEnd = positions[i + 1];
            if (partEnd >= partStart + 2 && data[partEnd - 2] == (byte)'\r' && data[partEnd - 1] == (byte)'\n')
            {
                partEnd -= 2;
            }
            else if (partEnd >= partStart + 1 && data[partEnd - 1] == (byte)'\n')
            {
                partEnd -= 1;
            }

            if (partEnd <= partStart)
            {
                continue;
            }

            var partSlice = data.AsSpan(partStart, partEnd - partStart);
            parts.Add(ParseMimePart(partSlice));
        }

        return parts;
    }

    private static MimePart ParseMimePart(ReadOnlySpan<byte> partBytes)
    {
        var (headerEnd, bodyStart) = FindHeaderBodySplit(partBytes);
        if (headerEnd < 0)
        {
            throw new InvalidOperationException("Malformed MIME part: missing header separator");
        }

        var headerText = Encoding.ASCII.GetString(partBytes[..headerEnd]);
        string? contentType = null;
        string? contentId = null;
        string? transferEncoding = null;

        foreach (var rawLine in headerText.Split('\n'))
        {
            var line = rawLine.TrimEnd('\r');
            var colon = line.IndexOf(':');
            if (colon <= 0)
            {
                continue;
            }

            var name = line[..colon].Trim();
            var value = line[(colon + 1)..].Trim();

            if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
            {
                contentType = value;
            }
            else if (name.Equals("Content-ID", StringComparison.OrdinalIgnoreCase))
            {
                contentId = TrimAngleBrackets(value);
            }
            else if (name.Equals("Content-Transfer-Encoding", StringComparison.OrdinalIgnoreCase))
            {
                transferEncoding = value;
            }
        }

        var bodySlice = partBytes[bodyStart..];
        var body = string.Equals(transferEncoding, "base64", StringComparison.OrdinalIgnoreCase)
            ? Convert.FromBase64String(Encoding.ASCII.GetString(bodySlice).Trim())
            : bodySlice.ToArray();

        return new MimePart(contentId, contentType, body);
    }

    private static (int HeaderEnd, int BodyStart) FindHeaderBodySplit(ReadOnlySpan<byte> data)
    {
        var crlfSplit = data.IndexOf("\r\n\r\n"u8);
        var lfSplit = data.IndexOf("\n\n"u8);

        if (crlfSplit >= 0 && (lfSplit < 0 || crlfSplit < lfSplit))
        {
            return (crlfSplit, crlfSplit + 4);
        }

        if (lfSplit >= 0)
        {
            return (lfSplit, lfSplit + 2);
        }

        return (-1, -1);
    }

    private static List<int> FindAllOccurrences(byte[] data, byte[] pattern)
    {
        var results = new List<int>();
        var span = data.AsSpan();
        var offset = 0;

        while (offset <= span.Length - pattern.Length)
        {
            var idx = span[offset..].IndexOf(pattern);
            if (idx < 0)
            {
                break;
            }

            results.Add(offset + idx);
            offset += idx + pattern.Length;
        }

        return results;
    }

    private static string? GetParameter(MediaTypeHeaderValue mediaType, string name)
    {
        var param = mediaType.Parameters.FirstOrDefault(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (param?.Value == null)
        {
            return null;
        }

        var value = param.Value.Trim();
        return value.Length >= 2 && value[0] == '"' && value[^1] == '"' ? value[1..^1] : value;
    }

    private static bool IsXmlPart(string? contentType) =>
        contentType != null
        && (contentType.Contains("xop+xml", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("soap+xml", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("text/xml", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("application/xml", StringComparison.OrdinalIgnoreCase));

    private static string TrimAngleBrackets(string value)
    {
        value = value.Trim();
        return value.Length >= 2 && value[0] == '<' && value[^1] == '>' ? value[1..^1] : value;
    }

    private static XDocument LoadXml(byte[] xmlBytes)
    {
        using var ms = new MemoryStream(xmlBytes, writable: false);
        return XDocument.Load(ms);
    }

    private sealed record MimePart(string? ContentId, string? ContentType, byte[] Body);
}
