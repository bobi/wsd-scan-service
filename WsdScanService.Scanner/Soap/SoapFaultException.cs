namespace WsdScanService.Scanner.Soap;

public sealed class SoapFaultException : Exception
{
    public string? Code { get; }
    public string? Subcode { get; }
    public string? Reason { get; }

    public SoapFaultException(string? code, string? subcode, string? reason)
        : base(BuildMessage(code, subcode, reason))
    {
        Code = code;
        Subcode = subcode;
        Reason = reason;
    }

    private static string BuildMessage(string? code, string? subcode, string? reason)
    {
        var codePart = string.IsNullOrEmpty(subcode) ? code : $"{code}/{subcode}";
        return string.IsNullOrEmpty(reason)
            ? $"SOAP Fault ({codePart ?? "Unknown"})"
            : $"SOAP Fault ({codePart ?? "Unknown"}): {reason}";
    }
}
