using System.Collections.ObjectModel;
using System.Text;
using System.Xml;
using System.Xml.Serialization;
using WsdScanService.Common.Extensions;
using WsdScanService.Common.Utils;

namespace WsdScanService.Tests.Common;

public class XmlUtilsTests
{
    [Fact]
    public void ParseQName_ResolvesPrefixFromNamespaceManager()
    {
        var nsManager = new XmlNamespaceManager(new NameTable());
        nsManager.AddNamespace("wscn", "http://schemas.microsoft.com/windows/2006/08/wdp/scan");

        var qName = XmlUtils.ParseQName("wscn:ScanDeviceType", nsManager);

        Assert.NotNull(qName);
        Assert.Equal("ScanDeviceType", qName.Name);
        Assert.Equal("http://schemas.microsoft.com/windows/2006/08/wdp/scan", qName.Namespace);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("NoPrefix")]
    [InlineData("too:many:colons")]
    public void ParseQName_ReturnsNullForInvalidInput(string? input)
    {
        var nsManager = new XmlNamespaceManager(new NameTable());

        Assert.Null(XmlUtils.ParseQName(input, nsManager));
    }

    [Fact]
    public void ParseQName_UsesEmptyNamespaceWhenPrefixUnknown()
    {
        var nsManager = new XmlNamespaceManager(new NameTable());

        var qName = XmlUtils.ParseQName("unknown:Device", nsManager);

        Assert.NotNull(qName);
        Assert.Equal("Device", qName.Name);
        Assert.Equal(string.Empty, qName.Namespace);
    }

    [Fact]
    public void ParseTypes_StringSplitsWhitespaceAndSkipsInvalidEntries()
    {
        var nsManager = new XmlNamespaceManager(new NameTable());
        nsManager.AddNamespace("dp", "http://schemas.xmlsoap.org/ws/2006/02/devprof");
        nsManager.AddNamespace("wscn", "http://schemas.microsoft.com/windows/2006/08/wdp/scan");

        var result = XmlUtils.ParseTypes("dp:Device  invalid  wscn:ScanDeviceType", nsManager);

        Assert.NotNull(result);
        Assert.Equal(2, result.Length);
        Assert.Equal(new XmlQualifiedName("Device", "http://schemas.xmlsoap.org/ws/2006/02/devprof"), result[0]);
        Assert.Equal(
            new XmlQualifiedName("ScanDeviceType", "http://schemas.microsoft.com/windows/2006/08/wdp/scan"),
            result[1]
        );
    }

    [Fact]
    public void ParseTypes_CollectionResolvesEntries()
    {
        var nsManager = new XmlNamespaceManager(new NameTable());
        nsManager.AddNamespace("wscn", "http://schemas.microsoft.com/windows/2006/08/wdp/scan");

        var result = XmlUtils.ParseTypes(
            new Collection<string> { "wscn:ScannerServiceType", "not-a-qname" },
            nsManager
        );

        Assert.NotNull(result);
        Assert.Single(result);
        Assert.Equal(
            new XmlQualifiedName("ScannerServiceType", "http://schemas.microsoft.com/windows/2006/08/wdp/scan"),
            result[0]
        );
    }

    [Fact]
    public void GetAllNamespaces_CollectsNestedNamespaceDeclarations()
    {
        var xml = """
            <env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope">
              <env:Body xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan">
                <wscn:Child xmlns:custom="http://example.com/custom" />
              </env:Body>
            </env:Envelope>
            """;

        var doc = new XmlDocument();
        doc.LoadXml(xml);

        var nsManager = doc.GetAllNamespaces();

        Assert.Equal("http://www.w3.org/2003/05/soap-envelope", nsManager.LookupNamespace("env"));
        Assert.Equal("http://schemas.microsoft.com/windows/2006/08/wdp/scan", nsManager.LookupNamespace("wscn"));
        Assert.Equal("http://example.com/custom", nsManager.LookupNamespace("custom"));
    }

    [Fact]
    public void DeserializeFromXml_AndNodeDeserialize_WorkForSimpleModel()
    {
        var xml = """<SampleItem xmlns="http://example.com/ns"><Name>Scanner</Name></SampleItem>""";
        var bytes = Encoding.UTF8.GetBytes(xml);

        var fromBytes = bytes.DeserializeFromXml<SampleItem>();
        Assert.Equal("Scanner", fromBytes.Name);

        var doc = bytes.DeserializeFromXml<XmlDocument>();
        var fromNode = doc.Deserialize<SampleItem>();
        Assert.Equal("Scanner", fromNode.Name);
    }

    [XmlRoot("SampleItem", Namespace = "http://example.com/ns")]
    public class SampleItem
    {
        [XmlElement("Name")]
        public string? Name { get; set; }
    }
}
