using Kripta.Pkcs11.Api;

namespace Kripta.Pkcs11.Tests;

public class DemoInventoryTests
{
    [Fact]
    public void TemporaryLabelsAreRecognizedAndSeedLabelsAreKept()
    {
        Assert.True(DemoInventory.IsTemporary("smoke-aes"));
        Assert.True(DemoInventory.IsTemporary("trial-mldsa-abcd"));
        Assert.True(DemoInventory.IsTemporary("peer-x25519-1"));
        Assert.True(DemoInventory.IsTemporary("demo-mlkem-ss-01a9ea94"));
        Assert.True(DemoInventory.IsTemporary("hy-ss-1"));
        Assert.False(DemoInventory.IsTemporary("demo-mlkem"));
        Assert.False(DemoInventory.IsTemporary("demo-aes"));
        Assert.False(DemoInventory.IsTemporary("app-payments"));
        Assert.Contains(DemoInventory.Seed, s => s.Label == "demo-slh" && s.Algorithm == "SLH-DSA-SHA2-128S");
    }

    [Fact]
    public void FlowFamilySeparatesPqcClassicAndPayment()
    {
        Assert.Equal("pqc", RequestFlow.FamilyOf("sign", "ML-DSA-65"));
        Assert.Equal("pqc", RequestFlow.FamilyOf("encapsulate", "ML-KEM-768"));
        Assert.Equal("classic", RequestFlow.FamilyOf("sign", "ECDSA-P256"));
        Assert.Equal("payment", RequestFlow.FamilyOf("cvv", null));
        Assert.Equal("softhsm", RequestFlow.TargetOf("pqc"));
        Assert.Equal("payshield", RequestFlow.TargetOf("payment"));
        var json = RequestFlow.Serialize(new FlowEvent("abc", "sign", "ML-DSA-65", "pqc", "done", "softhsm", 4.2, "ok"));
        Assert.Contains("\"algorithm\":\"ML-DSA-65\"", json);
        Assert.Contains("\"latencyMs\":4.2", json);
    }

    [Fact]
    public void CatalogListsStandardPqcSizes()
    {
        var json = System.Text.Json.JsonSerializer.Serialize(PqcCatalog.Sizes());
        Assert.Contains("ML-KEM-768", json);
        Assert.Contains("3309", json);
        Assert.Contains("1088", json);
        Assert.Contains("7856", json);
    }
}
