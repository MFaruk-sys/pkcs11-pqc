using System.Security.Cryptography;
using Kripta.Pkcs11;
using Kripta.Pkcs11.Payment;

namespace Kripta.Pkcs11.Tests;

public class ScopeTests
{
    [Fact]
    public void PolicyAllowsReadyAlgorithmsAndRejectsWeakOnes()
    {
        foreach (var alg in new[] { "AES-256", "RSA-3072", "ECDSA-P256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "SLH-DSA-SHA2-128S", "X25519" })
        {
            AlgorithmPolicy.Default.EnsureAllowed(alg);
        }
        Assert.Throws<PolicyException>(() => AlgorithmPolicy.Default.EnsureAllowed("DES"));
        Assert.Throws<PolicyException>(() => AlgorithmPolicy.Default.EnsureAllowed("RSA-1024"));
        Assert.Throws<PolicyException>(() => AlgorithmPolicy.Default.EnsureAllowed("ML-DSA-128"));
        Assert.Equal(3072, AlgorithmPolicy.Default.MinRsaBits);
    }

    [Fact]
    public void LabelsRejectPathAndOversizeInput()
    {
        Assert.Throws<PolicyException>(() => Pkcs11Token.RequireLabel(""));
        Assert.Throws<PolicyException>(() => Pkcs11Token.RequireLabel("a/b"));
        Assert.Throws<PolicyException>(() => Pkcs11Token.RequireLabel(new string('a', 65)));
        Assert.Equal("app.aes_1", Pkcs11Token.RequireLabel("app.aes_1"));
    }

    [Fact]
    public void KeyUsageRequiresOnePurpose()
    {
        var sign = new KeyInfo("s", "ML-DSA-65", "ML-DSA-65", "pair", true, true, false, false, false, false, false, false, null, null, null, "active");
        var kem = new KeyInfo("k", "ML-KEM-768", "ML-KEM-768", "pair", false, false, false, false, false, false, true, true, null, null, null, "active");
        var aes = new KeyInfo("a", "AES-256", null, "secret", false, false, true, true, true, true, false, false, null, null, "ABCD", "active");
        KeyUsage.Require(sign, "sign");
        KeyUsage.Require(kem, "encapsulate");
        KeyUsage.Require(aes, "encrypt");
        Assert.Throws<PolicyException>(() => KeyUsage.Require(sign, "encrypt"));
        Assert.Throws<PolicyException>(() => KeyUsage.Require(kem, "sign"));
        Assert.Throws<PolicyException>(() => KeyUsage.Require(aes, "sign"));
        Assert.True(KeyUsage.MatchesPurpose(sign));
        Assert.True(KeyUsage.MatchesPurpose(kem));
        Assert.True(KeyUsage.MatchesPurpose(aes));
        Assert.False(KeyUsage.MatchesPurpose(sign with { CanEncrypt = true }));
    }

    [Fact]
    public void AuditQueryFiltersAndChainDetectsReorder()
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".jsonl");
        var log = new AuditLog(path);
        log.Append("alice", "sign", "demo-mldsa", "ok", "c1");
        log.Append("bob", "encrypt", "demo-aes", "rejected", "c2");
        log.Append("alice", "encapsulate", "demo-mlkem", "ok", "c3");
        Assert.Single(log.Query("demo-aes", null, null, null, null, null, null));
        Assert.Single(log.Query(null, "sign", null, null, null, null, null));
        Assert.Single(log.Query(null, null, "rejected", null, null, null, null));
        Assert.Single(log.Query(null, null, null, "c3", null, null, null));
        Assert.Equal(2, log.Query(null, null, null, null, null, null, "alice").Count);
        Assert.True(log.Verify().Ok);
        var lines = File.ReadAllLines(path);
        (lines[0], lines[1]) = (lines[1], lines[0]);
        File.WriteAllLines(path, lines);
        Assert.False(new AuditLog(path).Verify().Ok);
        File.Delete(path);
    }

    [Fact]
    public void CbomMapsPrimitivesAndQuantumLevels()
    {
        var keys = new[]
        {
            new KeyInfo("aes", "AES-256", null, "secret", false, false, true, true, true, true, false, false, null, null, "11", "active"),
            new KeyInfo("kem", "ML-KEM-768", "ML-KEM-768", "pair", false, false, false, false, false, false, true, true, null, null, null, "active")
        };
        var token = new TokenInfo("kripta", "SoftHSM", "SoftHSM", "1", "3.2", "lib", ["ML-KEM"]);
        var json = Inventory.ToJson(Inventory.Cbom(keys, token));
        Assert.Contains("CycloneDX", json);
        Assert.Contains("1.6", json);
        Assert.Contains("kem", json);
        Assert.Contains("\"nistQuantumSecurityLevel\": 3", json);
    }

    [Fact]
    public void PqcReportMarksHybridWhenClassicKeysRemain()
    {
        var keys = new[]
        {
            new KeyInfo("ec", "ECDSA-P256", null, "pair", true, true, false, false, false, false, false, false, null, null, null, "active"),
            new KeyInfo("pq", "SLH-DSA-SHA2-128S", "SLH-DSA-SHA2-128S", "pair", true, true, false, false, false, false, false, false, null, null, null, "active")
        };
        var json = Inventory.ToJson(Inventory.PqcReadiness(keys));
        Assert.Contains("\"hybridRecommended\": true", json);
        Assert.Contains("\"ready\": false", json);
        Assert.Contains("2035", json);
    }

    [Fact]
    public void DualControlRejectsBadShareCountAndTamperedKcv()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        Assert.Throws<PolicyException>(() => DualControl.Split(key, 1));
        var parts = DualControl.Split(key, 2);
        parts[1] = parts[1] with { Hex = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)) };
        Assert.Throws<PolicyException>(() => DualControl.Combine(parts));
    }

    [Fact]
    public void Tr31RejectsWrongKbpkAndShortHeader()
    {
        var kbpk = RandomNumberGenerator.GetBytes(32);
        var other = RandomNumberGenerator.GetBytes(32);
        var key = RandomNumberGenerator.GetBytes(16);
        var block = Tr31.Wrap(kbpk, key);
        Assert.Equal(16, block[..16].Length);
        Assert.StartsWith("D", block);
        Assert.Throws<PolicyException>(() => Tr31.Unwrap(other, block));
        Assert.ThrowsAny<Exception>(() => Tr31.Unwrap(kbpk, "Dshort"));
        Assert.Throws<PolicyException>(() => Tr31.Wrap(RandomNumberGenerator.GetBytes(8), key));
    }

    [Fact]
    public void PaymentHelpersRejectBadPanAndPin()
    {
        Assert.ThrowsAny<Exception>(() => LocalPayment.PinBlock("12", "4992739871649999", "0"));
        Assert.ThrowsAny<Exception>(() => LocalPayment.Pan12("123"));
        Assert.Equal(12, LocalPayment.Pan12("4992739871649999").Length);
    }

    [Fact]
    public void NugetMetadataAndCliSurfaceAreDocumented()
    {
        var root = FindRoot();
        var csproj = File.ReadAllText(Path.Combine(root, "src/Kripta.Pkcs11/Kripta.Pkcs11.csproj"));
        Assert.Contains("<PackageId>Kripta.Pkcs11</PackageId>", csproj);
        Assert.Contains("<PackageLicenseExpression>MIT</PackageLicenseExpression>", csproj);
        Assert.Contains("<PackageReadmeFile>README.md</PackageReadmeFile>", csproj);
        Assert.Contains("https://github.com/MFaruk-sys/pkcs11-pqc", csproj);
        Assert.DoesNotContain("origin.cursor.com", csproj);
        var cli = File.ReadAllText(Path.Combine(root, "src/Kripta.Pkcs11.Cli/Program.cs"));
        Assert.Contains("encapsulate", cli);
        Assert.Contains("verify", cli);
        var bench = File.ReadAllText(Path.Combine(root, "bench/Kripta.Pkcs11.Bench/Program.cs"));
        Assert.Contains("Benchmark", bench);
        Assert.Contains("MlKemEncapsulate", bench);
        var readme = File.ReadAllText(Path.Combine(root, "README.md"));
        Assert.Contains("LMS/HSS/XMSS", readme);
        Assert.Contains("SoftHSM2 does not implement", readme);
    }

    [Fact]
    public void EmptyAuditChainVerifies()
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".jsonl");
        Assert.True(new AuditLog(path).Verify().Ok);
        File.Delete(path);
    }

    [Fact]
    public void AesDukptDeriveReturnsSixteenBytes()
    {
        var key = LocalPayment.AesDukptDerive(RandomNumberGenerator.GetBytes(16), RandomNumberGenerator.GetBytes(8), 1);
        Assert.Equal(16, key.Length);
    }

    [Fact]
    public void HybridRejectsShortCiphertext()
    {
        using var token = TokenFixture.Open();
        if (token is null) return;
        Assert.Throws<PolicyException>(() => Hybrid.Decapsulate(token, "demo-mlkem", "demo-x25519", new byte[8], "hy-short"));
    }

    [Fact]
    public void Pkcs11ExceptionNamesKnownCodes()
    {
        Assert.Equal("CKR_ATTRIBUTE_TYPE_INVALID", Pkcs11Exception.Name(0x12));
        Assert.Equal("CKR_MECHANISM_INVALID", Pkcs11Exception.Name(0x70));
        Assert.StartsWith("CKR_0x", Pkcs11Exception.Name(0x999));
    }

    private static string FindRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Kripta.Pkcs11.slnx"))) return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("repository root");
    }
}
