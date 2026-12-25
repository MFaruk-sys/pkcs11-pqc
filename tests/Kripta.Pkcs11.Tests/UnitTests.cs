using System.Security.Cryptography;
using Kripta.Pkcs11;
using Kripta.Pkcs11.Payment;

namespace Kripta.Pkcs11.Tests;

public class UnitTests
{
    [Fact]
    public void LabelValidationRejectsBadInput()
    {
        Assert.Throws<PolicyException>(() => Pkcs11Token.RequireLabel("../x"));
        Assert.Equal("demo-aes", Pkcs11Token.RequireLabel("demo-aes"));
    }

    [Fact]
    public void PolicyRejectsUnknownAlgorithm()
    {
        Assert.Throws<PolicyException>(() => AlgorithmPolicy.Default.EnsureAllowed("DES"));
    }

    [Fact]
    public void AuditChainDetectsTamper()
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".jsonl");
        var log = new AuditLog(path);
        log.Append("tester", "sign", "k1", "ok", "c1");
        log.Append("tester", "verify", "k1", "ok", "c2");
        Assert.True(log.Verify().Ok);
        var lines = File.ReadAllLines(path);
        lines[0] = lines[0].Replace("sign", "hack");
        File.WriteAllLines(path, lines);
        Assert.False(new AuditLog(path).Verify().Ok);
        File.Delete(path);
    }

    [Fact]
    public void DualControlXorRoundtripAndKcv()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var parts = DualControl.Split(key, 3);
        var joined = DualControl.Combine(parts);
        Assert.Equal(key, joined);
        parts[0] = parts[0] with { Kcv = "000000" };
        Assert.Throws<PolicyException>(() => DualControl.Combine(parts));
    }

    [Fact]
    public void Tr31WrapUnwrapRoundtrip()
    {
        var kbpk = RandomNumberGenerator.GetBytes(32);
        var key = RandomNumberGenerator.GetBytes(32);
        var block = Tr31.Wrap(kbpk, key);
        Assert.StartsWith("D", block);
        Assert.Equal(key, Tr31.Unwrap(kbpk, block));
        var bad = block[..^1] + (block[^1] == '0' ? '1' : '0');
        Assert.Throws<PolicyException>(() => Tr31.Unwrap(kbpk, bad));
    }

    [Fact]
    public void PinBlocksAndPvvAreDeterministicForTestData()
    {
        var pan = "4992739871649999";
        var iso0 = LocalPayment.PinBlock("1234", pan, "0");
        Assert.Equal(16, iso0.Length);
        Assert.Equal(16, LocalPayment.PinBlock("1234", pan, "1").Length);
        Assert.Equal(16, LocalPayment.PinBlock("1234", pan, "3").Length);
        Assert.Equal(32, LocalPayment.PinBlock("1234", pan, "4").Length);
        var pvv = LocalPayment.Pvv(pan, "1234", 1, LocalPayment.DemoPvk);
        Assert.Equal(4, pvv.Length);
        Assert.Equal(pvv, LocalPayment.Pvv(pan, "1234", 1, LocalPayment.DemoPvk));
    }

    [Fact]
    public void TdesDukptIpekMatchesPublishedVector()
    {
        var bdk = Convert.FromHexString("0123456789ABCDEFFEDCBA9876543210");
        var ksn = Convert.FromHexString("FFFF9876543210E00000");
        var ksnReg = ksn[..8];
        ksnReg[7] &= 0xE0;
        var keyMask = Convert.FromHexString("C0C0C0C000000000C0C0C0C000000000");
        var ipek = LocalPayment.TdesEncrypt(bdk, ksnReg).Concat(LocalPayment.TdesEncrypt(LocalPayment.Xor(bdk, keyMask), ksnReg)).ToArray();
        Assert.Equal("6AC292FAA1315B4D858AB3A3D7D5933A", Convert.ToHexString(ipek));
    }

    [Fact]
    public void PqcReportFlagsClassicKeys()
    {
        var keys = new[]
        {
            new KeyInfo("rsa", "RSA-3072", null, "pair", true, true, false, false, false, false, false, false, null, null, null, "active"),
            new KeyInfo("pq", "ML-DSA-65", "ML-DSA-65", "pair", true, true, false, false, false, false, false, false, null, null, null, "active")
        };
        var json = Inventory.ToJson(Inventory.PqcReadiness(keys));
        Assert.Contains("rsa", json);
        Assert.Contains("2030", json);
    }

    [Fact]
    public void MlDsaNistStyleRoundtripWithDotNet()
    {
        if (!MLDsa.IsSupported) return;
        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        var data = "acvp"u8.ToArray();
        var sig = key.SignData(data);
        Assert.True(key.VerifyData(data, sig));
    }
}
