using Kripta.Pkcs11;

namespace Kripta.Pkcs11.Tests;

public class IntegrationScopeTests
{
    [Fact]
    public void TokenReportsCryptokiAndReadyMechanisms()
    {
        using var token = TokenFixture.Open();
        if (token is null) return;
        var info = token.GetTokenInfo();
        Assert.False(string.IsNullOrWhiteSpace(info.Label));
        Assert.Contains("3.", info.CryptokiVersion);
        foreach (var missing in new[] { "0x4032", "0x4033", "0x4034", "0x4035", "0x4036", "0x4037" })
        {
            Assert.DoesNotContain(missing, info.Mechanisms);
        }
    }

    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    [InlineData("SLH-DSA-SHA2-128S")]
    [InlineData("RSA-3072")]
    [InlineData("ECDSA-P256")]
    public void SignatureKeysSignAndRejectEncrypt(string algorithm)
    {
        using var token = TokenFixture.Open();
        if (token is null) return;
        var label = "sig-" + algorithm.Replace("-", "").ToLowerInvariant() + TokenFixture.Suffix();
        var key = token.GenerateKey(label, algorithm);
        Assert.True(key.CanSign);
        Assert.True(key.CanVerify);
        Assert.False(key.CanEncrypt);
        Assert.False(key.CanDecrypt);
        Assert.False(key.CanEncapsulate);
        var data = "scope-sign"u8.ToArray();
        Assert.True(token.Verify(label, data, token.Sign(label, data)));
        var denied = Assert.Throws<PolicyException>(() => token.Encrypt(label, data));
        Assert.Contains("not permitted to encrypt", denied.Message);
        token.Destroy(label);
    }

    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-1024")]
    public void KemKeysEncapsulateAndRejectSign(string algorithm)
    {
        using var token = TokenFixture.Open();
        if (token is null) return;
        var label = "kem-" + algorithm.Replace("-", "").ToLowerInvariant() + TokenFixture.Suffix();
        var key = token.GenerateKey(label, algorithm);
        Assert.True(key.CanEncapsulate);
        Assert.True(key.CanDecapsulate);
        Assert.False(key.CanSign);
        Assert.False(key.CanVerify);
        var enc = token.Encapsulate(label);
        var ss = token.Decapsulate(label, enc.Ciphertext);
        Assert.Equal(token.GetKcv(enc.SharedSecretLabel), token.GetKcv(ss));
        var denied = Assert.Throws<PolicyException>(() => token.Sign(label, "nope"u8));
        Assert.Contains("not permitted to sign", denied.Message);
        token.Destroy(label);
    }

    [Fact]
    public void AesEncryptsAndRejectsSign()
    {
        using var token = TokenFixture.Open();
        if (token is null) return;
        var label = "aes-" + TokenFixture.Suffix();
        var key = token.GenerateKey(label, "AES-256");
        Assert.True(key.CanEncrypt);
        Assert.True(key.CanWrap);
        Assert.False(key.CanSign);
        Assert.False(string.IsNullOrWhiteSpace(token.GetKcv(label)));
        var packed = token.Encrypt(label, "aes-data"u8);
        Assert.Equal("aes-data"u8.ToArray(), token.Decrypt(label, packed));
        Assert.Throws<PolicyException>(() => token.Sign(label, "aes-data"u8));
        token.Destroy(label);
    }

    [Fact]
    public void PolicyRejectsUnknownAlgorithmOnGenerate()
    {
        using var token = TokenFixture.Open();
        if (token is null) return;
        Assert.Throws<PolicyException>(() => token.GenerateKey("bad-" + TokenFixture.Suffix(), "DES"));
    }

    [Fact]
    public void ExpiredKeysCannotSignOrEncrypt()
    {
        using var token = TokenFixture.Open(TimeSpan.FromDays(-2));
        if (token is null) return;
        var aes = "exp-aes-" + TokenFixture.Suffix();
        var sig = "exp-ec-" + TokenFixture.Suffix();
        Assert.Equal("expired", token.GenerateKey(aes, "AES-256").State);
        Assert.Equal("expired", token.GenerateKey(sig, "ECDSA-P256").State);
        Assert.Throws<PolicyException>(() => token.Encrypt(aes, "x"u8));
        Assert.Throws<PolicyException>(() => token.Sign(sig, "x"u8));
        token.Destroy(aes);
        token.Destroy(sig);
    }

    [Fact]
    public void HybridAndCompositeRoundtrip()
    {
        using var token = TokenFixture.Open();
        if (token is null) return;
        var suffix = TokenFixture.Suffix();
        var kem = "hy-kem-" + suffix;
        var x = "hy-x-" + suffix;
        var peer = "hy-peer-" + suffix;
        var mldsa = "hy-mldsa-" + suffix;
        var ec = "hy-ec-" + suffix;
        token.GenerateKey(kem, "ML-KEM-768");
        token.GenerateKey(x, "X25519");
        token.GenerateKey(mldsa, "ML-DSA-65");
        token.GenerateKey(ec, "ECDSA-P256");
        var packed = Hybrid.Encapsulate(token, kem, x, peer);
        var ss = Hybrid.Decapsulate(token, kem, x, packed.Ciphertext, "hy-ss-" + suffix);
        Assert.False(string.IsNullOrWhiteSpace(token.GetKcv(ss)));
        var data = "hybrid"u8.ToArray();
        var sig = Hybrid.SignComposite(token, mldsa, ec, data);
        Assert.True(Hybrid.VerifyComposite(token, mldsa, ec, data, sig));
        Assert.False(Hybrid.VerifyComposite(token, mldsa, ec, "other"u8, sig));
    }

    [Fact]
    public void WrapUnwrapAndDestroy()
    {
        using var token = TokenFixture.Open();
        if (token is null) return;
        var a = "wr-a-" + TokenFixture.Suffix();
        var b = "wr-b-" + TokenFixture.Suffix();
        var c = "wr-c-" + TokenFixture.Suffix();
        token.GenerateKey(a, "AES-256");
        token.GenerateKey(b, "AES-256");
        var wrapped = token.Wrap(a, b);
        var imported = token.Unwrap(a, c, wrapped);
        Assert.Equal("AES-256", imported.Algorithm);
        Assert.Equal(token.GetKcv(b), token.GetKcv(c));
        token.Destroy(a);
        Assert.Throws<KeyNotFoundOnTokenException>(() => token.GetKey(a));
    }

    [Fact]
    public void DuplicateLabelAndMissingKeyAreRejected()
    {
        using var token = TokenFixture.Open();
        if (token is null) return;
        var label = "dup-" + TokenFixture.Suffix();
        token.GenerateKey(label, "AES-256");
        Assert.Throws<PolicyException>(() => token.GenerateKey(label, "AES-256"));
        Assert.Throws<KeyNotFoundOnTokenException>(() => token.GetKey("missing-" + TokenFixture.Suffix()));
        token.Destroy(label);
    }

    [Fact]
    public void MlDsaContextMustMatch()
    {
        using var token = TokenFixture.Open();
        if (token is null) return;
        var label = "ctx-" + TokenFixture.Suffix();
        token.GenerateKey(label, "ML-DSA-65");
        var data = "ctx-data"u8.ToArray();
        var sig = token.Sign(label, data, "lab"u8);
        Assert.True(token.Verify(label, data, sig, "lab"u8));
        Assert.False(token.Verify(label, data, sig, "other"u8));
        token.Destroy(label);
    }
}
