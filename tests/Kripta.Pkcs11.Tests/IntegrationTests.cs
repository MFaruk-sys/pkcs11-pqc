using Kripta.Pkcs11;

namespace Kripta.Pkcs11.Tests;

public class IntegrationTests
{
    private static Pkcs11Token? Open() => TokenFixture.Open();

    [Fact]
    public void ClassicAndPqcReadyFunctions()
    {
        using var token = Open();
        if (token is null) return;

        var suffix = Guid.NewGuid().ToString("N")[..8];
        var aes = "t-aes-" + suffix;
        var rsa = "t-rsa-" + suffix;
        var ec = "t-ec-" + suffix;
        var mldsa = "t-mldsa-" + suffix;
        var mlkem = "t-mlkem-" + suffix;
        var slh = "t-slh-" + suffix;

        token.GenerateKey(aes, "AES-256");
        token.GenerateKey(rsa, "RSA-3072");
        token.GenerateKey(ec, "ECDSA-P256");
        token.GenerateKey(mldsa, "ML-DSA-65");
        token.GenerateKey(mlkem, "ML-KEM-768");
        try { token.GenerateKey(slh, "SLH-DSA-SHA2-128S"); } catch (Pkcs11Exception) { slh = ""; }

        var data = "hello-token"u8.ToArray();
        Assert.True(token.Verify(ec, data, token.Sign(ec, data)));
        Assert.True(token.Verify(rsa, data, token.Sign(rsa, data)));
        Assert.True(token.Verify(mldsa, data, token.Sign(mldsa, data, "ctx"u8), "ctx"u8));
        Assert.False(token.Verify(mldsa, data, token.Sign(mldsa, data, "other"u8), "ctx"u8));
        if (slh.Length > 0) Assert.True(token.Verify(slh, data, token.Sign(slh, data)));

        var gcm = token.Encrypt(aes, data, "aad"u8);
        Assert.Equal(data, token.Decrypt(aes, gcm, "aad"u8));
        Assert.False(string.IsNullOrWhiteSpace(token.GetKcv(aes)));

        var wrapAes = "t-wrap-" + suffix;
        token.GenerateKey(wrapAes, "AES-256");
        var wrapped = token.Wrap(aes, wrapAes);
        var unwrapped = "t-unw-" + suffix;
        token.Unwrap(aes, unwrapped, wrapped);

        var enc = token.Encapsulate(mlkem);
        var ss2 = token.Decapsulate(mlkem, enc.Ciphertext);
        Assert.Equal(token.GetKcv(enc.SharedSecretLabel), token.GetKcv(ss2));

        Assert.Contains(token.ListKeys(), k => k.Label == aes);
        token.Destroy(aes);
        Assert.Throws<KeyNotFoundOnTokenException>(() => token.GetKey(aes));
    }
}
