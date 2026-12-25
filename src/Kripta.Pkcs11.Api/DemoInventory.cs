namespace Kripta.Pkcs11.Api;

/// <summary>Seeded demo labels and temporary labels created by smoke, trials, and hybrid helpers.</summary>
public static class DemoInventory
{
    public static readonly (string Label, string Algorithm)[] Seed =
    [
        ("demo-aes", "AES-256"),
        ("demo-rsa", "RSA-3072"),
        ("demo-ecdsa", "ECDSA-P256"),
        ("demo-x25519", "X25519"),
        ("demo-mldsa", "ML-DSA-65"),
        ("demo-mldsa-44", "ML-DSA-44"),
        ("demo-mldsa-87", "ML-DSA-87"),
        ("demo-mlkem", "ML-KEM-768"),
        ("demo-mlkem-512", "ML-KEM-512"),
        ("demo-mlkem-1024", "ML-KEM-1024"),
        ("demo-slh", "SLH-DSA-SHA2-128S")
    ];

    public static bool IsSeed(string label) => Seed.Any(s => s.Label == label);

    public static bool IsTemporary(string label)
    {
        if (IsSeed(label)) return false;
        return label.StartsWith("smoke-", StringComparison.Ordinal)
            || label.StartsWith("trial-", StringComparison.Ordinal)
            || label.StartsWith("peer-", StringComparison.Ordinal)
            || label.StartsWith("hy-", StringComparison.Ordinal)
            || label.StartsWith("tmp-", StringComparison.Ordinal)
            || label.StartsWith("hykek-", StringComparison.Ordinal)
            || label.Contains("-ss-", StringComparison.Ordinal)
            || label.EndsWith("-hy", StringComparison.Ordinal)
            || label.EndsWith("-x", StringComparison.Ordinal)
            || label.EndsWith("-k", StringComparison.Ordinal);
    }

    public static int Cleanup(Pkcs11Token token)
    {
        var removed = 0;
        foreach (var key in token.ListKeys())
        {
            if (!IsTemporary(key.Label)) continue;
            token.Destroy(key.Label);
            removed++;
        }
        return removed;
    }
}
