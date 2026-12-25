using System.Security.Cryptography;

namespace Kripta.Pkcs11;

public sealed record KeyComponent(int Index, string Hex, string Kcv);

public sealed class DualControlRequest
{
    public required string Id { get; init; }
    public required string Label { get; init; }
    public required int M { get; init; }
    public required int N { get; init; }
    public HashSet<string> Approvals { get; } = new(StringComparer.Ordinal);
    public bool Complete => Approvals.Count >= M;
}

/// <summary>XOR split knowledge with KCV, plus M-of-N approval before reconstruct.</summary>
public static class DualControl
{
    public static KeyComponent[] Split(ReadOnlySpan<byte> key, int n)
    {
        if (n is < 2 or > 9) throw new PolicyException("N must be between 2 and 9.");
        var parts = new byte[n][];
        for (var i = 0; i < n - 1; i++) parts[i] = RandomNumberGenerator.GetBytes(key.Length);
        parts[n - 1] = key.ToArray();
        for (var i = 0; i < n - 1; i++)
        {
            for (var j = 0; j < key.Length; j++) parts[n - 1][j] ^= parts[i][j];
        }
        return parts.Select((p, i) => new KeyComponent(i + 1, Convert.ToHexString(p), Kcv(p))).ToArray();
    }

    public static byte[] Combine(IReadOnlyList<KeyComponent> components)
    {
        if (components.Count < 2) throw new PolicyException("At least two components are required.");
        var key = Convert.FromHexString(components[0].Hex);
        CheckKcv(key, components[0].Kcv);
        for (var i = 1; i < components.Count; i++)
        {
            var part = Convert.FromHexString(components[i].Hex);
            if (part.Length != key.Length) throw new PolicyException("Component lengths differ.");
            CheckKcv(part, components[i].Kcv);
            for (var j = 0; j < key.Length; j++) key[j] ^= part[j];
        }
        return key;
    }

    private static void CheckKcv(byte[] part, string expected)
    {
        var actual = Convert.FromHexString(Kcv(part).PadRight(6, '0')[..6]);
        var want = Convert.FromHexString(expected.PadRight(6, '0')[..6]);
        if (!CryptographicOperations.FixedTimeEquals(actual, want))
        {
            throw new PolicyException("Component KCV mismatch.");
        }
    }

    public static string Kcv(ReadOnlySpan<byte> key)
    {
        if (key.Length is 16 or 24 or 32)
        {
            using var aes = Aes.Create();
            aes.Key = key.Length == 24 ? PadTo32(key) : key.ToArray();
            if (key.Length == 24)
            {
                // TDES KCV: encrypt 8 zero bytes.
                using var tdes = TripleDES.Create();
                tdes.Key = key.ToArray();
                tdes.Mode = CipherMode.ECB;
                tdes.Padding = PaddingMode.None;
                var block = tdes.CreateEncryptor().TransformFinalBlock(new byte[8], 0, 8);
                return Convert.ToHexString(block)[..6];
            }
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;
            var z = aes.CreateEncryptor().TransformFinalBlock(new byte[16], 0, 16);
            return Convert.ToHexString(z)[..6];
        }
        throw new PolicyException("Unsupported component length.");
    }

    private static byte[] PadTo32(ReadOnlySpan<byte> key)
    {
        var k = new byte[32];
        key.CopyTo(k);
        return k;
    }
}
