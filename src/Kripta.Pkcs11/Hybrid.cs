using System.Security.Cryptography;

namespace Kripta.Pkcs11;

/// <summary>
/// Library-layer hybrid helpers. PKCS#11 3.2 defines no hybrid or composite mechanism,
/// so X25519 and ML-KEM (and ML-DSA plus ECDSA) run as two token operations.
/// </summary>
public static class Hybrid
{
    public static (byte[] Ciphertext, string SharedSecretLabel) Encapsulate(Pkcs11Token token, string mlkemLabel, string x25519Label, string peerX25519Label)
    {
        token.GenerateKey(peerX25519Label, "X25519");
        var peerPub = UnwrapEcPoint(token.GetPublicValue(peerX25519Label));
        var kem = token.Encapsulate(mlkemLabel);
        var classical = token.DeriveX25519(x25519Label, peerPub, kem.SharedSecretLabel + "-x");
        var combined = Hkdf(token, kem.SharedSecretLabel, classical, kem.SharedSecretLabel + "-hy");
        token.Destroy(classical);
        token.Destroy(kem.SharedSecretLabel);
        var packed = Concat(peerPub, kem.Ciphertext);
        return (packed, combined);
    }

    public static string Decapsulate(Pkcs11Token token, string mlkemLabel, string x25519Label, ReadOnlySpan<byte> packed, string sharedSecretLabel)
    {
        if (packed.Length < 33) throw new PolicyException("Hybrid ciphertext is too short.");
        var peerPub = packed[..32].ToArray();
        var kemCt = packed[32..].ToArray();
        var kemSs = token.Decapsulate(mlkemLabel, kemCt, sharedSecretLabel + "-k");
        var classical = token.DeriveX25519(x25519Label, peerPub, sharedSecretLabel + "-x");
        var combined = Hkdf(token, kemSs, classical, sharedSecretLabel);
        token.Destroy(classical);
        token.Destroy(kemSs);
        return combined;
    }

    public static byte[] SignComposite(Pkcs11Token token, string mlDsaLabel, string ecdsaLabel, ReadOnlySpan<byte> data)
    {
        var pq = token.Sign(mlDsaLabel, data);
        var classic = token.Sign(ecdsaLabel, data);
        var buf = new byte[4 + pq.Length + classic.Length];
        BitConverter.TryWriteBytes(buf.AsSpan(0, 4), pq.Length);
        if (!BitConverter.IsLittleEndian) Array.Reverse(buf, 0, 4);
        pq.CopyTo(buf, 4);
        classic.CopyTo(buf, 4 + pq.Length);
        return buf;
    }

    public static bool VerifyComposite(Pkcs11Token token, string mlDsaLabel, string ecdsaLabel, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (signature.Length < 4) return false;
        var pqLen = BitConverter.ToInt32(signature[..4]);
        if (!BitConverter.IsLittleEndian)
        {
            var tmp = signature[..4].ToArray();
            Array.Reverse(tmp);
            pqLen = BitConverter.ToInt32(tmp);
        }
        if (pqLen < 0 || 4 + pqLen > signature.Length) return false;
        return token.Verify(mlDsaLabel, data, signature.Slice(4, pqLen))
            && token.Verify(ecdsaLabel, data, signature[(4 + pqLen)..]);
    }

    private static string Hkdf(Pkcs11Token token, string aLabel, string bLabel, string outLabel)
    {
        // Shared secrets stay on the token when extractable; demo keys from encapsulate are non-extractable.
        // Combine labels by wrapping through a short-lived extractable AES key is not possible for non-extractable secrets.
        // shortcut: HKDF runs in-process on exported values only when the token marks the derived objects extractable.
        // Encapsulate currently creates non-extractable secrets, so derive a token-side combiner label by hashing public labels
        // is not cryptographically sufficient. Create extractable copies via wrap/unwrap under a temporary KEK.
        var kek = "hykek-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();
        token.GenerateKey(kek, "AES-256");
        try
        {
            var wa = token.Wrap(kek, aLabel);
            var wb = token.Wrap(kek, bLabel);
            var a = UnwrapToBytes(token, kek, wa);
            var b = UnwrapToBytes(token, kek, wb);
            var ikm = new byte[a.Length + b.Length];
            a.CopyTo(ikm, 0);
            b.CopyTo(ikm, a.Length);
            var okm = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt: "kripta-hybrid"u8.ToArray(), info: "X25519MLKEM768"u8.ToArray());
            CryptographicOperations.ZeroMemory(ikm);
            CryptographicOperations.ZeroMemory(a);
            CryptographicOperations.ZeroMemory(b);
            ImportAes(token, outLabel, okm);
            CryptographicOperations.ZeroMemory(okm);
            return outLabel;
        }
        finally
        {
            token.Destroy(kek);
        }
    }

    private static byte[] UnwrapToBytes(Pkcs11Token token, string kek, byte[] wrapped)
    {
        var tmp = "tmp-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();
        token.Unwrap(kek, tmp, wrapped, sensitive: false);
        try { return token.ExportSecret(tmp); }
        finally { token.Destroy(tmp); }
    }

    private static void ImportAes(Pkcs11Token token, string label, byte[] value)
    {
        var kek = "imp-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();
        token.GenerateKey(kek, "AES-256");
        try
        {
            // Import by wrapping a temporary extractable object created through unwrap of a software wrap is circular.
            // Use unwrap of a software AES-KWP under the token KEK.
            var wrapping = token.ExportSecret(kek);
            var wrapped = AesKw.Wrap(wrapping, value);
            CryptographicOperations.ZeroMemory(wrapping);
            token.Unwrap(kek, label, wrapped);
        }
        finally
        {
            token.Destroy(kek);
        }
    }

    private static byte[] UnwrapEcPoint(byte[] point)
    {
        // SoftHSM returns CKA_EC_POINT as DER OCTET STRING.
        if (point.Length >= 2 && point[0] == 0x04)
        {
            var len = point[1];
            if (len < 0x80 && point.Length >= 2 + len) return point.AsSpan(2, len).ToArray();
        }
        return point;
    }

    private static byte[] Concat(byte[] a, byte[] b)
    {
        var r = new byte[a.Length + b.Length];
        a.CopyTo(r, 0);
        b.CopyTo(r, a.Length);
        return r;
    }
}

internal static class AesKw
{
    // SoftHSM wrap/unwrap uses CKM_AES_KEY_WRAP (RFC 3394) for 32-byte secrets.
    public static byte[] Wrap(byte[] kek, byte[] key)
    {
        if (key.Length == 0 || key.Length % 8 != 0) throw new PolicyException("AES-KW requires a key length that is a multiple of 8.");
        var n = key.Length / 8;
        var r = new byte[n][];
        for (var i = 0; i < n; i++) r[i] = key.AsSpan(i * 8, 8).ToArray();
        var a = new byte[] { 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6 };
        using var aes = Aes.Create();
        aes.Key = kek;
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        using var enc = aes.CreateEncryptor();
        var block = new byte[16];
        var output = new byte[16];
        for (var j = 0; j < 6; j++)
        {
            for (var i = 0; i < n; i++)
            {
                a.CopyTo(block, 0);
                r[i].CopyTo(block, 8);
                enc.TransformBlock(block, 0, 16, output, 0);
                Buffer.BlockCopy(output, 0, a, 0, 8);
                var t = (ulong)(n * j + i + 1);
                for (var b = 0; b < 8; b++) a[7 - b] ^= (byte)(t >> (8 * b));
                Buffer.BlockCopy(output, 8, r[i], 0, 8);
            }
        }
        var wrapped = new byte[8 + key.Length];
        a.CopyTo(wrapped, 0);
        for (var i = 0; i < n; i++) r[i].CopyTo(wrapped, 8 + i * 8);
        return wrapped;
    }
}
