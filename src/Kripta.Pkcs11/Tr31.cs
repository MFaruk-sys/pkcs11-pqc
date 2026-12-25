using System.Security.Cryptography;
using System.Text;

namespace Kripta.Pkcs11;

/// <summary>TEST/DEMO ONLY ANSI X9.143 / TR-31 version D wrap with an AES KBPK.</summary>
public static class Tr31
{
    public static string Wrap(ReadOnlySpan<byte> kbpk, ReadOnlySpan<byte> key, string usage = "D0", char algorithm = 'A', char mode = 'B')
    {
        if (kbpk.Length is not (16 or 24 or 32)) throw new PolicyException("KBPK must be AES-128/192/256.");
        var kbek = Derive(kbpk, 0x0000, kbpk.Length);
        var kbak = Derive(kbpk, 0x0001, kbpk.Length);
        var plain = new byte[2 + key.Length];
        plain[0] = (byte)(key.Length >> 8);
        plain[1] = (byte)key.Length;
        key.CopyTo(plain.AsSpan(2));
        var pad = (16 - (plain.Length % 16)) % 16;
        if (pad > 0) Array.Resize(ref plain, plain.Length + pad);
        RandomNumberGenerator.Fill(plain.AsSpan(2 + key.Length));
        var iv = RandomNumberGenerator.GetBytes(16);
        var cipher = AesCbc(kbek, iv, plain, encrypt: true);
        var headerLen = 16 + 32 + 32 + cipher.Length * 2; // header + MAC + IV + ciphertext, ASCII hex
        var header = $"D{headerLen:0000}{usage}{algorithm}{mode}00E0000";
        if (header.Length != 16) throw new InvalidOperationException("TR-31 header length.");
        var macInput = Encoding.ASCII.GetBytes(header).Concat(iv).Concat(cipher).ToArray();
        var mac = Cmac(kbak, macInput);
        CryptographicOperations.ZeroMemory(kbek);
        CryptographicOperations.ZeroMemory(kbak);
        return header + Convert.ToHexString(mac) + Convert.ToHexString(iv) + Convert.ToHexString(cipher);
    }

    public static byte[] Unwrap(ReadOnlySpan<byte> kbpk, string block)
    {
        if (block.Length < 16 + 32 + 32 || block[0] != 'D') throw new PolicyException("TR-31 version D block required.");
        var header = block[..16];
        var mac = Convert.FromHexString(block[16..48]);
        var rest = Convert.FromHexString(block[48..]);
        if (rest.Length < 32) throw new PolicyException("TR-31 payload too short.");
        var iv = rest[..16];
        var cipher = rest[16..];
        var kbek = Derive(kbpk, 0x0000, kbpk.Length);
        var kbak = Derive(kbpk, 0x0001, kbpk.Length);
        var macInput = Encoding.ASCII.GetBytes(header).Concat(iv).Concat(cipher).ToArray();
        var expect = Cmac(kbak, macInput);
        if (!CryptographicOperations.FixedTimeEquals(mac, expect)) throw new PolicyException("TR-31 MAC mismatch.");
        var plain = AesCbc(kbek, iv, cipher, encrypt: false);
        var keyLen = (plain[0] << 8) | plain[1];
        if (keyLen <= 0 || 2 + keyLen > plain.Length) throw new PolicyException("TR-31 key length invalid.");
        CryptographicOperations.ZeroMemory(kbek);
        CryptographicOperations.ZeroMemory(kbak);
        return plain.AsSpan(2, keyLen).ToArray();
    }

    private static byte[] Derive(ReadOnlySpan<byte> kbpk, ushort usage, int length)
    {
        // CMAC derivation: counter(1) || usage(2) || 0x00 || algo || length bits
        var algo = length switch { 16 => (byte)0x02, 24 => (byte)0x03, 32 => (byte)0x04, _ => throw new PolicyException("KBPK length.") };
        var blocks = (length + 15) / 16;
        var output = new byte[blocks * 16];
        for (var i = 1; i <= blocks; i++)
        {
            var input = new byte[] { (byte)i, (byte)(usage >> 8), (byte)usage, 0x00, 0x00, algo, (byte)((length * 8) >> 8), (byte)(length * 8) };
            Cmac(kbpk, input).CopyTo(output, (i - 1) * 16);
        }
        return output.AsSpan(0, length).ToArray();
    }

    private static byte[] AesCbc(byte[] key, byte[] iv, byte[] data, bool encrypt)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.IV = iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        using var t = encrypt ? aes.CreateEncryptor() : aes.CreateDecryptor();
        return t.TransformFinalBlock(data, 0, data.Length);
    }

    private static byte[] Cmac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        using var aes = Aes.Create();
        aes.Key = key.ToArray();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        aes.IV = new byte[16];
        var l = aes.CreateEncryptor().TransformFinalBlock(new byte[16], 0, 16);
        var k1 = Double(l);
        var k2 = Double(k1);
        var complete = data.Length > 0 && data.Length % 16 == 0;
        var last = new byte[16];
        var n = complete ? data.Length - 16 : data.Length - (data.Length % 16);
        if (complete) data.Slice(data.Length - 16, 16).CopyTo(last);
        else
        {
            data.Slice(n).CopyTo(last);
            last[data.Length % 16] = 0x80;
        }
        var sub = complete ? k1 : k2;
        for (var i = 0; i < 16; i++) last[i] ^= sub[i];
        var state = new byte[16];
        using var enc = aes.CreateEncryptor();
        for (var off = 0; off < n; off += 16)
        {
            for (var i = 0; i < 16; i++) state[i] ^= data[off + i];
            state = enc.TransformFinalBlock(state, 0, 16);
        }
        for (var i = 0; i < 16; i++) state[i] ^= last[i];
        return enc.TransformFinalBlock(state, 0, 16);
    }

    private static byte[] Double(byte[] input)
    {
        var output = new byte[16];
        var carry = 0;
        for (var i = 15; i >= 0; i--)
        {
            var b = input[i];
            output[i] = (byte)((b << 1) | carry);
            carry = (b & 0x80) == 0 ? 0 : 1;
        }
        if ((input[0] & 0x80) != 0) output[15] ^= 0x87;
        return output;
    }
}
