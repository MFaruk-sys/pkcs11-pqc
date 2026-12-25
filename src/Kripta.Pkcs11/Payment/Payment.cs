using System.Buffers.Binary;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Kripta.Pkcs11.Payment;

/// <summary>
/// TEST/DEMO ONLY. A software token or simulator is not a payment HSM or PCI PTS device.
/// Swap this interface for a real Thales payShield by changing host and port.
/// </summary>
public interface IPaymentHsm
{
    string Mode { get; }
    Task<string> DiagnosticsAsync(CancellationToken ct = default);
    Task<(string CvkA, string CvkB)> GenerateCvkPairAsync(CancellationToken ct = default);
    Task<string> GenerateCvvAsync(string cvkA, string cvkB, string pan, string expiry, string serviceCode, CancellationToken ct = default);
    Task<bool> VerifyCvvAsync(string cvkA, string cvkB, string pan, string expiry, string serviceCode, string cvv, CancellationToken ct = default);
    Task<(string Tpk, string Zpk)> GeneratePinKeysAsync(CancellationToken ct = default);
    Task<string> TranslatePinAsync(string tpk, string zpk, string encryptedPinBlock, string pan12, string srcFormat, string dstFormat, CancellationToken ct = default);
    Task<(string Bdk, string Zpk)> GenerateDukptKeysAsync(CancellationToken ct = default);
    Task<string> TranslateDukptPinAsync(string bdk, string ksn, string encryptedPinBlock, string zpk, string pan12, string srcFormat, string dstFormat, CancellationToken ct = default);
    Task<string> GeneratePvvAsync(string pan, string pin, int pvki, CancellationToken ct = default);
    Task<bool> VerifyPvvAsync(string pan, string pin, int pvki, string pvv, CancellationToken ct = default);
    string BuildPinBlock(string pin, string pan, string format);
}

public sealed class PaymentOptions
{
    public string Host { get; init; } = "127.0.0.1";
    public int Port { get; init; } = 1500;
}

/// <summary>TEST/DEMO ONLY host client for PayShieldSim or a real payShield TCP port.</summary>
public sealed class PayShieldPaymentHsm : IPaymentHsm
{
    private readonly PaymentOptions _options;
    public PayShieldPaymentHsm(PaymentOptions options) => _options = options;
    public string Mode => "TEST/DEMO ONLY payShield TCP";

    public async Task<string> DiagnosticsAsync(CancellationToken ct = default)
        => (await SendAsync("NC", "", ct)).Fields;

    public async Task<(string CvkA, string CvkB)> GenerateCvkPairAsync(CancellationToken ct = default)
    {
        var fields = (await SendAsync("AS", "U", ct)).Fields;
        var a = ReadBlob(fields);
        var b = ReadBlob(fields[a.Length..]);
        return (a, b);
    }

    public async Task<string> GenerateCvvAsync(string cvkA, string cvkB, string pan, string expiry, string serviceCode, CancellationToken ct = default)
    {
        ValidatePan(pan);
        var req = cvkA + cvkB + pan.Length.ToString("00") + pan + expiry + serviceCode + "0";
        return (await SendAsync("CW", req, ct)).Fields;
    }

    public async Task<bool> VerifyCvvAsync(string cvkA, string cvkB, string pan, string expiry, string serviceCode, string cvv, CancellationToken ct = default)
    {
        var req = cvkA + cvkB + pan.Length.ToString("00") + pan + expiry + serviceCode + "0" + cvv;
        var resp = await SendAsync("CY", req, ct, throwOnError: false);
        return resp.Error == "00";
    }

    public async Task<(string Tpk, string Zpk)> GeneratePinKeysAsync(CancellationToken ct = default)
    {
        var tpk = ReadBlob((await SendAsync("A0", "002U", ct)).Fields);
        var zpk = ReadBlob((await SendAsync("A0", "001U", ct)).Fields);
        return (tpk, zpk);
    }

    public async Task<string> TranslatePinAsync(string tpk, string zpk, string encryptedPinBlock, string pan12, string srcFormat, string dstFormat, CancellationToken ct = default)
        => (await SendAsync("CA", tpk + zpk + encryptedPinBlock + pan12 + srcFormat + dstFormat, ct)).Fields;

    public async Task<(string Bdk, string Zpk)> GenerateDukptKeysAsync(CancellationToken ct = default)
    {
        var bdk = ReadBlob((await SendAsync("A0", "008U", ct)).Fields);
        var zpk = ReadBlob((await SendAsync("A0", "001U", ct)).Fields);
        return (bdk, zpk);
    }

    public async Task<string> TranslateDukptPinAsync(string bdk, string ksn, string encryptedPinBlock, string zpk, string pan12, string srcFormat, string dstFormat, CancellationToken ct = default)
        => (await SendAsync("CI", bdk + ksn + encryptedPinBlock + zpk + pan12 + srcFormat + dstFormat, ct)).Fields;

    public Task<string> GeneratePvvAsync(string pan, string pin, int pvki, CancellationToken ct = default)
        => Task.FromResult(LocalPayment.Pvv(pan, pin, pvki, LocalPayment.DemoPvk));

    public Task<bool> VerifyPvvAsync(string pan, string pin, int pvki, string pvv, CancellationToken ct = default)
        => Task.FromResult(CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(LocalPayment.Pvv(pan, pin, pvki, LocalPayment.DemoPvk)),
            Encoding.ASCII.GetBytes(pvv)));

    public string BuildPinBlock(string pin, string pan, string format) => LocalPayment.PinBlock(pin, pan, format);

    /// <summary>
    /// TEST/DEMO ONLY. PayShieldSim never returns clear keys, so smoke tests unwrap simulator
    /// blobs with the published deterministic test LMK to build encrypted PIN blocks.
    /// A real payShield path receives PIN blocks already encrypted by the terminal.
    /// </summary>
    public static byte[] DecryptSimulatorBlob(string blob) => PayShieldSimTestLmk.Decrypt(blob);

    private async Task<(string Error, string Fields)> SendAsync(string command, string fields, CancellationToken ct, bool throwOnError = true)
    {
        using var client = new TcpClient { NoDelay = true };
        await client.ConnectAsync(_options.Host, _options.Port, ct);
        await using var stream = client.GetStream();
        var header = "0000"u8.ToArray();
        var body = new byte[header.Length + 2 + fields.Length];
        header.CopyTo(body, 0);
        Encoding.ASCII.GetBytes(command).CopyTo(body, 4);
        Encoding.ASCII.GetBytes(fields).CopyTo(body, 6);
        var frame = new byte[body.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)body.Length);
        body.CopyTo(frame, 2);
        await stream.WriteAsync(frame, ct);
        var lenBuf = await ReadExact(stream, 2, ct);
        var len = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
        var resp = await ReadExact(stream, len, ct);
        var error = Encoding.ASCII.GetString(resp, 6, 2);
        var payload = Encoding.ASCII.GetString(resp, 8, resp.Length - 8);
        if (throwOnError && error != "00") throw new InvalidOperationException($"TEST/DEMO payShield error {error}.");
        return (error, payload);
    }

    private static async Task<byte[]> ReadExact(NetworkStream stream, int len, CancellationToken ct)
    {
        var buf = new byte[len];
        var off = 0;
        while (off < len)
        {
            var n = await stream.ReadAsync(buf.AsMemory(off, len - off), ct);
            if (n == 0) throw new EndOfStreamException();
            off += n;
        }
        return buf;
    }

    internal static string ReadBlob(string fields)
    {
        if (fields.Length < 12) throw new InvalidOperationException("Key blob missing.");
        var cipherHexLen = int.Parse(fields.AsSpan(8, 4));
        return fields[..(12 + cipherHexLen)];
    }

    private static void ValidatePan(string pan)
    {
        if (pan.Length is < 12 or > 19 || !pan.All(char.IsDigit)) throw new PolicyException("PAN must be 12-19 digits.");
    }
}

/// <summary>TEST/DEMO ONLY gaps that PayShieldSim does not implement: format 4, PVV, AES-DUKPT, TR-31.</summary>
public static class LocalPayment
{
    public static readonly byte[] DemoPvk = Convert.FromHexString("0123456789ABCDEFFEDCBA9876543210");

    public static string PinBlock(string pin, string pan, string format)
    {
        if (pin.Length is < 4 or > 12 || !pin.All(char.IsDigit)) throw new PolicyException("PIN must be 4-12 digits.");
        var pan12 = Pan12(pan);
        return format switch
        {
            "0" or "00" => Convert.ToHexString(Iso0(pin, pan12)),
            "1" or "01" => Convert.ToHexString(Iso1(pin)),
            "3" or "03" => Convert.ToHexString(Iso3(pin, pan12)),
            "4" or "04" => Convert.ToHexString(Iso4(pin, pan)),
            _ => throw new PolicyException("PIN block format must be 0, 1, 3 or 4.")
        };
    }

    public static string Pvv(string pan, string pin, int pvki, byte[] pvk)
    {
        if (pvki is < 0 or > 9) throw new PolicyException("PVKI must be 0-9.");
        var pan12 = Pan12(pan);
        var block = Convert.FromHexString((pan12 + pvki + pin.PadRight(4, '0')[..4] + "000").PadRight(16, '0')[..16]);
        using var tdes = TripleDES.Create();
        tdes.Key = pvk;
        tdes.Mode = CipherMode.ECB;
        tdes.Padding = PaddingMode.None;
        var enc = tdes.CreateEncryptor().TransformFinalBlock(block, 0, 8);
        var hex = Convert.ToHexString(enc);
        var digits = new string(hex.Where(char.IsDigit).Concat(hex.Where(c => c is >= 'A' and <= 'F').Select(c => (char)('0' + c - 'A'))).ToArray());
        return digits[..4];
    }

    public static byte[] Iso0(string pin, string pan12)
    {
        var pinField = Convert.FromHexString("0" + pin.Length.ToString("X") + pin.PadRight(14, 'F'));
        var panField = Convert.FromHexString("0000" + pan12);
        return Xor(pinField, panField);
    }

    public static byte[] Iso1(string pin) => Convert.FromHexString("1" + pin.Length.ToString("X") + pin.PadRight(14, 'F'));

    public static byte[] Iso3(string pin, string pan12)
    {
        var pinField = Convert.FromHexString("3" + pin.Length.ToString("X") + pin.PadRight(14, 'A'));
        return Xor(pinField, Convert.FromHexString("0000" + pan12));
    }

    public static byte[] Iso4(string pin, string pan)
    {
        var pinField = new byte[16];
        pinField[0] = 0x4;
        pinField[0] |= 0; // control in high nibble already
        pinField[0] = (byte)(0x40 | pin.Length);
        for (var i = 0; i < pin.Length; i++)
        {
            var nibble = pin[i] - '0';
            var idx = 1 + i / 2;
            if (i % 2 == 0) pinField[idx] = (byte)(nibble << 4);
            else pinField[idx] |= (byte)nibble;
        }
        for (var i = pin.Length; i < 14; i++)
        {
            var idx = 1 + i / 2;
            if (i % 2 == 0) pinField[idx] = 0xA0;
            else pinField[idx] |= 0x0A;
        }
        RandomNumberGenerator.Fill(pinField.AsSpan(8));
        var panField = new byte[16];
        var panDigits = pan.Length - 12;
        panField[0] = (byte)panDigits;
        var panHex = pan.PadRight(31, '0');
        for (var i = 0; i < 31 && i < pan.Length; i++)
        {
            var nibble = pan[i] - '0';
            var bit = 4 + i * 4;
            var idx = bit / 8;
            if (bit % 8 == 0) panField[idx] |= (byte)(nibble << 4);
            else panField[idx] |= (byte)nibble;
        }
        using var aes = Aes.Create();
        aes.Key = DemoPvk.Concat(DemoPvk).ToArray();
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        var enc = aes.CreateEncryptor().TransformFinalBlock(pinField, 0, 16);
        var x = Xor(enc, panField);
        return aes.CreateEncryptor().TransformFinalBlock(x, 0, 16);
    }

    public static string Pan12(string pan)
    {
        if (pan.Length < 13 || !pan.All(char.IsDigit)) throw new PolicyException("PAN must include a check digit.");
        return pan[^13..^1];
    }

    public static byte[] Xor(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        var r = new byte[a.Length];
        for (var i = 0; i < a.Length; i++) r[i] = (byte)(a[i] ^ b[i]);
        return r;
    }

    public static byte[] TdesEncrypt(byte[] key, byte[] data)
    {
        using var tdes = TripleDES.Create();
        tdes.Key = key;
        tdes.Mode = CipherMode.ECB;
        tdes.Padding = PaddingMode.None;
        return tdes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
    }

    public static byte[] TdesDecrypt(byte[] key, byte[] data)
    {
        using var tdes = TripleDES.Create();
        tdes.Key = key;
        tdes.Mode = CipherMode.ECB;
        tdes.Padding = PaddingMode.None;
        return tdes.CreateDecryptor().TransformFinalBlock(data, 0, data.Length);
    }

    /// <summary>TEST/DEMO ONLY AES DUKPT (X9.24-3 inspired derivation).</summary>
    public static byte[] AesDukptDerive(byte[] bdk, byte[] initialKeyId, uint counter)
    {
        if (bdk.Length != 16 || initialKeyId.Length != 8) throw new PolicyException("AES DUKPT expects a 16-byte BDK and 8-byte initial key ID.");
        var derivation = new byte[16];
        derivation[0] = 0x01;
        derivation[1] = 0x00; // key usage: PIN encryption
        derivation[2] = 0x00;
        derivation[3] = 0x02; // AES-128
        derivation[4] = 0x00;
        derivation[5] = 0x80;
        initialKeyId.CopyTo(derivation, 8);
        var key = AesEcb(bdk, derivation);
        for (uint bit = 1u << 31; bit != 0; bit >>= 1)
        {
            if ((counter & bit) == 0) continue;
            BinaryPrimitives.WriteUInt32BigEndian(derivation.AsSpan(12), counter & ~(bit - 1));
            key = AesEcb(key, derivation);
        }
        return key;
    }

    private static byte[] AesEcb(byte[] key, byte[] block)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        return aes.CreateEncryptor().TransformFinalBlock(block, 0, 16);
    }
}

/// <summary>TEST/DEMO ONLY reconstruction of PayShieldSim deterministic LMKs.</summary>
internal static class PayShieldSimTestLmk
{
    public static byte[] Decrypt(string blob)
    {
        var scheme = blob[0];
        var keyType = blob[1..4];
        var pair = blob[4..6];
        var variant = Convert.ToByte(blob[6..8], 16);
        var cipherLen = int.Parse(blob.AsSpan(8, 4));
        var cipher = Convert.FromHexString(blob.Substring(12, cipherLen));
        var lmk = Pair(pair);
        lmk[0] ^= variant;
        lmk[8] ^= variant;
        OddParity(lmk);
        if (scheme is 'U' or 'T') return LocalPayment.TdesDecrypt(lmk, cipher);
        throw new PolicyException("Only TDES simulator blobs are unwrapped in TEST mode.");
    }

    // Pair() matches PayShieldSim TestLmkStore.

    private static byte[] Pair(string id)
    {
        var seed = Encoding.ASCII.GetBytes("PayShieldSim-Test-LMK-" + id);
        var key = SHA256.HashData(seed)[..16];
        OddParity(key);
        if (key[..8].SequenceEqual(key[8..]))
        {
            key[15] ^= 0xF0;
            OddParity(key);
        }
        return key;
    }

    private static void OddParity(Span<byte> bytes)
    {
        for (var i = 0; i < bytes.Length; i++)
        {
            var b = (byte)(bytes[i] & 0xFE);
            bytes[i] = (byte)(System.Numerics.BitOperations.PopCount(b) % 2 == 0 ? b | 1 : b);
        }
    }
}
