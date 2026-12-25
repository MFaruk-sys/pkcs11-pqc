namespace Kripta.Pkcs11;

public sealed record TokenInfo(
    string Label,
    string Manufacturer,
    string Model,
    string Serial,
    string CryptokiVersion,
    string LibraryDescription,
    IReadOnlyList<string> Mechanisms);

public sealed record KeyInfo(
    string Label,
    string Algorithm,
    string? ParameterSet,
    string Class,
    bool CanSign,
    bool CanVerify,
    bool CanEncrypt,
    bool CanDecrypt,
    bool CanWrap,
    bool CanUnwrap,
    bool CanEncapsulate,
    bool CanDecapsulate,
    string? StartDate,
    string? EndDate,
    string? CheckValue,
    string State);

public sealed record AesGcmResult(byte[] Nonce, byte[] Ciphertext, byte[] Tag);

public sealed record EncapsulateResult(byte[] Ciphertext, string SharedSecretLabel);

public sealed class TokenOptions
{
    public required string LibraryPath { get; init; }
    public string? TokenLabel { get; init; }
    public int? Slot { get; init; }
    public required string UserPin { get; init; }
    public AlgorithmPolicy Policy { get; init; } = AlgorithmPolicy.Default;
    public TimeSpan DefaultCryptoperiod { get; init; } = TimeSpan.FromDays(365);
}

public sealed class AlgorithmPolicy
{
    public HashSet<string> Allowed { get; init; } = new(StringComparer.OrdinalIgnoreCase)
    {
        "AES-256", "RSA-3072", "ECDSA-P256",
        "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
        "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
        "SLH-DSA-SHA2-128S", "X25519"
    };

    public int MinRsaBits { get; init; } = 3072;

    public static AlgorithmPolicy Default { get; } = new();

    public void EnsureAllowed(string algorithm)
    {
        if (!Allowed.Contains(algorithm))
        {
            throw new PolicyException($"Algorithm '{algorithm}' is not allowed by policy.");
        }
    }
}
