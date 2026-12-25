namespace Kripta.Pkcs11;

/// <summary>One cryptographic purpose per key. PCI DSS 3.6 / 3.7.</summary>
public static class KeyUsage
{
    public static string Purpose(string algorithm) => algorithm switch
    {
        "AES-256" => "encrypt",
        "RSA-3072" or "ECDSA-P256" or "ML-DSA-44" or "ML-DSA-65" or "ML-DSA-87" or "SLH-DSA-SHA2-128S" => "sign",
        "ML-KEM-512" or "ML-KEM-768" or "ML-KEM-1024" => "kem",
        "X25519" => "derive",
        _ => "unknown"
    };

    public static void Require(KeyInfo key, string operation)
    {
        var allowed = operation switch
        {
            "sign" or "verify" => Purpose(key.Algorithm) == "sign",
            "encrypt" or "decrypt" or "wrap" or "unwrap" => Purpose(key.Algorithm) == "encrypt",
            "encapsulate" or "decapsulate" => Purpose(key.Algorithm) == "kem",
            "derive" => Purpose(key.Algorithm) == "derive",
            _ => false
        };
        var flagged = operation switch
        {
            "sign" => key.CanSign,
            "verify" => key.CanVerify,
            "encrypt" => key.CanEncrypt,
            "decrypt" => key.CanDecrypt,
            "wrap" => key.CanWrap,
            "unwrap" => key.CanUnwrap,
            "encapsulate" => key.CanEncapsulate,
            "decapsulate" => key.CanDecapsulate,
            "derive" => Purpose(key.Algorithm) == "derive",
            _ => false
        };
        if (!allowed || !flagged)
        {
            throw new PolicyException($"Key '{key.Label}' ({key.Algorithm}) is not permitted to {operation}.");
        }
    }

    public static bool MatchesPurpose(KeyInfo key) => Purpose(key.Algorithm) switch
    {
        "encrypt" => key.CanEncrypt && key.CanDecrypt && key.CanWrap && key.CanUnwrap && !key.CanSign && !key.CanVerify && !key.CanEncapsulate && !key.CanDecapsulate,
        "sign" => key.CanSign && key.CanVerify && !key.CanEncrypt && !key.CanDecrypt && !key.CanWrap && !key.CanUnwrap && !key.CanEncapsulate && !key.CanDecapsulate,
        "kem" => key.CanEncapsulate && key.CanDecapsulate && !key.CanSign && !key.CanVerify && !key.CanEncrypt && !key.CanDecrypt && !key.CanWrap && !key.CanUnwrap,
        "derive" => !key.CanSign && !key.CanVerify && !key.CanEncrypt && !key.CanDecrypt && !key.CanEncapsulate && !key.CanDecapsulate,
        _ => false
    };
}
