using System.Text.Json;

namespace Kripta.Pkcs11;

public static class Inventory
{
    public static object Cbom(IReadOnlyList<KeyInfo> keys, TokenInfo token)
    {
        var components = keys.Select(k => new Dictionary<string, object?>
        {
            ["type"] = "cryptographic-asset",
            ["name"] = k.Label,
            ["bom-ref"] = $"key:{k.Label}",
            ["cryptoProperties"] = new Dictionary<string, object?>
            {
                ["assetType"] = "related-crypto-material",
                ["algorithmProperties"] = new Dictionary<string, object?>
                {
                    ["primitive"] = Primitive(k.Algorithm),
                    ["parameterSetIdentifier"] = k.ParameterSet ?? k.Algorithm,
                    ["executionEnvironment"] = "hardware",
                    ["nistQuantumSecurityLevel"] = QuantumLevel(k.Algorithm)
                }
            }
        }).ToArray();

        return new Dictionary<string, object?>
        {
            ["bomFormat"] = "CycloneDX",
            ["specVersion"] = "1.6",
            ["version"] = 1,
            ["metadata"] = new Dictionary<string, object?>
            {
                ["timestamp"] = DateTimeOffset.UtcNow,
                ["component"] = new Dictionary<string, object?>
                {
                    ["type"] = "application",
                    ["name"] = "kripta-pkcs11",
                    ["version"] = "0.1.0"
                },
                ["properties"] = new[]
                {
                    new Dictionary<string, string> { ["name"] = "token.label", ["value"] = token.Label },
                    new Dictionary<string, string> { ["name"] = "cryptoki", ["value"] = token.CryptokiVersion }
                }
            },
            ["components"] = components
        };
    }

    public static object PqcReadiness(IReadOnlyList<KeyInfo> keys)
    {
        var vulnerable = keys.Where(k => IsQuantumVulnerable(k.Algorithm)).Select(k => k.Label).ToArray();
        var pq = keys.Where(k => IsPq(k.Algorithm)).Select(k => k.Label).ToArray();
        return new
        {
            generatedAt = DateTimeOffset.UtcNow,
            timeline = new
            {
                source = "NIST IR 8547 (final, 2026-10-27)",
                deprecateAfter = 2030,
                disallowAfter = 2035,
                note = "Quantum-vulnerable public-key algorithms are scheduled for deprecation after 2030 and disallowance after 2035."
            },
            quantumVulnerable = vulnerable,
            postQuantum = pq,
            hybridRecommended = vulnerable.Length > 0,
            ready = vulnerable.Length == 0 && pq.Length > 0
        };
    }

    public static bool IsQuantumVulnerable(string algorithm) =>
        algorithm.StartsWith("RSA", StringComparison.OrdinalIgnoreCase)
        || algorithm.StartsWith("ECDSA", StringComparison.OrdinalIgnoreCase)
        || algorithm.Equals("X25519", StringComparison.OrdinalIgnoreCase);

    public static bool IsPq(string algorithm) =>
        algorithm.StartsWith("ML-", StringComparison.OrdinalIgnoreCase)
        || algorithm.StartsWith("SLH-", StringComparison.OrdinalIgnoreCase);

    private static string Primitive(string algorithm) => algorithm switch
    {
        "AES-256" => "ae",
        var a when a.StartsWith("ML-KEM") => "kem",
        var a when a.StartsWith("RSA") || a.StartsWith("ECDSA") || a.StartsWith("ML-DSA") || a.StartsWith("SLH") => "signature",
        "X25519" => "key-agree",
        _ => "other"
    };

    private static int QuantumLevel(string algorithm) => algorithm switch
    {
        "ML-DSA-44" or "ML-KEM-512" => 1,
        "ML-DSA-65" or "ML-KEM-768" => 3,
        "ML-DSA-87" or "ML-KEM-1024" => 5,
        "AES-256" => 5,
        _ => 0
    };

    public static string ToJson(object value) => JsonSerializer.Serialize(value, new JsonSerializerOptions { WriteIndented = true });
}
