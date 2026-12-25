namespace Kripta.Pkcs11.Api;

public static class PqcCatalog
{
    public static object Sizes() => new
    {
        source = "FIPS 203, FIPS 204, FIPS 205 public key, ciphertext, and signature sizes in bytes.",
        rows = new object[]
        {
            new { algorithm = "ECDSA-P256", family = "classic", publicKey = 65, ciphertext = (int?)null, signature = 64, sharedSecret = (int?)null },
            new { algorithm = "RSA-3072", family = "classic", publicKey = 384, ciphertext = (int?)null, signature = 384, sharedSecret = (int?)null },
            new { algorithm = "X25519", family = "classic", publicKey = 32, ciphertext = (int?)null, signature = (int?)null, sharedSecret = 32 },
            new { algorithm = "ML-DSA-44", family = "pqc", publicKey = 1312, ciphertext = (int?)null, signature = 2420, sharedSecret = (int?)null },
            new { algorithm = "ML-DSA-65", family = "pqc", publicKey = 1952, ciphertext = (int?)null, signature = 3309, sharedSecret = (int?)null },
            new { algorithm = "ML-DSA-87", family = "pqc", publicKey = 2592, ciphertext = (int?)null, signature = 4627, sharedSecret = (int?)null },
            new { algorithm = "ML-KEM-512", family = "pqc", publicKey = 800, ciphertext = 768, signature = (int?)null, sharedSecret = 32 },
            new { algorithm = "ML-KEM-768", family = "pqc", publicKey = 1184, ciphertext = 1088, signature = (int?)null, sharedSecret = 32 },
            new { algorithm = "ML-KEM-1024", family = "pqc", publicKey = 1568, ciphertext = 1568, signature = (int?)null, sharedSecret = 32 },
            new { algorithm = "SLH-DSA-SHA2-128S", family = "pqc", publicKey = 32, ciphertext = (int?)null, signature = 7856, sharedSecret = (int?)null }
        }
    };
}
