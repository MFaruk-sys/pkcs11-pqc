using Kripta.Pkcs11;

namespace Kripta.Pkcs11.Tests;

internal static class TokenFixture
{
    public static Pkcs11Token? Open(TimeSpan? cryptoperiod = null)
    {
        var lib = Environment.GetEnvironmentVariable("PKCS11_LIB");
        var pin = Environment.GetEnvironmentVariable("PKCS11_USER_PIN");
        if (string.IsNullOrWhiteSpace(lib) || string.IsNullOrWhiteSpace(pin) || !File.Exists(lib)) return null;
        return new Pkcs11Token(new TokenOptions
        {
            LibraryPath = lib,
            TokenLabel = Environment.GetEnvironmentVariable("PKCS11_TOKEN_LABEL") ?? "kripta",
            UserPin = pin,
            DefaultCryptoperiod = cryptoperiod ?? TimeSpan.FromDays(365)
        });
    }

    public static string Suffix() => Guid.NewGuid().ToString("N")[..8];
}
