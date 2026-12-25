using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Running;
using Kripta.Pkcs11;

BenchmarkSwitcher.FromAssembly(typeof(SignBench).Assembly).Run(args);

[MemoryDiagnoser]
public class SignBench
{
    private Pkcs11Token? _token;
    private readonly byte[] _data = "benchmark"u8.ToArray();

    [GlobalSetup]
    public void Setup()
    {
        var lib = Environment.GetEnvironmentVariable("PKCS11_LIB");
        var pin = Environment.GetEnvironmentVariable("PKCS11_USER_PIN");
        if (string.IsNullOrEmpty(lib) || string.IsNullOrEmpty(pin)) return;
        _token = new Pkcs11Token(new TokenOptions { LibraryPath = lib, TokenLabel = Environment.GetEnvironmentVariable("PKCS11_TOKEN_LABEL") ?? "kripta", UserPin = pin });
        try { _token.GetKey("bench-mldsa"); }
        catch (KeyNotFoundOnTokenException) { _token.GenerateKey("bench-mldsa", "ML-DSA-65"); }
        try { _token.GetKey("bench-aes"); }
        catch (KeyNotFoundOnTokenException) { _token.GenerateKey("bench-aes", "AES-256"); }
        try { _token.GetKey("bench-mlkem"); }
        catch (KeyNotFoundOnTokenException) { _token.GenerateKey("bench-mlkem", "ML-KEM-768"); }
    }

    [Benchmark]
    public byte[]? MlDsaSign() => _token?.Sign("bench-mldsa", _data);

    [Benchmark]
    public AesGcmResult? AesGcmEncrypt() => _token?.Encrypt("bench-aes", _data);

    [Benchmark]
    public EncapsulateResult? MlKemEncapsulate() => _token?.Encapsulate("bench-mlkem");
}
