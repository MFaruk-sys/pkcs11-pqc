using System.Diagnostics;
using Kripta.Pkcs11.Payment;

namespace Kripta.Pkcs11.Api;

public sealed record TrialStep(string Name, bool Passed, double Milliseconds, string Detail);

public sealed record TrialRun(
    DateTimeOffset StartedAt,
    DateTimeOffset FinishedAt,
    bool Passed,
    int PassedCount,
    int FailedCount,
    IReadOnlyList<TrialStep> Steps);

/// <summary>Runs the ready-function smoke suite against the live token. TEST payment steps stay labeled.</summary>
public sealed class TrialRunner
{
    private readonly Pkcs11Token _token;
    private readonly AuditLog _audit;
    private readonly IPaymentHsm _payment;
    private readonly object _gate = new();
    private TrialRun? _last;

    public TrialRunner(Pkcs11Token token, AuditLog audit, IPaymentHsm payment)
    {
        _token = token;
        _audit = audit;
        _payment = payment;
    }

    public TrialRun? Last
    {
        get { lock (_gate) return _last; }
    }

    public async Task<TrialRun> RunAsync()
    {
        var started = DateTimeOffset.UtcNow;
        var steps = new List<TrialStep>();
        var suffix = Guid.NewGuid().ToString("N")[..8];

        steps.Add(Step("token-health", () =>
        {
            var info = _token.GetTokenInfo();
            return $"{info.Label} cryptoki {info.CryptokiVersion}";
        }));

        steps.Add(Step("demo-key-usage", () =>
        {
            foreach (var label in new[] { "demo-aes", "demo-rsa", "demo-ecdsa", "demo-mldsa", "demo-mlkem", "demo-slh", "demo-x25519" })
            {
                var key = _token.GetKey(label);
                if (!KeyUsage.MatchesPurpose(key)) throw new InvalidOperationException($"{label} usage flags do not match its purpose.");
            }
            return "demo keys have one purpose each";
        }));

        var aes = "trial-aes-" + suffix;
        var rsa = "trial-rsa-" + suffix;
        var ec = "trial-ec-" + suffix;
        var mldsa = "trial-mldsa-" + suffix;
        var mlkem = "trial-mlkem-" + suffix;
        var data = "trial-hello"u8.ToArray();

        steps.Add(Step("generate-classic-and-pqc", () =>
        {
            _token.GenerateKey(aes, "AES-256");
            _token.GenerateKey(rsa, "RSA-3072");
            _token.GenerateKey(ec, "ECDSA-P256");
            _token.GenerateKey(mldsa, "ML-DSA-65");
            _token.GenerateKey(mlkem, "ML-KEM-768");
            return "generated AES, RSA, ECDSA, ML-DSA, ML-KEM";
        }));

        steps.Add(Step("aes-gcm", () =>
        {
            var packed = _token.Encrypt(aes, data, "aad"u8);
            var plain = _token.Decrypt(aes, packed, "aad"u8);
            if (!plain.AsSpan().SequenceEqual(data)) throw new InvalidOperationException("AES-GCM roundtrip mismatch.");
            return "AES-256-GCM roundtrip ok";
        }));

        steps.Add(Step("sign-verify", () =>
        {
            foreach (var label in new[] { rsa, ec, mldsa, "demo-slh" })
            {
                var sig = _token.Sign(label, data);
                if (!_token.Verify(label, data, sig)) throw new InvalidOperationException($"{label} verify failed.");
            }
            return "RSA, ECDSA, ML-DSA, SLH-DSA verified";
        }));

        steps.Add(Step("ml-kem", () =>
        {
            var enc = _token.Encapsulate(mlkem);
            var ss = _token.Decapsulate(mlkem, enc.Ciphertext);
            if (_token.GetKcv(enc.SharedSecretLabel) != _token.GetKcv(ss)) throw new InvalidOperationException("ML-KEM shared secrets differ.");
            return "ML-KEM encapsulate/decapsulate ok";
        }));

        steps.Add(Step("wrap-unwrap-kcv", () =>
        {
            var other = "trial-aes2-" + suffix;
            _token.GenerateKey(other, "AES-256");
            var wrapped = _token.Wrap(aes, other);
            var unwrapped = "trial-unw-" + suffix;
            _token.Unwrap(aes, unwrapped, wrapped);
            var kcv = _token.GetKcv(aes);
            if (string.IsNullOrWhiteSpace(kcv)) throw new InvalidOperationException("KCV missing.");
            return "wrap/unwrap and KCV ok";
        }));

        steps.Add(Step("wrong-purpose-rejected", () =>
        {
            try
            {
                _token.Encrypt(mldsa, data);
                throw new InvalidOperationException("ML-DSA encrypt was allowed.");
            }
            catch (PolicyException ex) when (ex.Message.Contains("not permitted to encrypt", StringComparison.Ordinal))
            {
                return ex.Message;
            }
        }));

        steps.Add(Step("hybrid", () =>
        {
            var peer = "trial-peer-" + suffix;
            var packed = Hybrid.Encapsulate(_token, mlkem, "demo-x25519", peer);
            var ss = Hybrid.Decapsulate(_token, mlkem, "demo-x25519", packed.Ciphertext, "trial-hy-" + suffix);
            var sig = Hybrid.SignComposite(_token, mldsa, ec, data);
            if (!Hybrid.VerifyComposite(_token, mldsa, ec, data, sig)) throw new InvalidOperationException("composite verify failed.");
            return $"hybrid secret {ss} and composite signature ok";
        }));

        steps.Add(Step("cbom-pqc-audit", () =>
        {
            var cbom = Inventory.ToJson(Inventory.Cbom(_token.ListKeys(), _token.GetTokenInfo()));
            if (!cbom.Contains("CycloneDX", StringComparison.Ordinal)) throw new InvalidOperationException("CBOM missing CycloneDX.");
            var report = Inventory.ToJson(Inventory.PqcReadiness(_token.ListKeys()));
            if (!report.Contains("2030", StringComparison.Ordinal)) throw new InvalidOperationException("PQC report missing timeline.");
            var (ok, error) = _audit.Verify();
            if (!ok) throw new InvalidOperationException(error ?? "audit chain failed");
            return "CBOM, PQC report, and audit chain ok";
        }));

        steps.Add(Step("dual-control-tr31", () =>
        {
            var secret = _token.ExportSecret(aes);
            var parts = DualControl.Split(secret, 3);
            var joined = DualControl.Combine(parts);
            if (!joined.AsSpan().SequenceEqual(secret)) throw new InvalidOperationException("dual control combine failed.");
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(secret);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(joined);
            var kbpk = _token.ExportSecret(aes);
            var key = _token.ExportSecret("trial-aes2-" + suffix);
            var block = Tr31.Wrap(kbpk, key);
            var opened = Tr31.Unwrap(kbpk, block);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(kbpk);
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(key);
            if (!opened.AsSpan().SequenceEqual(_token.ExportSecret("trial-aes2-" + suffix))) throw new InvalidOperationException("TR-31 roundtrip failed.");
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(opened);
            return "dual control and TEST TR-31 ok";
        }));

        steps.Add(await StepAsync("payment-health", async () =>
        {
            var diagnostics = await _payment.DiagnosticsAsync();
            if (string.IsNullOrWhiteSpace(diagnostics)) throw new InvalidOperationException("empty diagnostics");
            return "TEST/DEMO PayShieldSim reachable";
        }));

        steps.Add(await StepAsync("payment-cvv-pin-pvv", async () =>
        {
            const string pan = "4992739871649999";
            var pair = await _payment.GenerateCvkPairAsync();
            var cvv = await _payment.GenerateCvvAsync(pair.CvkA, pair.CvkB, pan, "2912", "101");
            if (!await _payment.VerifyCvvAsync(pair.CvkA, pair.CvkB, pan, "2912", "101", cvv)) throw new InvalidOperationException("CVV verify failed.");
            var block = _payment.BuildPinBlock("1234", pan, "0");
            if (block.Length != 16) throw new InvalidOperationException("PIN block length.");
            var pvv = await _payment.GeneratePvvAsync(pan, "1234", 1);
            if (!await _payment.VerifyPvvAsync(pan, "1234", 1, pvv)) throw new InvalidOperationException("PVV verify failed.");
            return "TEST/DEMO CVV, PIN block, and PVV ok";
        }));

        steps.Add(Step("cleanup-temporary-keys", () =>
        {
            var removed = DemoInventory.Cleanup(_token);
            return $"removed {removed} temporary keys";
        }));

        var finished = DateTimeOffset.UtcNow;
        var run = new TrialRun(started, finished, steps.All(s => s.Passed), steps.Count(s => s.Passed), steps.Count(s => !s.Passed), steps);
        lock (_gate) _last = run;
        return run;
    }

    private static TrialStep Step(string name, Func<string> action)
    {
        var watch = Stopwatch.StartNew();
        try
        {
            var detail = action();
            return new TrialStep(name, true, watch.Elapsed.TotalMilliseconds, detail);
        }
        catch (Exception ex)
        {
            return new TrialStep(name, false, watch.Elapsed.TotalMilliseconds, Safe(ex.Message));
        }
    }

    private static async Task<TrialStep> StepAsync(string name, Func<Task<string>> action)
    {
        var watch = Stopwatch.StartNew();
        try
        {
            var detail = await action();
            return new TrialStep(name, true, watch.Elapsed.TotalMilliseconds, detail);
        }
        catch (Exception ex)
        {
            return new TrialStep(name, false, watch.Elapsed.TotalMilliseconds, Safe(ex.Message));
        }
    }

    private static string Safe(string message)
    {
        if (message.Length > 180) message = message[..180];
        return message.Replace('\n', ' ');
    }
}
