using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kripta.Pkcs11;
using Kripta.Pkcs11.Api;
using Kripta.Pkcs11.Payment;
using Microsoft.AspNetCore.Http.Features;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(o => o.Limits.MaxRequestBodySize = 64 * 1024);
builder.Services.AddOpenApi();

var pin = ReadSecret("PKCS11_USER_PIN", "PKCS11_USER_PIN_FILE");
var apiKey = ReadSecret("API_KEY", "API_KEY_FILE");
if (string.IsNullOrWhiteSpace(pin) || string.IsNullOrWhiteSpace(apiKey))
{
    throw new InvalidOperationException("PKCS11 user PIN and API key secrets are required.");
}

var token = new Pkcs11Token(new TokenOptions
{
    LibraryPath = Environment.GetEnvironmentVariable("PKCS11_LIB") ?? "/usr/local/lib/softhsm/libsofthsm2.so",
    TokenLabel = Environment.GetEnvironmentVariable("PKCS11_TOKEN_LABEL") ?? "kripta",
    UserPin = pin
});
var audit = new AuditLog(Environment.GetEnvironmentVariable("AUDIT_PATH") ?? "/var/lib/kripta/audit.jsonl");
var payment = new PayShieldPaymentHsm(new PaymentOptions
{
    Host = Environment.GetEnvironmentVariable("PAYSHIELD_HOST") ?? "127.0.0.1",
    Port = int.TryParse(Environment.GetEnvironmentVariable("PAYSHIELD_PORT"), out var p) ? p : 1500
});
var pending = new Dictionary<string, DualControlRequest>(StringComparer.Ordinal);
var metrics = new OperationMetrics();
var flow = new RequestFlow();
var trials = new TrialRunner(token, audit, payment);
EnsureDemoKeys(token);
DemoInventory.Cleanup(token);

var app = builder.Build();
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
    ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
    ctx.Response.Headers["X-Frame-Options"] = "DENY";
    var pathForCsp = ctx.Request.Path.Value ?? "";
    ctx.Response.Headers["Content-Security-Policy"] = pathForCsp is "/docs"
        ? "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
        : "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'";
    ctx.Response.Headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
    var path = ctx.Request.Path.Value ?? "";
    var open = path is "/health" or "/metrics" or "/openapi.json" or "/docs" or "/" or "/index.html" || path.StartsWith("/favicon", StringComparison.Ordinal) || path.StartsWith("/assets/", StringComparison.Ordinal) || path.StartsWith("/images/", StringComparison.Ordinal);
    if (!open && path.StartsWith("/v1", StringComparison.Ordinal))
    {
        var presented = ctx.Request.Headers["X-Api-Key"].ToString();
        if (!FixedEquals(presented, apiKey))
        {
            ctx.Response.StatusCode = 401;
            await ctx.Response.WriteAsJsonAsync(new { error = "unauthorized" });
            return;
        }
    }
    await next();
});

app.UseDefaultFiles();
app.UseStaticFiles();
app.MapOpenApi("/openapi.json");
app.MapGet("/docs", () => Results.Content(DocsPage.Html, "text/html; charset=utf-8"));

app.MapGet("/health", () =>
{
    try
    {
        _ = token.GetTokenInfo();
        return Results.Ok(new { status = "ok" });
    }
    catch
    {
        return Results.Json(new { status = "unavailable" }, statusCode: 503);
    }
});

app.MapGet("/v1/token", (HttpContext ctx) => Audit(ctx, "token", null, () => token.GetTokenInfo()));
app.MapGet("/v1/keys", (HttpContext ctx) => Audit(ctx, "list", null, () => token.ListKeys()));
app.MapPost("/v1/keys", (HttpContext ctx, GenerateRequest req) => Audit(ctx, "generate", req.Label, () =>
    token.GenerateKey(req.Label, req.Algorithm, req.ParameterSet)));
app.MapGet("/v1/keys/{label}", (HttpContext ctx, string label) => Audit(ctx, "get", label, () => token.GetKey(label)));
app.MapDelete("/v1/keys/{label}", (HttpContext ctx, string label) => Audit(ctx, "destroy", label, () => { token.Destroy(label); return new { deleted = label }; }));
app.MapGet("/v1/keys/{label}/kcv", (HttpContext ctx, string label) => Audit(ctx, "kcv", label, () => new { label, kcv = token.GetKcv(label) }));

app.MapPost("/v1/keys/{label}/sign", (HttpContext ctx, string label, DataRequest req) => Audit(ctx, "sign", label, () =>
    new { signature = B64(token.Sign(label, B64D(req.Data), string.IsNullOrEmpty(req.Context) ? default : B64D(req.Context))) }));
app.MapPost("/v1/keys/{label}/verify", (HttpContext ctx, string label, VerifyRequest req) => Audit(ctx, "verify", label, () =>
    new { valid = token.Verify(label, B64D(req.Data), B64D(req.Signature), string.IsNullOrEmpty(req.Context) ? default : B64D(req.Context)) }));
app.MapPost("/v1/keys/{label}/encrypt", (HttpContext ctx, string label, DataRequest req) => Audit(ctx, "encrypt", label, () =>
{
    var r = token.Encrypt(label, B64D(req.Data), string.IsNullOrEmpty(req.Aad) ? default : B64D(req.Aad));
    return new { nonce = B64(r.Nonce), ciphertext = B64(r.Ciphertext), tag = B64(r.Tag) };
}));
app.MapPost("/v1/keys/{label}/decrypt", (HttpContext ctx, string label, DecryptRequest req) => Audit(ctx, "decrypt", label, () =>
    new { data = B64(token.Decrypt(label, new AesGcmResult(B64D(req.Nonce), B64D(req.Ciphertext), B64D(req.Tag)), string.IsNullOrEmpty(req.Aad) ? default : B64D(req.Aad))) }));
app.MapPost("/v1/keys/{label}/encapsulate", (HttpContext ctx, string label) => Audit(ctx, "encapsulate", label, () =>
{
    var r = token.Encapsulate(label);
    return new { ciphertext = B64(r.Ciphertext), sharedSecretLabel = r.SharedSecretLabel };
}));
app.MapPost("/v1/keys/{label}/decapsulate", (HttpContext ctx, string label, DecapRequest req) => Audit(ctx, "decapsulate", label, () =>
    new { sharedSecretLabel = token.Decapsulate(label, B64D(req.Ciphertext), req.SharedSecretLabel) }));
app.MapPost("/v1/keys/{label}/wrap", (HttpContext ctx, string label, WrapRequest req) => Audit(ctx, "wrap", label, () =>
    new { wrapped = B64(token.Wrap(label, req.KeyLabel)) }));
app.MapPost("/v1/unwrap", (HttpContext ctx, UnwrapRequest req) => Audit(ctx, "unwrap", req.NewLabel, () =>
    token.Unwrap(req.WrappingLabel, req.NewLabel, B64D(req.Wrapped), req.Algorithm ?? "AES-256")));

app.MapGet("/metrics", () => Results.Text(metrics.Prometheus(), "text/plain; version=0.0.4; charset=utf-8"));
app.MapGet("/v1/metrics", (HttpContext ctx) => Audit(ctx, "metrics", null, () => metrics.Snapshot()));
app.MapGet("/v1/monitor", async Task<IResult> (HttpContext ctx) => await AuditAsync(ctx, "monitor", null, async () =>
{
    object tokenHealth;
    try { tokenHealth = new { ok = true, info = token.GetTokenInfo() }; }
    catch (Exception ex) { tokenHealth = new { ok = false, error = ex.Message }; }
    object pay;
    try
    {
        var diagnostics = await payment.DiagnosticsAsync();
        pay = new { ok = true, mode = payment.Mode, diagnostics };
    }
    catch (Exception ex)
    {
        pay = new { ok = false, mode = payment.Mode, error = ex.Message };
    }
    var keys = token.ListKeys();
    return new
    {
        api = new { status = "ok", startedAt = metrics.StartedAt, uptimeSeconds = (DateTimeOffset.UtcNow - metrics.StartedAt).TotalSeconds },
        token = tokenHealth,
        payment = pay,
        keys = new { total = keys.Count, expired = keys.Count(k => k.State == "expired"), expiring = keys.Count(k => k.State == "expiring") },
        metrics = metrics.Snapshot()
    };
}));
app.MapGet("/v1/audit", (HttpContext ctx) => Audit(ctx, "audit-list", null, () =>
{
    DateTimeOffset? from = DateTimeOffset.TryParse(ctx.Request.Query["from"], out var f) ? f : null;
    DateTimeOffset? to = DateTimeOffset.TryParse(ctx.Request.Query["to"], out var t) ? t : null;
    var take = int.TryParse(ctx.Request.Query["take"], out var n) ? n : 200;
    return audit.Query(ctx.Request.Query["label"], ctx.Request.Query["operation"], ctx.Request.Query["result"], ctx.Request.Query["correlationId"], from, to, ctx.Request.Query["q"], take);
}));
app.MapGet("/v1/audit/verify", (HttpContext ctx) => Audit(ctx, "audit-verify", null, () =>
{
    var (ok, error) = audit.Verify();
    return new { ok, error };
}));
app.MapGet("/v1/trials/last", (HttpContext ctx) => Audit(ctx, "trials-last", null, () => (object?)trials.Last ?? new { empty = true }));
app.MapPost("/v1/trials/run", async Task<IResult> (HttpContext ctx) => await AuditAsync(ctx, "trials-run", null, async () => await trials.RunAsync()));
app.MapPost("/v1/keys/cleanup", (HttpContext ctx) => Audit(ctx, "cleanup", null, () => new { removed = DemoInventory.Cleanup(token) }));
app.MapGet("/v1/pqc/catalog", (HttpContext ctx) => Audit(ctx, "pqc-catalog", null, () => PqcCatalog.Sizes()));
app.MapPost("/v1/pqc/measure", (HttpContext ctx) => Audit(ctx, "pqc-measure", null, () =>
{
    var measured = Measure(token);
    DemoInventory.Cleanup(token);
    return measured;
}));
app.MapGet("/v1/policy", (HttpContext ctx) => Audit(ctx, "policy", null, () => new
{
    allowed = AlgorithmPolicy.Default.Allowed.OrderBy(x => x, StringComparer.Ordinal).ToArray(),
    minRsaBits = AlgorithmPolicy.Default.MinRsaBits,
    defaultCryptoperiodDays = 365,
    onePurposePerKey = true
}));
app.MapPost("/v1/demo/run", async Task<IResult> (HttpContext ctx) => await AuditAsync(ctx, "demo-run", null, async () => await RunDemo(token, payment)));
app.MapGet("/v1/events", async (HttpContext ctx) =>
{
    ctx.Features.Get<IHttpResponseBodyFeature>()?.DisableBuffering();
    ctx.Response.Headers.ContentType = "text/event-stream";
    ctx.Response.Headers.CacheControl = "no-cache";
    ctx.Response.Headers.Connection = "keep-alive";
    ctx.Response.Headers["X-Accel-Buffering"] = "no";
    var id = Guid.NewGuid();
    var reader = flow.Subscribe(id);
    try
    {
        await ctx.Response.WriteAsync(": connected\n\n", ctx.RequestAborted);
        await ctx.Response.Body.FlushAsync(ctx.RequestAborted);
        await foreach (var ev in reader.ReadAllAsync(ctx.RequestAborted))
        {
            await ctx.Response.WriteAsync("data: " + RequestFlow.Serialize(ev) + "\n\n", ctx.RequestAborted);
            await ctx.Response.Body.FlushAsync(ctx.RequestAborted);
        }
    }
    catch (OperationCanceledException)
    {
    }
    finally
    {
        flow.Unsubscribe(id);
    }
});
app.MapGet("/v1/inventory/cbom", (HttpContext ctx) => Audit(ctx, "cbom", null, () => Inventory.Cbom(token.ListKeys(), token.GetTokenInfo())));
app.MapGet("/v1/reports/pqc-readiness", (HttpContext ctx) => Audit(ctx, "pqc-report", null, () => Inventory.PqcReadiness(token.ListKeys())));

app.MapPost("/v1/hybrid/encapsulate", (HttpContext ctx, HybridEncReq req) => Audit(ctx, "hybrid-encapsulate", req.MlKemLabel, () =>
{
    var r = Hybrid.Encapsulate(token, req.MlKemLabel, req.X25519Label, req.PeerLabel ?? "peer-x25519");
    return new { ciphertext = B64(r.Ciphertext), sharedSecretLabel = r.SharedSecretLabel };
}));
app.MapPost("/v1/hybrid/decapsulate", (HttpContext ctx, HybridDecReq req) => Audit(ctx, "hybrid-decapsulate", req.MlKemLabel, () =>
    new { sharedSecretLabel = Hybrid.Decapsulate(token, req.MlKemLabel, req.X25519Label, B64D(req.Ciphertext), req.SharedSecretLabel) }));
app.MapPost("/v1/hybrid/sign", (HttpContext ctx, HybridSignReq req) => Audit(ctx, "hybrid-sign", req.MlDsaLabel, () =>
    new { signature = B64(Hybrid.SignComposite(token, req.MlDsaLabel, req.EcdsaLabel, B64D(req.Data))) }));
app.MapPost("/v1/hybrid/verify", (HttpContext ctx, HybridVerifyReq req) => Audit(ctx, "hybrid-verify", req.MlDsaLabel, () =>
    new { valid = Hybrid.VerifyComposite(token, req.MlDsaLabel, req.EcdsaLabel, B64D(req.Data), B64D(req.Signature)) }));

app.MapPost("/v1/keys/split", (HttpContext ctx, SplitRequest req) => Audit(ctx, "split", req.Label, () =>
{
    var secret = token.ExportSecret(req.Label);
    var parts = DualControl.Split(secret, req.N);
    CryptographicOperations.ZeroMemory(secret);
    return new { warning = "TEST/DEMO ONLY split of an extractable key.", components = parts };
}));
app.MapPost("/v1/dual-control", (HttpContext ctx, DualRequest req) => Audit(ctx, "dual-open", req.Label, () =>
{
    if (req.M < 1 || req.N < req.M || req.N > 9) throw new PolicyException("Invalid M-of-N.");
    var id = Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant();
    pending[id] = new DualControlRequest { Id = id, Label = req.Label, M = req.M, N = req.N };
    return pending[id];
}));
app.MapPost("/v1/dual-control/{id}/approve", (HttpContext ctx, string id, ApproveRequest req) => Audit(ctx, "dual-approve", id, () =>
{
    if (!pending.TryGetValue(id, out var item)) throw new PolicyException("Unknown request.");
    if (string.IsNullOrWhiteSpace(req.Actor) || req.Actor.Length > 64) throw new PolicyException("Actor required.");
    item.Approvals.Add(req.Actor);
    return new { item.Id, item.Label, approvals = item.Approvals.Count, item.M, complete = item.Complete };
}));

app.MapPost("/v1/tr31/wrap", (HttpContext ctx, Tr31WrapReq req) => Audit(ctx, "tr31-wrap", req.KbpkLabel, () =>
{
    var kbpk = token.ExportSecret(req.KbpkLabel);
    var key = token.ExportSecret(req.KeyLabel);
    var block = Tr31.Wrap(kbpk, key);
    CryptographicOperations.ZeroMemory(kbpk);
    CryptographicOperations.ZeroMemory(key);
    return new { warning = "TEST/DEMO ONLY", keyBlock = block };
}));
app.MapPost("/v1/tr31/unwrap", (HttpContext ctx, Tr31UnwrapReq req) => Audit(ctx, "tr31-unwrap", req.KbpkLabel, () =>
    new { warning = "TEST/DEMO ONLY", key = Convert.ToHexString(Tr31.Unwrap(token.ExportSecret(req.KbpkLabel), req.KeyBlock)) }));

app.MapGet("/v1/payment/health", async Task<IResult> (HttpContext ctx) => await AuditAsync(ctx, "payment-health", null, async () =>
{
    var diagnostics = await payment.DiagnosticsAsync();
    return new { warning = "TEST/DEMO ONLY", diagnostics };
}));
app.MapPost("/v1/payment/cvv", async Task<IResult> (HttpContext ctx, CvvRequest req) => await AuditAsync(ctx, "cvv", null, async () =>
{
    var pair = await payment.GenerateCvkPairAsync();
    var cvv = await payment.GenerateCvvAsync(pair.CvkA, pair.CvkB, req.Pan, req.Expiry, req.ServiceCode);
    var ok = await payment.VerifyCvvAsync(pair.CvkA, pair.CvkB, req.Pan, req.Expiry, req.ServiceCode, cvv);
    return new { warning = "TEST/DEMO ONLY", cvv, verified = ok };
}));
app.MapPost("/v1/payment/pin-block", (HttpContext ctx, PinBlockRequest req) => Audit(ctx, "pin-block", null, () =>
    new { warning = "TEST/DEMO ONLY", format = req.Format, block = payment.BuildPinBlock(req.Pin, req.Pan, req.Format) }));
app.MapPost("/v1/payment/pin-translate", async Task<IResult> (HttpContext ctx, PinTranslateRequest req) => await AuditAsync(ctx, "pin-translate", null, async () =>
{
    var keys = await payment.GeneratePinKeysAsync();
    var pan12 = LocalPayment.Pan12(req.Pan);
    var plain = LocalPayment.Iso0(req.Pin, pan12);
    var tpkClear = PayShieldPaymentHsm.DecryptSimulatorBlob(keys.Tpk);
    var encrypted = Convert.ToHexString(LocalPayment.TdesEncrypt(tpkClear, plain));
    CryptographicOperations.ZeroMemory(tpkClear);
    var translated = await payment.TranslatePinAsync(keys.Tpk, keys.Zpk, encrypted, pan12, "00", req.DestFormat ?? "00");
    return new { warning = "TEST/DEMO ONLY", translatedPinBlock = translated };
}));
app.MapPost("/v1/payment/dukpt", async Task<IResult> (HttpContext ctx, DukptRequest req) => await AuditAsync(ctx, "dukpt", null, async () =>
{
    var keys = await payment.GenerateDukptKeysAsync();
    var pan12 = LocalPayment.Pan12(req.Pan);
    var ksn = req.Ksn ?? "FFFF9876543210E00001";
    var bdkClear = PayShieldPaymentHsm.DecryptSimulatorBlob(keys.Bdk);
    var pinKey = DukptTdes(bdkClear, Convert.FromHexString(ksn));
    var encrypted = Convert.ToHexString(LocalPayment.TdesEncrypt(pinKey, LocalPayment.Iso0(req.Pin, pan12)));
    CryptographicOperations.ZeroMemory(bdkClear);
    CryptographicOperations.ZeroMemory(pinKey);
    var translated = await payment.TranslateDukptPinAsync(keys.Bdk, ksn, encrypted, keys.Zpk, pan12, "00", "00");
    var aes = Convert.ToHexString(LocalPayment.AesDukptDerive(RandomNumberGenerator.GetBytes(16), RandomNumberGenerator.GetBytes(8), 1));
    return new { warning = "TEST/DEMO ONLY", tdesTranslated = translated, aesDukptDemoKey = aes };
}));
app.MapPost("/v1/payment/pvv", async Task<IResult> (HttpContext ctx, PvvRequest req) => await AuditAsync(ctx, "pvv", null, async () =>
{
    var pvv = await payment.GeneratePvvAsync(req.Pan, req.Pin, req.Pvki);
    var ok = await payment.VerifyPvvAsync(req.Pan, req.Pin, req.Pvki, pvv);
    return new { warning = "TEST/DEMO ONLY", pvv, verified = ok };
}));

app.MapFallbackToFile("index.html");

app.Run();

IResult Audit(HttpContext ctx, string op, string? label, Func<object> action)
{
    var cid = ctx.Request.Headers["X-Correlation-Id"].FirstOrDefault() ?? Guid.NewGuid().ToString("N");
    ctx.Response.Headers["X-Correlation-Id"] = cid;
    var timer = new MetricTimer(metrics, op);
    PublishFlow(cid, op, label, "start", null, null);
    try
    {
        var result = action();
        audit.Append(Actor(ctx), op, label, "ok", cid);
        timer.Complete("ok");
        PublishFlow(cid, op, label, "done", timer.ElapsedMs, "ok");
        return Results.Ok(result);
    }
    catch (KeyNotFoundOnTokenException)
    {
        audit.Append(Actor(ctx), op, label, "not-found", cid);
        timer.Complete("not-found");
        PublishFlow(cid, op, label, "done", timer.ElapsedMs, "not-found");
        return Results.NotFound(new { error = "not found" });
    }
    catch (PolicyException ex)
    {
        audit.Append(Actor(ctx), op, label, "rejected", cid);
        timer.Complete("rejected");
        PublishFlow(cid, op, label, "done", timer.ElapsedMs, "rejected");
        return Results.BadRequest(new { error = ex.Message });
    }
    catch (Pkcs11Exception)
    {
        audit.Append(Actor(ctx), op, label, "error", cid);
        timer.Complete("error");
        PublishFlow(cid, op, label, "done", timer.ElapsedMs, "error");
        return Results.BadRequest(new { error = "token operation failed" });
    }
    catch (Exception)
    {
        audit.Append(Actor(ctx), op, label, "error", cid);
        timer.Complete("error");
        PublishFlow(cid, op, label, "done", timer.ElapsedMs, "error");
        return Results.BadRequest(new { error = "request failed" });
    }
}

async Task<IResult> AuditAsync(HttpContext ctx, string op, string? label, Func<Task<object>> action)
{
    var cid = ctx.Request.Headers["X-Correlation-Id"].FirstOrDefault() ?? Guid.NewGuid().ToString("N");
    ctx.Response.Headers["X-Correlation-Id"] = cid;
    var timer = new MetricTimer(metrics, op);
    PublishFlow(cid, op, label, "start", null, null);
    try
    {
        var result = await action();
        audit.Append(Actor(ctx), op, label, "ok", cid);
        timer.Complete("ok");
        PublishFlow(cid, op, label, "done", timer.ElapsedMs, "ok");
        return Results.Ok(result);
    }
    catch (Exception ex)
    {
        audit.Append(Actor(ctx), op, label, "error", cid);
        timer.Complete("error");
        PublishFlow(cid, op, label, "done", timer.ElapsedMs, "error");
        return Results.BadRequest(new { error = ex is PolicyException or InvalidOperationException ? ex.Message : "request failed" });
    }
}

void PublishFlow(string id, string op, string? label, string phase, double? latencyMs, string? result)
{
    string? algorithm = null;
    if (!string.IsNullOrWhiteSpace(label))
    {
        try { algorithm = token.GetKey(label).Algorithm; } catch (KeyNotFoundOnTokenException) { }
    }
    var family = RequestFlow.FamilyOf(op, algorithm);
    flow.Publish(new FlowEvent(id, op, algorithm, family, phase, RequestFlow.TargetOf(family), latencyMs, result));
}

static object Measure(Pkcs11Token token)
{
    var data = "measure"u8.ToArray();
    return new
    {
        measuredAt = DateTimeOffset.UtcNow,
        samples = new object[]
        {
            Time("ECDSA-P256", "sign", () => token.Sign("demo-ecdsa", data)),
            Time("RSA-3072", "sign", () => token.Sign("demo-rsa", data)),
            Time("ML-DSA-65", "sign", () => token.Sign("demo-mldsa", data)),
            Time("SLH-DSA-SHA2-128S", "sign", () => token.Sign("demo-slh", data)),
            Time("ML-KEM-768", "encapsulate", () => token.Encapsulate("demo-mlkem")),
            Time("AES-256", "encrypt", () => token.Encrypt("demo-aes", data))
        }
    };
}

static object Time(string algorithm, string operation, Action action)
{
    var watch = System.Diagnostics.Stopwatch.StartNew();
    action();
    return new { algorithm, operation, latencyMs = watch.Elapsed.TotalMilliseconds };
}

static async Task<object> RunDemo(Pkcs11Token token, PayShieldPaymentHsm payment)
{
    var data = "linkedin-demo"u8.ToArray();
    var steps = new List<object>();
    async Task Step(string name, Func<Task> action)
    {
        var watch = System.Diagnostics.Stopwatch.StartNew();
        await action();
        steps.Add(new { name, latencyMs = watch.Elapsed.TotalMilliseconds });
        await Task.Delay(350);
    }
    await Step("ML-KEM-768 encapsulate", () => { token.Encapsulate("demo-mlkem"); return Task.CompletedTask; });
    await Step("ML-DSA-65 sign", () => { token.Sign("demo-mldsa", data); return Task.CompletedTask; });
    await Step("SLH-DSA sign", () => { token.Sign("demo-slh", data); return Task.CompletedTask; });
    await Step("ECDSA-P256 sign", () => { token.Sign("demo-ecdsa", data); return Task.CompletedTask; });
    await Step("AES-256-GCM encrypt", () => { token.Encrypt("demo-aes", data); return Task.CompletedTask; });
    await Step("Hybrid encapsulate", () =>
    {
        Hybrid.Encapsulate(token, "demo-mlkem", "demo-x25519", "peer-demo-" + Guid.NewGuid().ToString("N")[..6]);
        return Task.CompletedTask;
    });
    await Step("PayShieldSim diagnostics", async () => { _ = await payment.DiagnosticsAsync(); });
    var removed = DemoInventory.Cleanup(token);
    return new { warning = "Demo sequence uses the live token. Temporary keys were removed.", steps, removed };
}

static void EnsureDemoKeys(Pkcs11Token token)
{
    foreach (var (label, algorithm) in DemoInventory.Seed)
    {
        try
        {
            var existing = token.GetKey(label);
            if (!KeyUsage.MatchesPurpose(existing))
            {
                token.Destroy(label);
                token.GenerateKey(label, algorithm);
            }
        }
        catch (KeyNotFoundOnTokenException) { token.GenerateKey(label, algorithm); }
    }
}

static string Actor(HttpContext ctx) => ctx.Request.Headers["X-Actor"].FirstOrDefault() ?? "api-key";
static string B64(byte[] data) => Convert.ToBase64String(data);
static byte[] B64D(string data) => Convert.FromBase64String(data);

static bool FixedEquals(string a, string b)
{
    var aa = Encoding.UTF8.GetBytes(a);
    var bb = Encoding.UTF8.GetBytes(b);
    return aa.Length == bb.Length && CryptographicOperations.FixedTimeEquals(aa, bb);
}

static string ReadSecret(string env, string fileEnv)
{
    var file = Environment.GetEnvironmentVariable(fileEnv);
    if (!string.IsNullOrWhiteSpace(file) && File.Exists(file)) return File.ReadAllText(file).Trim();
    return Environment.GetEnvironmentVariable(env)?.Trim() ?? "";
}

static byte[] DukptTdes(byte[] bdk, byte[] ksn)
{
    // Same TDES DUKPT derivation PayShieldSim uses, TEST/DEMO ONLY.
    var keyMask = Convert.FromHexString("C0C0C0C000000000C0C0C0C000000000");
    var pinMask = Convert.FromHexString("00000000000000FF00000000000000FF");
    var ksnReg = ksn[..8];
    ksnReg[7] &= 0xE0;
    var ipek = LocalPayment.TdesEncrypt(bdk, ksnReg).Concat(LocalPayment.TdesEncrypt(LocalPayment.Xor(bdk, keyMask), ksnReg)).ToArray();
    var counter = ((ksn[7] & 0x1F) << 16) | (ksn[8] << 8) | ksn[9];
    var key = ipek;
    var reg = ksn.ToArray();
    reg[7] &= 0xE0; reg[8] = 0; reg[9] = 0;
    for (var shift = 0x100000; shift > 0; shift >>= 1)
    {
        if ((counter & shift) == 0) continue;
        var value = ((reg[7] & 0x1F) << 16) | (reg[8] << 8) | reg[9] | shift;
        reg[7] = (byte)((reg[7] & 0xE0) | ((value >> 16) & 0x1F));
        reg[8] = (byte)(value >> 8);
        reg[9] = (byte)value;
        key = Nrkg(key, reg[^8..], keyMask);
    }
    return LocalPayment.Xor(key, pinMask);
}

static byte[] Nrkg(byte[] key, byte[] ksnReg, byte[] keyMask)
{
    var right = key[8..16];
    var enc = LocalPayment.TdesEncrypt(key, LocalPayment.Xor(right, ksnReg));
    var newRight = LocalPayment.Xor(enc, right);
    var masked = LocalPayment.Xor(key, keyMask);
    right = masked[8..16];
    enc = LocalPayment.TdesEncrypt(masked, LocalPayment.Xor(right, ksnReg));
    var newLeft = LocalPayment.Xor(enc, right);
    return newLeft.Concat(newRight).ToArray();
}

static class DocsPage
{
    public const string Html = """
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kripta PKCS#11 API</title>
<style>
:root{--teal:#0f766e;--ink:#134e4a;--bg:#f4fbfa;--line:#d5ebe7}
body{margin:0;font-family:"Segoe UI",system-ui,sans-serif;background:var(--bg);color:var(--ink)}
header{background:var(--teal);color:#fff;padding:1.1rem 1.5rem}
main{max-width:980px;margin:0 auto;padding:1.5rem}
.card{background:#fff;border:1px solid var(--line);border-radius:14px;padding:1rem 1.2rem;margin:1rem 0}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:.55rem .4rem;border-bottom:1px solid var(--line);font-size:.92rem}
code{background:#ecfdf5;padding:.1rem .35rem;border-radius:6px}
.muted{color:#5b7c78}
</style></head>
<body>
<header><strong>Kripta PKCS#11 API</strong><div class="muted" style="color:#d1fae5">OpenAPI catalog</div></header>
<main>
<div class="card"><p>Send <code>X-Api-Key</code> on <code>/v1</code> routes. <a href="/openapi.json">/openapi.json</a> · <a href="/">Console</a> · <a href="/metrics">/metrics</a></p></div>
<div class="card"><table><thead><tr><th>Method</th><th>Path</th></tr></thead><tbody id="rows"><tr><td colspan="2">Loading…</td></tr></tbody></table></div>
</main>
<script>
fetch('/openapi.json').then(r=>r.json()).then(j=>{
  const rows=[];
  for (const [p,ops] of Object.entries(j.paths||{})) for (const m of Object.keys(ops)) rows.push(`<tr><td><code>${m.toUpperCase()}</code></td><td>${p}</td></tr>`);
  document.getElementById('rows').innerHTML=rows.join('')||'<tr><td colspan="2">No paths</td></tr>';
}).catch(e=>document.getElementById('rows').innerHTML=`<tr><td colspan="2">${e}</td></tr>`);
</script></body></html>
""";
}

record GenerateRequest(string Label, string Algorithm, string? ParameterSet);
record DataRequest(string Data, string? Context, string? Aad);
record VerifyRequest(string Data, string Signature, string? Context);
record DecryptRequest(string Nonce, string Ciphertext, string Tag, string? Aad);
record DecapRequest(string Ciphertext, string? SharedSecretLabel);
record WrapRequest(string KeyLabel);
record UnwrapRequest(string WrappingLabel, string NewLabel, string Wrapped, string? Algorithm);
record HybridEncReq(string MlKemLabel, string X25519Label, string? PeerLabel);
record HybridDecReq(string MlKemLabel, string X25519Label, string Ciphertext, string SharedSecretLabel);
record HybridSignReq(string MlDsaLabel, string EcdsaLabel, string Data);
record HybridVerifyReq(string MlDsaLabel, string EcdsaLabel, string Data, string Signature);
record SplitRequest(string Label, int N);
record DualRequest(string Label, int M, int N);
record ApproveRequest(string Actor);
record Tr31WrapReq(string KbpkLabel, string KeyLabel);
record Tr31UnwrapReq(string KbpkLabel, string KeyBlock);
record CvvRequest(string Pan, string Expiry, string ServiceCode);
record PinBlockRequest(string Pin, string Pan, string Format);
record PinTranslateRequest(string Pin, string Pan, string? DestFormat);
record DukptRequest(string Pin, string Pan, string? Ksn);
record PvvRequest(string Pan, string Pin, int Pvki);
