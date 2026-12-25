using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Kripta.Pkcs11.Native;

namespace Kripta.Pkcs11;

/// <summary>Ready PKCS#11 operations keyed by object label. Handles never leave this type.</summary>
public sealed unsafe class Pkcs11Token : IDisposable
{
    private static readonly byte[] P256 = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
    // SoftHSM generates X25519 with CKM_EC_EDWARDS_KEY_PAIR_GEN and PrintableString "curve25519".
    private static readonly byte[] X25519Params = [0x13, 0x0A, 0x63, 0x75, 0x72, 0x76, 0x65, 0x32, 0x35, 0x35, 0x31, 0x39];
    private static readonly byte[] RsaExp = [0x01, 0x00, 0x01];

    private readonly Session _session;
    private readonly TokenOptions _options;

    public Pkcs11Token(TokenOptions options)
    {
        _options = options;
        _session = new Session(options);
    }

    public TokenInfo GetTokenInfo() => _session.Call(_ => _session.ReadTokenInfo());

    public IReadOnlyList<KeyInfo> ListKeys() => _session.Call(s =>
    {
        var labels = new HashSet<string>(StringComparer.Ordinal);
        foreach (var handle in Find(s, null, null))
        {
            var label = GetUtf8(s, handle, Ck.Label);
            if (!string.IsNullOrEmpty(label)) labels.Add(label);
        }
        return labels.OrderBy(x => x, StringComparer.Ordinal).Select(l => ReadKey(s, l)).ToArray();
    });

    public KeyInfo GetKey(string label) => _session.Call(s => ReadKey(s, RequireLabel(label)));

    public KeyInfo GenerateKey(string label, string algorithm, string? parameterSet = null)
    {
        label = RequireLabel(label);
        var algo = Normalize(algorithm, parameterSet);
        _options.Policy.EnsureAllowed(algo);
        return _session.Call(s =>
        {
            if (Find(s, label, null).Length > 0) throw new PolicyException($"Key '{label}' already exists.");
            var start = DateTime.UtcNow;
            var end = start + _options.DefaultCryptoperiod;
            switch (algo)
            {
                case "AES-256":
                    GenerateAes(s, label, start, end);
                    break;
                case "RSA-3072":
                    GenerateRsa(s, label, start, end);
                    break;
                case "ECDSA-P256":
                    GenerateEc(s, label, Ck.EcKeyPairGen, Ck.KeyEc, P256, start, end);
                    break;
                case "X25519":
                    GenerateEc(s, label, Ck.EcEdwardsKeyPairGen, Ck.KeyEcEdwards, X25519Params, start, end);
                    break;
                case "ML-DSA-44":
                    GeneratePq(s, label, Ck.MlDsaKeyPairGen, Ck.KeyMlDsa, Ck.MlDsa44, sign: true, start, end);
                    break;
                case "ML-DSA-65":
                    GeneratePq(s, label, Ck.MlDsaKeyPairGen, Ck.KeyMlDsa, Ck.MlDsa65, sign: true, start, end);
                    break;
                case "ML-DSA-87":
                    GeneratePq(s, label, Ck.MlDsaKeyPairGen, Ck.KeyMlDsa, Ck.MlDsa87, sign: true, start, end);
                    break;
                case "ML-KEM-512":
                    GeneratePq(s, label, Ck.MlKemKeyPairGen, Ck.KeyMlKem, Ck.MlKem512, sign: false, start, end);
                    break;
                case "ML-KEM-768":
                    GeneratePq(s, label, Ck.MlKemKeyPairGen, Ck.KeyMlKem, Ck.MlKem768, sign: false, start, end);
                    break;
                case "ML-KEM-1024":
                    GeneratePq(s, label, Ck.MlKemKeyPairGen, Ck.KeyMlKem, Ck.MlKem1024, sign: false, start, end);
                    break;
                case "SLH-DSA-SHA2-128S":
                    GeneratePq(s, label, Ck.SlhDsaKeyPairGen, Ck.KeySlhDsa, Ck.SlhDsaSha2_128s, sign: true, start, end);
                    break;
                default:
                    throw new PolicyException($"Unsupported algorithm '{algorithm}'.");
            }
            return ReadKey(s, label);
        });
    }

    public void Destroy(string label) => _session.Call(s =>
    {
        var handles = Find(s, RequireLabel(label), null);
        if (handles.Length == 0) throw new KeyNotFoundOnTokenException(label);
        foreach (var h in handles) Session.Check(Cryptoki.C_DestroyObject(s, h), "C_DestroyObject");
    });

    public byte[] Sign(string label, ReadOnlySpan<byte> data, ReadOnlySpan<byte> context = default)
    {
        EnsureLive(label);
        KeyUsage.Require(GetKey(label), "sign");
        var payload = data.ToArray();
        var ctx = context.ToArray();
        return _session.Call(s =>
        {
            var key = FindOne(s, label, Ck.PrivateKey) ?? FindOne(s, label, Ck.SecretKey)
                ?? throw new KeyNotFoundOnTokenException(label);
            var info = ReadKey(s, label);
            using var mech = MechanismForSign(info, ctx);
            Session.Check(Cryptoki.C_SignInit(s, ref mech.Value, key), "C_SignInit");
            nuint len = 0;
            fixed (byte* d = payload)
            {
                Session.Check(Cryptoki.C_Sign(s, d, (nuint)payload.Length, null, ref len), "C_Sign");
                var sig = new byte[len];
                fixed (byte* o = sig)
                {
                    Session.Check(Cryptoki.C_Sign(s, d, (nuint)payload.Length, o, ref len), "C_Sign");
                }
                return sig.AsSpan(0, (int)len).ToArray();
            }
        });
    }

    public bool Verify(string label, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default)
    {
        EnsureLive(label);
        KeyUsage.Require(GetKey(label), "verify");
        var payload = data.ToArray();
        var sig = signature.ToArray();
        var ctx = context.ToArray();
        return _session.Call(s =>
        {
            var key = FindOne(s, label, Ck.PublicKey) ?? FindOne(s, label, Ck.SecretKey)
                ?? throw new KeyNotFoundOnTokenException(label);
            var info = ReadKey(s, label);
            using var mech = MechanismForSign(info, ctx);
            Session.Check(Cryptoki.C_VerifyInit(s, ref mech.Value, key), "C_VerifyInit");
            fixed (byte* d = payload)
            fixed (byte* g = sig)
            {
                var rv = Cryptoki.C_Verify(s, d, (nuint)payload.Length, g, (nuint)sig.Length);
                if (rv == Ck.SignatureInvalid) return false;
                Session.Check(rv, "C_Verify");
                return true;
            }
        });
    }

    public AesGcmResult Encrypt(string label, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad = default)
    {
        EnsureLive(label);
        var info = GetKey(label);
        KeyUsage.Require(info, "encrypt");
        if (info.Algorithm != "AES-256") throw new PolicyException("Encrypt currently supports AES-256-GCM.");
        if (!_session.HasMechanism(Ck.AesGcm)) throw new Pkcs11Exception("AES-GCM", Ck.MechanismInvalid);
        var pt = plaintext.ToArray();
        var ad = aad.ToArray();
        return _session.Call(s =>
        {
            var key = FindOne(s, label, Ck.SecretKey) ?? throw new KeyNotFoundOnTokenException(label);
            var nonce = new byte[12];
            RandomNumberGenerator.Fill(nonce);
            var output = Gcm(s, key, nonce, ad, pt, encrypt: true);
            return new AesGcmResult(nonce, output[..^16], output[^16..]);
        });
    }

    public byte[] Decrypt(string label, AesGcmResult packed, ReadOnlySpan<byte> aad = default)
    {
        EnsureLive(label);
        KeyUsage.Require(GetKey(label), "decrypt");
        var ad = aad.ToArray();
        var blob = packed.Ciphertext.Concat(packed.Tag).ToArray();
        return _session.Call(s =>
        {
            var key = FindOne(s, label, Ck.SecretKey) ?? throw new KeyNotFoundOnTokenException(label);
            return Gcm(s, key, packed.Nonce, ad, blob, encrypt: false);
        });
    }

    public EncapsulateResult Encapsulate(string publicLabel, string? sharedSecretLabel = null)
    {
        EnsureLive(publicLabel);
        KeyUsage.Require(GetKey(publicLabel), "encapsulate");
        var ssLabel = RequireLabel(sharedSecretLabel ?? $"{publicLabel}-ss-{Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant()}");
        return _session.Call(s =>
        {
            var pub = FindOne(s, publicLabel, Ck.PublicKey) ?? throw new KeyNotFoundOnTokenException(publicLabel);
            using var attrs = SecretTemplate(ssLabel, extractable: true);
            var mech = new CkMechanism { Mechanism = Ck.MlKem };
            nuint ctLen = 0;
            fixed (CkAttribute* t = attrs.Native)
            {
                Session.Check(Cryptoki.C_EncapsulateKey(s, ref mech, pub, t, (nuint)attrs.Native.Length, null, ref ctLen, out _), "C_EncapsulateKey");
                var ct = new byte[ctLen];
                nuint key;
                fixed (byte* c = ct)
                {
                    Session.Check(Cryptoki.C_EncapsulateKey(s, ref mech, pub, t, (nuint)attrs.Native.Length, c, ref ctLen, out key), "C_EncapsulateKey");
                }
                _ = key;
                return new EncapsulateResult(ct.AsSpan(0, (int)ctLen).ToArray(), ssLabel);
            }
        });
    }

    public string Decapsulate(string privateLabel, ReadOnlySpan<byte> ciphertext, string? sharedSecretLabel = null)
    {
        EnsureLive(privateLabel);
        KeyUsage.Require(GetKey(privateLabel), "decapsulate");
        var ssLabel = RequireLabel(sharedSecretLabel ?? $"{privateLabel}-ss-{Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant()}");
        var ct = ciphertext.ToArray();
        return _session.Call(s =>
        {
            var priv = FindOne(s, privateLabel, Ck.PrivateKey) ?? throw new KeyNotFoundOnTokenException(privateLabel);
            using var attrs = SecretTemplate(ssLabel, extractable: true);
            var mech = new CkMechanism { Mechanism = Ck.MlKem };
            fixed (CkAttribute* t = attrs.Native)
            fixed (byte* c = ct)
            {
                Session.Check(Cryptoki.C_DecapsulateKey(s, ref mech, priv, t, (nuint)attrs.Native.Length, c, (nuint)ct.Length, out _), "C_DecapsulateKey");
            }
            return ssLabel;
        });
    }

    public byte[] Wrap(string wrappingLabel, string keyLabel)
    {
        EnsureLive(wrappingLabel);
        EnsureLive(keyLabel);
        KeyUsage.Require(GetKey(wrappingLabel), "wrap");
        return _session.Call(s =>
        {
            var wrapping = FindOne(s, wrappingLabel, Ck.SecretKey) ?? throw new KeyNotFoundOnTokenException(wrappingLabel);
            var key = FindOne(s, keyLabel, Ck.SecretKey) ?? FindOne(s, keyLabel, Ck.PrivateKey)
                ?? throw new KeyNotFoundOnTokenException(keyLabel);
            var mechId = _session.HasMechanism(Ck.AesKeyWrapKwp) ? Ck.AesKeyWrapKwp : Ck.AesKeyWrap;
            var mech = new CkMechanism { Mechanism = mechId };
            nuint len = 0;
            Session.Check(Cryptoki.C_WrapKey(s, ref mech, wrapping, key, null, ref len), "C_WrapKey");
            var wrapped = new byte[len];
            fixed (byte* w = wrapped)
            {
                Session.Check(Cryptoki.C_WrapKey(s, ref mech, wrapping, key, w, ref len), "C_WrapKey");
            }
            return wrapped.AsSpan(0, (int)len).ToArray();
        });
    }

    public KeyInfo Unwrap(string wrappingLabel, string newLabel, ReadOnlySpan<byte> wrapped, string algorithm = "AES-256", bool sensitive = true)
    {
        EnsureLive(wrappingLabel);
        KeyUsage.Require(GetKey(wrappingLabel), "unwrap");
        newLabel = RequireLabel(newLabel);
        _options.Policy.EnsureAllowed(Normalize(algorithm, null));
        var blob = wrapped.ToArray();
        return _session.Call(s =>
        {
            if (Find(s, newLabel, null).Length > 0) throw new PolicyException($"Key '{newLabel}' already exists.");
            var wrapping = FindOne(s, wrappingLabel, Ck.SecretKey) ?? throw new KeyNotFoundOnTokenException(wrappingLabel);
            var mechId = _session.HasMechanism(Ck.AesKeyWrapKwp) ? Ck.AesKeyWrapKwp : Ck.AesKeyWrap;
            var mech = new CkMechanism { Mechanism = mechId };
            using var attrs = SecretTemplate(newLabel, extractable: true, sensitive);
            fixed (CkAttribute* t = attrs.Native)
            fixed (byte* w = blob)
            {
                Session.Check(Cryptoki.C_UnwrapKey(s, ref mech, wrapping, w, (nuint)blob.Length, t, (nuint)attrs.Native.Length, out _), "C_UnwrapKey");
            }
            return ReadKey(s, newLabel);
        });
    }

    public string GetKcv(string label)
    {
        label = RequireLabel(label);
        var local = _session.Call(s =>
        {
            var handle = FindOne(s, label, Ck.SecretKey) ?? throw new KeyNotFoundOnTokenException(label);
            var kcv = GetBytes(s, handle, Ck.CheckValue);
            if (kcv is { Length: > 0 }) return Convert.ToHexString(kcv);
            var value = GetBytes(s, handle, Ck.Value);
            if (value is { Length: > 0 })
            {
                var computed = DualControl.Kcv(value);
                CryptographicOperations.ZeroMemory(value);
                return computed;
            }
            return null;
        });
        if (local is not null) return local;
        var exported = ExportSecret(label);
        try { return DualControl.Kcv(exported); }
        finally { CryptographicOperations.ZeroMemory(exported); }
    }

    public byte[] GetPublicValue(string label) => _session.Call(s =>
    {
        var pub = FindOne(s, RequireLabel(label), Ck.PublicKey) ?? throw new KeyNotFoundOnTokenException(label);
        return GetBytes(s, pub, Ck.EcPoint) ?? GetBytes(s, pub, Ck.Value) ?? [];
    });

    public string DeriveX25519(string privateLabel, ReadOnlySpan<byte> peerPublic, string derivedLabel)
    {
        EnsureLive(privateLabel);
        KeyUsage.Require(GetKey(privateLabel), "derive");
        derivedLabel = RequireLabel(derivedLabel);
        var peer = peerPublic.ToArray();
        return _session.Call(s =>
        {
            var priv = FindOne(s, privateLabel, Ck.PrivateKey) ?? throw new KeyNotFoundOnTokenException(privateLabel);
            using var attrs = SecretTemplate(derivedLabel, extractable: true);
            attrs.Add(Attr.Ulong(Ck.ValueLen, 32));
            fixed (byte* p = peer)
            {
                var parms = new CkEcdh1Params
                {
                    Kdf = Ck.CkdNull,
                    PublicDataLen = (nuint)peer.Length,
                    PublicData = (nint)p
                };
                var mech = new CkMechanism { Mechanism = Ck.Ecdh1Derive, Parameter = (nint)(&parms), ParameterLen = (nuint)sizeof(CkEcdh1Params) };
                fixed (CkAttribute* t = attrs.Native)
                {
                    Session.Check(Cryptoki.C_DeriveKey(s, ref mech, priv, t, (nuint)attrs.Native.Length, out _), "C_DeriveKey");
                }
            }
            return derivedLabel;
        });
    }

    public byte[] ExportSecret(string label)
    {
        label = RequireLabel(label);
        try
        {
            return _session.Call(s =>
            {
                var handle = FindOne(s, label, Ck.SecretKey) ?? throw new KeyNotFoundOnTokenException(label);
                return GetBytes(s, handle, Ck.Value) ?? throw new Pkcs11Exception("CKA_VALUE", Ck.AttributeSensitive);
            });
        }
        catch (Pkcs11Exception ex) when (ex.Code == Ck.AttributeSensitive)
        {
            // Sensitive keys stay unreadable. TEST/DEMO export wraps, then unwraps a short-lived non-sensitive copy.
            var kek = "exp-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();
            var copy = "cpy-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();
            GenerateKey(kek, "AES-256");
            try
            {
                var wrapped = Wrap(kek, label);
                Unwrap(kek, copy, wrapped, sensitive: false);
                return _session.Call(s =>
                {
                    var handle = FindOne(s, copy, Ck.SecretKey) ?? throw new KeyNotFoundOnTokenException(copy);
                    return GetBytes(s, handle, Ck.Value) ?? throw new Pkcs11Exception("CKA_VALUE", Ck.AttributeSensitive);
                });
            }
            finally
            {
                try { Destroy(copy); } catch (KeyNotFoundOnTokenException) { }
                Destroy(kek);
            }
        }
    }

    public void Dispose() => _session.Dispose();

    private void EnsureLive(string label)
    {
        var key = GetKey(label);
        if (key.State == "expired") throw new PolicyException($"Key '{label}' is past its cryptoperiod.");
    }

    private KeyInfo ReadKey(nuint s, string label)
    {
        var handles = Find(s, label, null);
        if (handles.Length == 0) throw new KeyNotFoundOnTokenException(label);
        nuint pub = 0, priv = 0, secret = 0;
        foreach (var h in handles)
        {
            var cls = GetUlong(s, h, Ck.Class);
            if (cls == Ck.PublicKey) pub = h;
            else if (cls == Ck.PrivateKey) priv = h;
            else if (cls == Ck.SecretKey) secret = h;
        }
        var main = secret != 0 ? secret : priv != 0 ? priv : pub;
        var keyType = GetUlong(s, main, Ck.KeyType);
        var param = TryUlong(s, main != 0 ? main : handles[0], Ck.ParameterSet);
        if (param is null && pub != 0) param = TryUlong(s, pub, Ck.ParameterSet);
        var algo = AlgorithmName(keyType, param, secret != 0 ? GetUlong(s, secret, Ck.ValueLen) : 0);
        var start = FormatDate(GetBytes(s, main, Ck.StartDate));
        var end = FormatDate(GetBytes(s, main, Ck.EndDate));
        var state = "active";
        if (end is not null && DateTime.TryParse(end, out var endDate) && endDate.Date < DateTime.UtcNow.Date) state = "expired";
        else if (end is not null && DateTime.TryParse(end, out endDate) && endDate.Date <= DateTime.UtcNow.Date.AddDays(30)) state = "expiring";
        string? kcv = null;
        if (secret != 0)
        {
            var raw = GetBytes(s, secret, Ck.CheckValue);
            if (raw is { Length: > 0 }) kcv = Convert.ToHexString(raw);
        }
        return new KeyInfo(
            label, algo, param is null ? null : ParamName(keyType, param.Value),
            secret != 0 ? "secret" : "pair",
            GetBool(s, priv != 0 ? priv : secret, Ck.Sign),
            GetBool(s, pub != 0 ? pub : secret, Ck.Verify),
            GetBool(s, pub != 0 ? pub : secret, Ck.Encrypt),
            GetBool(s, priv != 0 ? priv : secret, Ck.Decrypt),
            GetBool(s, secret, Ck.Wrap),
            GetBool(s, secret, Ck.Unwrap),
            GetBool(s, pub, Ck.Encapsulate),
            GetBool(s, priv, Ck.Decapsulate),
            start, end, kcv, state);
    }

    private void GenerateAes(nuint s, string label, DateTime start, DateTime end)
    {
        using var attrs = new AttrList()
            .Add(Attr.Ulong(Ck.Class, Ck.SecretKey))
            .Add(Attr.Ulong(Ck.KeyType, Ck.KeyAes))
            .Add(Attr.Utf8(Ck.Label, label))
            .Add(Attr.Ulong(Ck.ValueLen, 32))
            .Add(Attr.Bool(Ck.Token, true))
            .Add(Attr.Bool(Ck.Private, true))
            .Add(Attr.Bool(Ck.Sensitive, true))
            .Add(Attr.Bool(Ck.Extractable, true))
            .Add(Attr.Bool(Ck.Encrypt, true))
            .Add(Attr.Bool(Ck.Decrypt, true))
            .Add(Attr.Bool(Ck.Wrap, true))
            .Add(Attr.Bool(Ck.Unwrap, true))
            .Add(Attr.Bool(Ck.Sign, false))
            .Add(Attr.Bool(Ck.Verify, false))
            .Add(Attr.Bytes(Ck.StartDate, DateBytes(start)))
            .Add(Attr.Bytes(Ck.EndDate, DateBytes(end)));
        var mech = new CkMechanism { Mechanism = Ck.AesKeyGen };
        fixed (CkAttribute* t = attrs.Native)
        {
            Session.Check(Cryptoki.C_GenerateKey(s, ref mech, t, (nuint)attrs.Native.Length, out _), "C_GenerateKey");
        }
    }

    private void GenerateRsa(nuint s, string label, DateTime start, DateTime end)
    {
        if (_options.Policy.MinRsaBits > 3072) throw new PolicyException("RSA policy minimum exceeds generated size.");
        using var pub = new AttrList()
            .Add(Attr.Ulong(Ck.Class, Ck.PublicKey))
            .Add(Attr.Ulong(Ck.KeyType, Ck.KeyRsa))
            .Add(Attr.Utf8(Ck.Label, label))
            .Add(Attr.Ulong(Ck.ModulusBits, 3072))
            .Add(Attr.Bytes(Ck.PublicExponent, RsaExp))
            .Add(Attr.Bool(Ck.Token, true))
            .Add(Attr.Bool(Ck.Verify, true))
            .Add(Attr.Bool(Ck.Encrypt, false))
            .Add(Attr.Bool(Ck.Wrap, false))
            .Add(Attr.Bytes(Ck.StartDate, DateBytes(start)))
            .Add(Attr.Bytes(Ck.EndDate, DateBytes(end)));
        using var priv = new AttrList()
            .Add(Attr.Ulong(Ck.Class, Ck.PrivateKey))
            .Add(Attr.Ulong(Ck.KeyType, Ck.KeyRsa))
            .Add(Attr.Utf8(Ck.Label, label))
            .Add(Attr.Bool(Ck.Token, true))
            .Add(Attr.Bool(Ck.Private, true))
            .Add(Attr.Bool(Ck.Sensitive, true))
            .Add(Attr.Bool(Ck.Extractable, false))
            .Add(Attr.Bool(Ck.Sign, true))
            .Add(Attr.Bool(Ck.Decrypt, false))
            .Add(Attr.Bool(Ck.Unwrap, false))
            .Add(Attr.Bytes(Ck.StartDate, DateBytes(start)))
            .Add(Attr.Bytes(Ck.EndDate, DateBytes(end)));
        var mech = new CkMechanism { Mechanism = Ck.RsaPkcsKeyPairGen };
        fixed (CkAttribute* p = pub.Native)
        fixed (CkAttribute* r = priv.Native)
        {
            Session.Check(Cryptoki.C_GenerateKeyPair(s, ref mech, p, (nuint)pub.Native.Length, r, (nuint)priv.Native.Length, out _, out _), "C_GenerateKeyPair");
        }
    }

    private static void GenerateEc(nuint s, string label, nuint mechanism, nuint keyType, byte[] ecParams, DateTime start, DateTime end)
    {
        using var pub = new AttrList()
            .Add(Attr.Ulong(Ck.Class, Ck.PublicKey))
            .Add(Attr.Ulong(Ck.KeyType, keyType))
            .Add(Attr.Utf8(Ck.Label, label))
            .Add(Attr.Bytes(Ck.EcParams, ecParams))
            .Add(Attr.Bool(Ck.Token, true))
            .Add(Attr.Bool(Ck.Verify, keyType == Ck.KeyEc))
            .Add(Attr.Bool(Ck.Encrypt, false))
            .Add(Attr.Bool(Ck.Wrap, false))
            .Add(Attr.Bytes(Ck.StartDate, DateBytes(start)))
            .Add(Attr.Bytes(Ck.EndDate, DateBytes(end)));
        using var priv = new AttrList()
            .Add(Attr.Ulong(Ck.Class, Ck.PrivateKey))
            .Add(Attr.Ulong(Ck.KeyType, keyType))
            .Add(Attr.Utf8(Ck.Label, label))
            .Add(Attr.Bool(Ck.Token, true))
            .Add(Attr.Bool(Ck.Private, true))
            .Add(Attr.Bool(Ck.Sensitive, true))
            .Add(Attr.Bool(Ck.Extractable, false))
            .Add(Attr.Bool(Ck.Sign, keyType == Ck.KeyEc))
            .Add(Attr.Bool(Ck.Decrypt, false))
            .Add(Attr.Bool(Ck.Unwrap, false))
            .Add(Attr.Bool(Ck.Derive, keyType is Ck.KeyEcMontgomery or Ck.KeyEcEdwards))
            .Add(Attr.Bytes(Ck.StartDate, DateBytes(start)))
            .Add(Attr.Bytes(Ck.EndDate, DateBytes(end)));
        var mech = new CkMechanism { Mechanism = mechanism };
        fixed (CkAttribute* p = pub.Native)
        fixed (CkAttribute* r = priv.Native)
        {
            Session.Check(Cryptoki.C_GenerateKeyPair(s, ref mech, p, (nuint)pub.Native.Length, r, (nuint)priv.Native.Length, out _, out _), "C_GenerateKeyPair");
        }
    }

    private static void GeneratePq(nuint s, string label, nuint mechanism, nuint keyType, nuint parameterSet, bool sign, DateTime start, DateTime end)
    {
        using var pub = new AttrList()
            .Add(Attr.Ulong(Ck.ParameterSet, parameterSet))
            .Add(Attr.Utf8(Ck.Label, label))
            .Add(Attr.Ulong(Ck.KeyType, keyType))
            .Add(Attr.Bool(Ck.Token, true))
            .Add(Attr.Bytes(Ck.StartDate, DateBytes(start)))
            .Add(Attr.Bytes(Ck.EndDate, DateBytes(end)));
        pub.Add(Attr.Bool(Ck.Encrypt, false));
        pub.Add(Attr.Bool(Ck.Wrap, false));
        if (sign)
        {
            pub.Add(Attr.Bool(Ck.Verify, true));
        }
        else
        {
            pub.Add(Attr.Bool(Ck.Verify, false));
            pub.Add(Attr.Bool(Ck.Encapsulate, true));
        }

        using var priv = new AttrList()
            .Add(Attr.Utf8(Ck.Label, label))
            .Add(Attr.Ulong(Ck.KeyType, keyType))
            .Add(Attr.Bool(Ck.Token, true))
            .Add(Attr.Bool(Ck.Private, true))
            .Add(Attr.Bool(Ck.Sensitive, true))
            .Add(Attr.Bool(Ck.Extractable, false))
            .Add(Attr.Bytes(Ck.StartDate, DateBytes(start)))
            .Add(Attr.Bytes(Ck.EndDate, DateBytes(end)));
        priv.Add(Attr.Bool(Ck.Decrypt, false));
        priv.Add(Attr.Bool(Ck.Unwrap, false));
        if (sign)
        {
            priv.Add(Attr.Bool(Ck.Sign, true));
        }
        else
        {
            priv.Add(Attr.Bool(Ck.Sign, false));
            priv.Add(Attr.Bool(Ck.Decapsulate, true));
        }

        var mech = new CkMechanism { Mechanism = mechanism };
        fixed (CkAttribute* p = pub.Native)
        fixed (CkAttribute* r = priv.Native)
        {
            Session.Check(Cryptoki.C_GenerateKeyPair(s, ref mech, p, (nuint)pub.Native.Length, r, (nuint)priv.Native.Length, out _, out _), "C_GenerateKeyPair");
        }
    }

    private static AttrList SecretTemplate(string label, bool extractable, bool sensitive = true) => new AttrList()
        .Add(Attr.Ulong(Ck.Class, Ck.SecretKey))
        .Add(Attr.Ulong(Ck.KeyType, Ck.KeyAes))
        .Add(Attr.Utf8(Ck.Label, label))
        .Add(Attr.Bool(Ck.Token, true))
        .Add(Attr.Bool(Ck.Private, true))
        .Add(Attr.Bool(Ck.Sensitive, sensitive))
        .Add(Attr.Bool(Ck.Extractable, extractable))
        .Add(Attr.Bool(Ck.Encrypt, true))
        .Add(Attr.Bool(Ck.Decrypt, true))
        .Add(Attr.Bool(Ck.Wrap, true))
        .Add(Attr.Bool(Ck.Unwrap, true))
        .Add(Attr.Bool(Ck.Sign, false))
        .Add(Attr.Bool(Ck.Verify, false));

    private static byte[] Gcm(nuint s, nuint key, byte[] nonce, byte[] aad, byte[] input, bool encrypt)
    {
        fixed (byte* n = nonce)
        fixed (byte* a = aad)
        {
            var parms = new CkGcmParams
            {
                Iv = (nint)n,
                IvLen = (nuint)nonce.Length,
                IvBits = (nuint)(nonce.Length * 8),
                Aad = aad.Length == 0 ? 0 : (nint)a,
                AadLen = (nuint)aad.Length,
                TagBits = 128
            };
            var mech = new CkMechanism { Mechanism = Ck.AesGcm, Parameter = (nint)(&parms), ParameterLen = (nuint)sizeof(CkGcmParams) };
            if (encrypt) Session.Check(Cryptoki.C_EncryptInit(s, ref mech, key), "C_EncryptInit");
            else Session.Check(Cryptoki.C_DecryptInit(s, ref mech, key), "C_DecryptInit");
            nuint outLen = 0;
            fixed (byte* i = input)
            {
                if (encrypt)
                {
                    Session.Check(Cryptoki.C_Encrypt(s, i, (nuint)input.Length, null, ref outLen), "C_Encrypt");
                    var output = new byte[outLen];
                    fixed (byte* o = output)
                    {
                        Session.Check(Cryptoki.C_Encrypt(s, i, (nuint)input.Length, o, ref outLen), "C_Encrypt");
                    }
                    return output.AsSpan(0, (int)outLen).ToArray();
                }
                Session.Check(Cryptoki.C_Decrypt(s, i, (nuint)input.Length, null, ref outLen), "C_Decrypt");
                var plain = new byte[outLen];
                fixed (byte* o = plain)
                {
                    Session.Check(Cryptoki.C_Decrypt(s, i, (nuint)input.Length, o, ref outLen), "C_Decrypt");
                }
                return plain.AsSpan(0, (int)outLen).ToArray();
            }
        }
    }

    private MechHold MechanismForSign(KeyInfo info, byte[] context)
    {
        if (info.Algorithm.StartsWith("ML-DSA", StringComparison.Ordinal) || info.Algorithm.StartsWith("SLH-DSA", StringComparison.Ordinal))
        {
            var hold = new MechHold();
            hold.Context = context;
            hold.Pin();
            hold.Param = new CkSignContext
            {
                Hedge = Ck.HedgePreferred,
                Context = hold.ContextPtr,
                ContextLen = (nuint)context.Length
            };
            hold.PinParam();
            hold.Value = new CkMechanism
            {
                Mechanism = info.Algorithm.StartsWith("SLH", StringComparison.Ordinal) ? Ck.SlhDsa : Ck.MlDsa,
                Parameter = hold.ParamPtr,
                ParameterLen = (nuint)sizeof(CkSignContext)
            };
            return hold;
        }
        if (info.Algorithm == "ECDSA-P256")
        {
            return new MechHold { Value = new CkMechanism { Mechanism = Ck.EcdsaSha256 } };
        }
        if (info.Algorithm.StartsWith("RSA", StringComparison.Ordinal))
        {
            var hold = new MechHold();
            hold.Pss = new CkPssParams { HashAlg = Ck.Sha256, Mgf = Ck.Mgf1Sha256, SaltLen = 32 };
            hold.PinPss();
            hold.Value = new CkMechanism { Mechanism = Ck.Sha256RsaPkcsPss, Parameter = hold.ParamPtr, ParameterLen = (nuint)sizeof(CkPssParams) };
            return hold;
        }
        throw new PolicyException($"Key '{info.Label}' cannot sign.");
    }

    private static nuint[] Find(nuint s, string? label, nuint? cls)
    {
        using var attrs = new AttrList();
        if (label is not null) attrs.Add(Attr.Utf8(Ck.Label, label));
        if (cls is nuint c) attrs.Add(Attr.Ulong(Ck.Class, c));
        fixed (CkAttribute* t = attrs.Native)
        {
            Session.Check(Cryptoki.C_FindObjectsInit(s, attrs.Native.Length == 0 ? null : t, (nuint)attrs.Native.Length), "C_FindObjectsInit");
        }
        var found = new List<nuint>();
        var buf = new nuint[16];
        try
        {
            while (true)
            {
                nuint n;
                fixed (nuint* p = buf)
                {
                    Session.Check(Cryptoki.C_FindObjects(s, p, (nuint)buf.Length, out n), "C_FindObjects");
                }
                if (n == 0) break;
                for (var i = 0; i < (int)n; i++) found.Add(buf[i]);
            }
        }
        finally
        {
            Cryptoki.C_FindObjectsFinal(s);
        }
        return found.ToArray();
    }

    private static nuint? FindOne(nuint s, string label, nuint cls)
    {
        var found = Find(s, label, cls);
        return found.Length == 0 ? null : found[0];
    }

    private static string? GetUtf8(nuint s, nuint obj, nuint type)
    {
        var bytes = GetBytes(s, obj, type);
        return bytes is null ? null : Encoding.UTF8.GetString(bytes);
    }

    private static byte[]? GetBytes(nuint s, nuint obj, nuint type)
    {
        if (obj == 0) return null;
        var attr = new CkAttribute { Type = type, Value = 0, ValueLen = 0 };
        var rv = Cryptoki.C_GetAttributeValue(s, obj, &attr, 1);
        if (rv == Ck.AttributeTypeInvalid || rv == Ck.AttributeSensitive || attr.ValueLen == Ck.Unavailable) return null;
        Session.Check(rv, "C_GetAttributeValue");
        if (attr.ValueLen == 0) return [];
        var buf = new byte[attr.ValueLen];
        fixed (byte* p = buf)
        {
            attr.Value = (nint)p;
            rv = Cryptoki.C_GetAttributeValue(s, obj, &attr, 1);
            if (rv == Ck.AttributeSensitive) return null;
            Session.Check(rv, "C_GetAttributeValue");
        }
        return buf;
    }

    private static nuint GetUlong(nuint s, nuint obj, nuint type) => TryUlong(s, obj, type) ?? 0;

    private static nuint? TryUlong(nuint s, nuint obj, nuint type)
    {
        if (obj == 0) return null;
        nuint value = 0;
        var attr = new CkAttribute { Type = type, Value = (nint)(&value), ValueLen = (nuint)sizeof(nuint) };
        var rv = Cryptoki.C_GetAttributeValue(s, obj, &attr, 1);
        if (rv != Ck.Ok || attr.ValueLen == Ck.Unavailable) return null;
        return value;
    }

    private static bool GetBool(nuint s, nuint obj, nuint type)
    {
        if (obj == 0) return false;
        byte value = 0;
        var attr = new CkAttribute { Type = type, Value = (nint)(&value), ValueLen = 1 };
        var rv = Cryptoki.C_GetAttributeValue(s, obj, &attr, 1);
        return rv == Ck.Ok && value == Ck.True;
    }

    public static string RequireLabel(string label)
    {
        if (string.IsNullOrWhiteSpace(label) || label.Length > 64 || label.Any(ch => !(char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_' or '.')))
        {
            throw new PolicyException("Label must be 1-64 characters of letters, digits, '.', '_' or '-'.");
        }
        return label;
    }

    public static string Normalize(string algorithm, string? parameterSet)
    {
        var a = algorithm.Trim().ToUpperInvariant().Replace('_', '-');
        if (a is "AES" or "AES256") return "AES-256";
        if (a is "RSA" or "RSA3072") return "RSA-3072";
        if (a is "ECDSA" or "ECDSA-P-256" or "P-256") return "ECDSA-P256";
        if (a is "ML-DSA" or "MLDSA") return parameterSet?.ToUpperInvariant() switch
        {
            "44" or "ML-DSA-44" => "ML-DSA-44",
            "87" or "ML-DSA-87" => "ML-DSA-87",
            _ => "ML-DSA-65"
        };
        if (a is "ML-KEM" or "MLKEM") return parameterSet?.ToUpperInvariant() switch
        {
            "512" or "ML-KEM-512" => "ML-KEM-512",
            "1024" or "ML-KEM-1024" => "ML-KEM-1024",
            _ => "ML-KEM-768"
        };
        if (a is "SLH-DSA" or "SLHDSA") return "SLH-DSA-SHA2-128S";
        return a;
    }

    private static string AlgorithmName(nuint keyType, nuint? param, nuint valueLen) => keyType switch
    {
        Ck.KeyAes => valueLen == 32 || valueLen == 0 ? "AES-256" : $"AES-{valueLen * 8}",
        Ck.KeyRsa => "RSA-3072",
        Ck.KeyEc => "ECDSA-P256",
        Ck.KeyEcMontgomery or Ck.KeyEcEdwards => "X25519",
        Ck.KeyMlDsa => ParamName(keyType, param ?? Ck.MlDsa65),
        Ck.KeyMlKem => ParamName(keyType, param ?? Ck.MlKem768),
        Ck.KeySlhDsa => "SLH-DSA-SHA2-128S",
        Ck.KeyGeneric => "GENERIC",
        _ => $"KEY-0x{keyType:X}"
    };

    private static string ParamName(nuint keyType, nuint param) => (keyType, param) switch
    {
        (Ck.KeyMlDsa, 1) => "ML-DSA-44",
        (Ck.KeyMlDsa, 2) => "ML-DSA-65",
        (Ck.KeyMlDsa, 3) => "ML-DSA-87",
        (Ck.KeyMlKem, 1) => "ML-KEM-512",
        (Ck.KeyMlKem, 2) => "ML-KEM-768",
        (Ck.KeyMlKem, 3) => "ML-KEM-1024",
        (Ck.KeySlhDsa, Ck.SlhDsaSha2_128s) => "SLH-DSA-SHA2-128S",
        _ => param.ToString()
    };

    private static byte[] DateBytes(DateTime dt) => Encoding.ASCII.GetBytes(dt.ToString("yyyyMMdd"));

    private static string? FormatDate(byte[]? raw)
    {
        if (raw is not { Length: 8 }) return null;
        var s = Encoding.ASCII.GetString(raw);
        return $"{s[..4]}-{s[4..6]}-{s[6..8]}";
    }

    private sealed class MechHold : IDisposable
    {
        public CkMechanism Value;
        public byte[] Context = [];
        public CkSignContext Param;
        public CkPssParams Pss;
        public nint ContextPtr;
        public nint ParamPtr;
        private GCHandle _ctx;
        private GCHandle _prm;

        public void Pin()
        {
            if (Context.Length > 0)
            {
                _ctx = GCHandle.Alloc(Context, GCHandleType.Pinned);
                ContextPtr = _ctx.AddrOfPinnedObject();
            }
        }

        public void PinParam()
        {
            var arr = new CkSignContext[1];
            arr[0] = Param;
            _prm = GCHandle.Alloc(arr, GCHandleType.Pinned);
            ParamPtr = _prm.AddrOfPinnedObject();
        }

        public void PinPss()
        {
            var arr = new CkPssParams[1];
            arr[0] = Pss;
            _prm = GCHandle.Alloc(arr, GCHandleType.Pinned);
            ParamPtr = _prm.AddrOfPinnedObject();
        }

        public void Dispose()
        {
            if (_ctx.IsAllocated) _ctx.Free();
            if (_prm.IsAllocated) _prm.Free();
        }
    }
}
