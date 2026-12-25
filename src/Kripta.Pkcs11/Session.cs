using System.Runtime.InteropServices;
using System.Text;
using Kripta.Pkcs11.Native;

namespace Kripta.Pkcs11;

internal sealed unsafe class Session : IDisposable
{
    private readonly object _gate = new();
    private nuint _session;
    private bool _disposed;

    public Session(TokenOptions options)
    {
        Cryptoki.UseLibrary(options.LibraryPath);
        var rv = Cryptoki.C_Initialize(0);
        if (rv != Ck.Ok && rv != Ck.CryptokiAlreadyInitialized)
        {
            throw new Pkcs11Exception("C_Initialize", rv);
        }

        Slot = FindSlot(options);
        Check(Cryptoki.C_OpenSession(Slot, Ck.RwSession | Ck.SerialSession, 0, 0, out _session), "C_OpenSession");
        var pin = Encoding.UTF8.GetBytes(options.UserPin);
        fixed (byte* p = pin)
        {
            rv = Cryptoki.C_Login(_session, Ck.User, p, (nuint)pin.Length);
        }
        CryptographicZero(pin);
        if (rv != Ck.Ok && rv != Ck.UserAlreadyLoggedIn)
        {
            throw new Pkcs11Exception("C_Login", rv);
        }
    }

    public nuint Slot { get; }
    public nuint Handle => _session;

    public T Call<T>(Func<nuint, T> action)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return action(_session);
        }
    }

    public void Call(Action<nuint> action) => Call(s => { action(s); return 0; });

    public static void Check(nuint rv, string op)
    {
        if (rv != Ck.Ok) throw new Pkcs11Exception(op, rv);
    }

    public TokenInfo ReadTokenInfo()
    {
        Check(Cryptoki.C_GetInfo(out var info), "C_GetInfo");
        Check(Cryptoki.C_GetTokenInfo(Slot, out var token), "C_GetTokenInfo");
        nuint count = 0;
        Check(Cryptoki.C_GetMechanismList(Slot, null, ref count), "C_GetMechanismList");
        var mechs = new nuint[count];
        fixed (nuint* p = mechs)
        {
            Check(Cryptoki.C_GetMechanismList(Slot, p, ref count), "C_GetMechanismList");
        }
        return new TokenInfo(
            Trim(token.Label, 32),
            Trim(token.ManufacturerId, 32),
            Trim(token.Model, 16),
            Trim(token.SerialNumber, 16),
            $"{info.CryptokiVersion.Major}.{info.CryptokiVersion.Minor}",
            Trim(info.LibraryDescription, 32),
            mechs.Select(m => $"0x{m:X}").ToArray());
    }

    public bool HasMechanism(nuint mechanism)
    {
        nuint count = 0;
        Check(Cryptoki.C_GetMechanismList(Slot, null, ref count), "C_GetMechanismList");
        var mechs = new nuint[count];
        fixed (nuint* p = mechs)
        {
            Check(Cryptoki.C_GetMechanismList(Slot, p, ref count), "C_GetMechanismList");
        }
        return mechs.Contains(mechanism);
    }

    private static nuint FindSlot(TokenOptions options)
    {
        nuint count = 0;
        Check(Cryptoki.C_GetSlotList(Ck.True, null, ref count), "C_GetSlotList");
        if (count == 0) throw new Pkcs11Exception("C_GetSlotList", Ck.TokenNotPresent);
        var slots = new nuint[count];
        fixed (nuint* p = slots)
        {
            Check(Cryptoki.C_GetSlotList(Ck.True, p, ref count), "C_GetSlotList");
        }
        if (options.Slot is int wanted)
        {
            if (!slots.Contains((nuint)wanted)) throw new Pkcs11Exception("slot", Ck.SlotIdInvalid);
            return (nuint)wanted;
        }
        if (!string.IsNullOrWhiteSpace(options.TokenLabel))
        {
            foreach (var slot in slots)
            {
                Check(Cryptoki.C_GetTokenInfo(slot, out var info), "C_GetTokenInfo");
                if (Trim(info.Label, 32) == options.TokenLabel) return slot;
            }
            throw new Pkcs11Exception("token label", Ck.TokenNotRecognized);
        }
        return slots[0];
    }

    internal static string Trim(byte* p, int len)
    {
        var span = new ReadOnlySpan<byte>(p, len);
        return Encoding.UTF8.GetString(span).Trim('\0', ' ');
    }

    internal static void CryptographicZero(byte[] data) => System.Security.Cryptography.CryptographicOperations.ZeroMemory(data);

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            if (_session != 0)
            {
                Cryptoki.C_Logout(_session);
                Cryptoki.C_CloseSession(_session);
                _session = 0;
            }
        }
    }
}
