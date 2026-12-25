using System.Runtime.InteropServices;
using System.Text;
using Kripta.Pkcs11.Native;

namespace Kripta.Pkcs11;

internal readonly struct Attr : IDisposable
{
    public CkAttribute NativeAttr { get; }
    private readonly nint _mem;

    private Attr(nuint type, nint mem, nuint len)
    {
        _mem = mem;
        NativeAttr = new CkAttribute { Type = type, Value = mem, ValueLen = len };
    }

    public static Attr Bool(nuint type, bool value)
    {
        var mem = Marshal.AllocHGlobal(1);
        Marshal.WriteByte(mem, value ? Ck.True : Ck.False);
        return new Attr(type, mem, 1);
    }

    public static Attr Ulong(nuint type, nuint value)
    {
        var mem = Marshal.AllocHGlobal(nint.Size);
        Marshal.WriteIntPtr(mem, (nint)value);
        return new Attr(type, mem, (nuint)nint.Size);
    }

    public static Attr Bytes(nuint type, ReadOnlySpan<byte> value)
    {
        var mem = Marshal.AllocHGlobal(value.Length == 0 ? 1 : value.Length);
        if (value.Length > 0)
        {
            Marshal.Copy(value.ToArray(), 0, mem, value.Length);
        }
        return new Attr(type, mem, (nuint)value.Length);
    }

    public static Attr Utf8(nuint type, string value) => Bytes(type, Encoding.UTF8.GetBytes(value));

    public void Dispose()
    {
        if (_mem != 0) Marshal.FreeHGlobal(_mem);
    }
}

internal sealed class AttrList : IDisposable
{
    private readonly List<Attr> _items = [];
    public CkAttribute[] Native { get; private set; } = [];

    public AttrList Add(Attr attr)
    {
        _items.Add(attr);
        Native = _items.Select(a => a.NativeAttr).ToArray();
        return this;
    }

    public void Dispose()
    {
        foreach (var item in _items) item.Dispose();
        _items.Clear();
    }
}
