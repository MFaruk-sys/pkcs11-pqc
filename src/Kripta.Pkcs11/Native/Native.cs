using System.Runtime.InteropServices;

namespace Kripta.Pkcs11.Native;

internal static unsafe partial class Cryptoki
{
    private static string _path = "pkcs11";
    private static int _resolver;

    public static void UseLibrary(string path)
    {
        _path = path;
        if (Interlocked.Exchange(ref _resolver, 1) == 0)
        {
            NativeLibrary.SetDllImportResolver(typeof(Cryptoki).Assembly, Resolve);
        }
    }

    private static nint Resolve(string name, System.Reflection.Assembly assembly, DllImportSearchPath? search)
        => name == "pkcs11" ? NativeLibrary.Load(_path) : 0;

    [LibraryImport("pkcs11")] public static partial nuint C_Initialize(nint initArgs);
    [LibraryImport("pkcs11")] public static partial nuint C_Finalize(nint reserved);
    [LibraryImport("pkcs11")] public static partial nuint C_GetInfo(out CkInfo info);
    [LibraryImport("pkcs11")] public static partial nuint C_GetSlotList(byte tokenPresent, nuint* slots, ref nuint count);
    [LibraryImport("pkcs11")] public static partial nuint C_GetTokenInfo(nuint slot, out CkTokenInfo info);
    [LibraryImport("pkcs11")] public static partial nuint C_GetMechanismList(nuint slot, nuint* mechanisms, ref nuint count);
    [LibraryImport("pkcs11")] public static partial nuint C_OpenSession(nuint slot, nuint flags, nint application, nint notify, out nuint session);
    [LibraryImport("pkcs11")] public static partial nuint C_CloseSession(nuint session);
    [LibraryImport("pkcs11")] public static partial nuint C_Login(nuint session, nuint userType, byte* pin, nuint pinLen);
    [LibraryImport("pkcs11")] public static partial nuint C_Logout(nuint session);
    [LibraryImport("pkcs11")] public static partial nuint C_DestroyObject(nuint session, nuint obj);
    [LibraryImport("pkcs11")] public static partial nuint C_GetAttributeValue(nuint session, nuint obj, CkAttribute* template, nuint count);
    [LibraryImport("pkcs11")] public static partial nuint C_FindObjectsInit(nuint session, CkAttribute* template, nuint count);
    [LibraryImport("pkcs11")] public static partial nuint C_FindObjects(nuint session, nuint* objects, nuint max, out nuint found);
    [LibraryImport("pkcs11")] public static partial nuint C_FindObjectsFinal(nuint session);
    [LibraryImport("pkcs11")] public static partial nuint C_EncryptInit(nuint session, ref CkMechanism mechanism, nuint key);
    [LibraryImport("pkcs11")] public static partial nuint C_Encrypt(nuint session, byte* data, nuint dataLen, byte* encrypted, ref nuint encryptedLen);
    [LibraryImport("pkcs11")] public static partial nuint C_DecryptInit(nuint session, ref CkMechanism mechanism, nuint key);
    [LibraryImport("pkcs11")] public static partial nuint C_Decrypt(nuint session, byte* encrypted, nuint encryptedLen, byte* data, ref nuint dataLen);
    [LibraryImport("pkcs11")] public static partial nuint C_SignInit(nuint session, ref CkMechanism mechanism, nuint key);
    [LibraryImport("pkcs11")] public static partial nuint C_Sign(nuint session, byte* data, nuint dataLen, byte* signature, ref nuint signatureLen);
    [LibraryImport("pkcs11")] public static partial nuint C_VerifyInit(nuint session, ref CkMechanism mechanism, nuint key);
    [LibraryImport("pkcs11")] public static partial nuint C_Verify(nuint session, byte* data, nuint dataLen, byte* signature, nuint signatureLen);
    [LibraryImport("pkcs11")] public static partial nuint C_GenerateKey(nuint session, ref CkMechanism mechanism, CkAttribute* template, nuint count, out nuint key);
    [LibraryImport("pkcs11")] public static partial nuint C_GenerateKeyPair(nuint session, ref CkMechanism mechanism, CkAttribute* pub, nuint pubCount, CkAttribute* priv, nuint privCount, out nuint pubKey, out nuint privKey);
    [LibraryImport("pkcs11")] public static partial nuint C_WrapKey(nuint session, ref CkMechanism mechanism, nuint wrapping, nuint key, byte* wrapped, ref nuint wrappedLen);
    [LibraryImport("pkcs11")] public static partial nuint C_UnwrapKey(nuint session, ref CkMechanism mechanism, nuint unwrapping, byte* wrapped, nuint wrappedLen, CkAttribute* template, nuint count, out nuint key);
    [LibraryImport("pkcs11")] public static partial nuint C_DeriveKey(nuint session, ref CkMechanism mechanism, nuint baseKey, CkAttribute* template, nuint count, out nuint key);
    [LibraryImport("pkcs11")] public static partial nuint C_GenerateRandom(nuint session, byte* data, nuint len);
    [LibraryImport("pkcs11")] public static partial nuint C_EncapsulateKey(nuint session, ref CkMechanism mechanism, nuint pub, CkAttribute* template, nuint count, byte* ciphertext, ref nuint ciphertextLen, out nuint key);
    [LibraryImport("pkcs11")] public static partial nuint C_DecapsulateKey(nuint session, ref CkMechanism mechanism, nuint priv, CkAttribute* template, nuint count, byte* ciphertext, nuint ciphertextLen, out nuint key);
}
