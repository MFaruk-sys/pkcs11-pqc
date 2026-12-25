using System.Runtime.InteropServices;

namespace Kripta.Pkcs11.Native;

internal static class Ck
{
    public const byte True = 1;
    public const byte False = 0;
    public static readonly nuint Unavailable = unchecked((nuint)(-1));

    public const nuint Ok = 0;
    public const nuint Cancel = 0x1;
    public const nuint SlotIdInvalid = 0x3;
    public const nuint AttributeSensitive = 0x11;
    public const nuint AttributeTypeInvalid = 0x12;
    public const nuint DataInvalid = 0x20;
    public const nuint DataLenRange = 0x21;
    public const nuint DeviceError = 0x30;
    public const nuint EncryptedDataInvalid = 0x40;
    public const nuint FunctionNotSupported = 0x54;
    public const nuint KeyHandleInvalid = 0x60;
    public const nuint MechanismInvalid = 0x70;
    public const nuint MechanismParamInvalid = 0x71;
    public const nuint ObjectHandleInvalid = 0x82;
    public const nuint OperationActive = 0x90;
    public const nuint PinIncorrect = 0xA0;
    public const nuint PinInvalid = 0xA1;
    public const nuint PinLenRange = 0xA2;
    public const nuint PinLocked = 0xA4;
    public const nuint SessionHandleInvalid = 0xB3;
    public const nuint SessionReadOnly = 0xB5;
    public const nuint SignatureInvalid = 0xC0;
    public const nuint SignatureLenRange = 0xC1;
    public const nuint TemplateIncomplete = 0xD0;
    public const nuint TemplateInconsistent = 0xD1;
    public const nuint TokenNotPresent = 0xE0;
    public const nuint TokenNotRecognized = 0xE1;
    public const nuint UserAlreadyLoggedIn = 0x100;
    public const nuint UserNotLoggedIn = 0x101;
    public const nuint UserPinNotInitialized = 0x102;
    public const nuint BufferTooSmall = 0x150;
    public const nuint CryptokiNotInitialized = 0x190;
    public const nuint CryptokiAlreadyInitialized = 0x191;

    public const nuint User = 1;
    public const nuint RwSession = 0x2;
    public const nuint SerialSession = 0x4;

    public const nuint Data = 0;
    public const nuint PublicKey = 2;
    public const nuint PrivateKey = 3;
    public const nuint SecretKey = 4;

    public const nuint KeyRsa = 0;
    public const nuint KeyEc = 3;
    public const nuint KeyEcEdwards = 0x40;
    public const nuint KeyGeneric = 0x10;
    public const nuint KeyAes = 0x1F;
    public const nuint KeyEcMontgomery = 0x41;
    public const nuint KeyMlKem = 0x49;
    public const nuint KeyMlDsa = 0x4A;
    public const nuint KeySlhDsa = 0x4B;

    public const nuint Class = 0;
    public const nuint Token = 1;
    public const nuint Private = 2;
    public const nuint Label = 3;
    public const nuint Value = 0x11;
    public const nuint CheckValue = 0x90;
    public const nuint KeyType = 0x100;
    public const nuint Id = 0x102;
    public const nuint Sensitive = 0x103;
    public const nuint Encrypt = 0x104;
    public const nuint Decrypt = 0x105;
    public const nuint Wrap = 0x106;
    public const nuint Unwrap = 0x107;
    public const nuint Sign = 0x108;
    public const nuint Verify = 0x10A;
    public const nuint Derive = 0x10C;
    public const nuint StartDate = 0x110;
    public const nuint EndDate = 0x111;
    public const nuint ModulusBits = 0x121;
    public const nuint PublicExponent = 0x122;
    public const nuint ValueLen = 0x161;
    public const nuint Extractable = 0x162;
    public const nuint EcParams = 0x180;
    public const nuint EcPoint = 0x181;
    public const nuint ParameterSet = 0x61D;
    public const nuint Encapsulate = 0x633;
    public const nuint Decapsulate = 0x634;

    public const nuint RsaPkcsKeyPairGen = 0;
    public const nuint Sha256RsaPkcsPss = 0x43;
    public const nuint MlKemKeyPairGen = 0x0F;
    public const nuint MlKem = 0x17;
    public const nuint MlDsaKeyPairGen = 0x1C;
    public const nuint MlDsa = 0x1D;
    public const nuint SlhDsaKeyPairGen = 0x2D;
    public const nuint SlhDsa = 0x2E;
    public const nuint Sha256 = 0x250;
    public const nuint EcKeyPairGen = 0x1040;
    public const nuint EcdsaSha256 = 0x1044;
    public const nuint Ecdh1Derive = 0x1050;
    public const nuint EcEdwardsKeyPairGen = 0x1055;
    public const nuint EcMontgomeryKeyPairGen = 0x1056;
    public const nuint AesKeyGen = 0x1080;
    public const nuint AesGcm = 0x1087;
    public const nuint AesKeyWrap = 0x2109;
    public const nuint AesKeyWrapKwp = 0x210B;

    public const nuint PssSha256 = 0x250;
    public const nuint Mgf1Sha256 = 2;
    public const nuint CkdNull = 1;

    public const nuint MlDsa44 = 1;
    public const nuint MlDsa65 = 2;
    public const nuint MlDsa87 = 3;
    public const nuint MlKem512 = 1;
    public const nuint MlKem768 = 2;
    public const nuint MlKem1024 = 3;
    public const nuint SlhDsaSha2_128s = 1;

    public const nuint HedgePreferred = 0;
}

[StructLayout(LayoutKind.Sequential)]
internal struct CkVersion
{
    public byte Major;
    public byte Minor;
}

[StructLayout(LayoutKind.Sequential)]
internal struct CkInfo
{
    public CkVersion CryptokiVersion;
    public unsafe fixed byte ManufacturerId[32];
    public nuint Flags;
    public unsafe fixed byte LibraryDescription[32];
    public CkVersion LibraryVersion;
}

[StructLayout(LayoutKind.Sequential)]
internal struct CkTokenInfo
{
    public unsafe fixed byte Label[32];
    public unsafe fixed byte ManufacturerId[32];
    public unsafe fixed byte Model[16];
    public unsafe fixed byte SerialNumber[16];
    public nuint Flags;
    public nuint MaxSessionCount;
    public nuint SessionCount;
    public nuint MaxRwSessionCount;
    public nuint RwSessionCount;
    public nuint MaxPinLen;
    public nuint MinPinLen;
    public nuint TotalPublicMemory;
    public nuint FreePublicMemory;
    public nuint TotalPrivateMemory;
    public nuint FreePrivateMemory;
    public CkVersion HardwareVersion;
    public CkVersion FirmwareVersion;
    public unsafe fixed byte UtcTime[16];
}

[StructLayout(LayoutKind.Sequential)]
internal struct CkAttribute
{
    public nuint Type;
    public nint Value;
    public nuint ValueLen;
}

[StructLayout(LayoutKind.Sequential)]
internal struct CkMechanism
{
    public nuint Mechanism;
    public nint Parameter;
    public nuint ParameterLen;
}

[StructLayout(LayoutKind.Sequential)]
internal struct CkGcmParams
{
    public nint Iv;
    public nuint IvLen;
    public nuint IvBits;
    public nint Aad;
    public nuint AadLen;
    public nuint TagBits;
}

[StructLayout(LayoutKind.Sequential)]
internal struct CkSignContext
{
    public nuint Hedge;
    public nint Context;
    public nuint ContextLen;
}

[StructLayout(LayoutKind.Sequential)]
internal struct CkPssParams
{
    public nuint HashAlg;
    public nuint Mgf;
    public nuint SaltLen;
}

[StructLayout(LayoutKind.Sequential)]
internal struct CkEcdh1Params
{
    public nuint Kdf;
    public nuint SharedDataLen;
    public nint SharedData;
    public nuint PublicDataLen;
    public nint PublicData;
}

[StructLayout(LayoutKind.Sequential)]
internal struct CkDate
{
    public unsafe fixed byte Year[4];
    public unsafe fixed byte Month[2];
    public unsafe fixed byte Day[2];
}
