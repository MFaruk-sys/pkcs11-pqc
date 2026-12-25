namespace Kripta.Pkcs11;

/// <summary>Maps a Cryptoki CKR value to a stable error without leaking secrets.</summary>
public sealed class Pkcs11Exception : Exception
{
    public Pkcs11Exception(string operation, nuint code)
        : base($"{operation} failed ({Name(code)}).")
    {
        Operation = operation;
        Code = code;
    }

    public string Operation { get; }
    public nuint Code { get; }

    public static string Name(nuint code) => code switch
    {
        0x00 => "CKR_OK",
        0x03 => "CKR_SLOT_ID_INVALID",
        0x11 => "CKR_ATTRIBUTE_SENSITIVE",
        0x12 => "CKR_ATTRIBUTE_TYPE_INVALID",
        0x20 => "CKR_DATA_INVALID",
        0x21 => "CKR_DATA_LEN_RANGE",
        0x30 => "CKR_DEVICE_ERROR",
        0x40 => "CKR_ENCRYPTED_DATA_INVALID",
        0x54 => "CKR_FUNCTION_NOT_SUPPORTED",
        0x60 => "CKR_KEY_HANDLE_INVALID",
        0x70 => "CKR_MECHANISM_INVALID",
        0x71 => "CKR_MECHANISM_PARAM_INVALID",
        0x82 => "CKR_OBJECT_HANDLE_INVALID",
        0xA0 => "CKR_PIN_INCORRECT",
        0xA1 => "CKR_PIN_INVALID",
        0xA2 => "CKR_PIN_LEN_RANGE",
        0xA4 => "CKR_PIN_LOCKED",
        0xB3 => "CKR_SESSION_HANDLE_INVALID",
        0xC0 => "CKR_SIGNATURE_INVALID",
        0xD0 => "CKR_TEMPLATE_INCOMPLETE",
        0xD1 => "CKR_TEMPLATE_INCONSISTENT",
        0xE0 => "CKR_TOKEN_NOT_PRESENT",
        0x101 => "CKR_USER_NOT_LOGGED_IN",
        0x150 => "CKR_BUFFER_TOO_SMALL",
        0x190 => "CKR_CRYPTOKI_NOT_INITIALIZED",
        _ => $"CKR_0x{code:X}"
    };
}

public sealed class KeyNotFoundOnTokenException : Exception
{
    public KeyNotFoundOnTokenException(string label) : base($"Key '{label}' was not found.") => Label = label;
    public string Label { get; }
}

public sealed class PolicyException : Exception
{
    public PolicyException(string message) : base(message) { }
}
