using System.Text;
using Kripta.Pkcs11;

if (args.Length == 0 || args[0] is "-h" or "--help")
{
    Console.WriteLine("kripta-pkcs11 list|info|gen <label> <alg>|sign <label> <text>|verify <label> <text> <sig-b64>|encrypt <label> <text>|encapsulate <label>|kcv <label>");
    return;
}

var pinFile = Environment.GetEnvironmentVariable("PKCS11_USER_PIN_FILE");
var pin = Environment.GetEnvironmentVariable("PKCS11_USER_PIN");
if (string.IsNullOrWhiteSpace(pin) && !string.IsNullOrWhiteSpace(pinFile) && File.Exists(pinFile))
{
    pin = File.ReadAllText(pinFile).Trim();
}
if (string.IsNullOrWhiteSpace(pin))
{
    Console.Error.WriteLine("PKCS11_USER_PIN or PKCS11_USER_PIN_FILE is required.");
    Environment.ExitCode = 1;
    return;
}

using var token = new Pkcs11Token(new TokenOptions
{
    LibraryPath = Environment.GetEnvironmentVariable("PKCS11_LIB") ?? "/usr/local/lib/softhsm/libsofthsm2.so",
    TokenLabel = Environment.GetEnvironmentVariable("PKCS11_TOKEN_LABEL") ?? "kripta",
    UserPin = pin
});

try
{
    switch (args[0])
    {
        case "list":
            foreach (var k in token.ListKeys())
            {
                Console.WriteLine($"{k.Label}\t{k.Algorithm}\t{k.State}\tsign={k.CanSign}\tencrypt={k.CanEncrypt}\tkem={k.CanEncapsulate}");
            }
            break;
        case "info":
            var info = token.GetTokenInfo();
            Console.WriteLine($"{info.Label}\t{info.Manufacturer}\t{info.Model}\t{info.CryptokiVersion}");
            break;
        case "gen":
            var created = token.GenerateKey(args[1], args[2]);
            Console.WriteLine($"{created.Label}\t{created.Algorithm}\tsign={created.CanSign}\tencrypt={created.CanEncrypt}\tkem={created.CanEncapsulate}");
            break;
        case "sign":
            Console.WriteLine(Convert.ToBase64String(token.Sign(args[1], Encoding.UTF8.GetBytes(args[2]))));
            break;
        case "verify":
            Console.WriteLine(token.Verify(args[1], Encoding.UTF8.GetBytes(args[2]), Convert.FromBase64String(args[3])) ? "valid" : "invalid");
            break;
        case "encrypt":
            var packed = token.Encrypt(args[1], Encoding.UTF8.GetBytes(args[2]));
            Console.WriteLine($"{Convert.ToBase64String(packed.Nonce)}.{Convert.ToBase64String(packed.Ciphertext)}.{Convert.ToBase64String(packed.Tag)}");
            break;
        case "encapsulate":
            var enc = token.Encapsulate(args[1]);
            Console.WriteLine($"{enc.SharedSecretLabel}\t{Convert.ToBase64String(enc.Ciphertext)}");
            break;
        case "kcv":
            Console.WriteLine(token.GetKcv(args[1]));
            break;
        default:
            Console.Error.WriteLine("unknown command");
            Environment.ExitCode = 1;
            break;
    }
}
catch (PolicyException ex)
{
    Console.Error.WriteLine(ex.Message);
    Environment.ExitCode = 2;
}
