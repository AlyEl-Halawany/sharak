using System.Security.Cryptography;
using System.Text;

namespace Sharak.Tokens;

/// <summary>
/// Token material. Everything is generated with the platform CSPRNG and the
/// alphabets are chosen so a token is safe in a URL path and as a DNS label.
/// </summary>
public sealed class TokenFactory
{
    private const string LowerBase32 = "abcdefghijklmnopqrstuvwxyz234567";
    private const string UpperBase32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private const string SecretAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    /// <summary>100 bits of entropy, lowercase, DNS-label safe.</summary>
    public string NewTokenId() => "tk" + RandomString(LowerBase32, 20);

    /// <summary>Shaped like a long-lived cloud access key id: four fixed characters and sixteen random ones.</summary>
    public string NewAccessKeyId() => "AKIA" + RandomString(UpperBase32, 16);

    /// <summary>Forty characters, matching the length of a cloud secret access key.</summary>
    public string NewSecret() => RandomString(SecretAlphabet, 40);

    public static string HashSecret(string secret) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));

    private static string RandomString(string alphabet, int length)
    {
        var bytes = RandomNumberGenerator.GetBytes(length);
        var builder = new StringBuilder(length);
        foreach (var value in bytes)
        {
            builder.Append(alphabet[value % alphabet.Length]);
        }

        return builder.ToString();
    }
}
