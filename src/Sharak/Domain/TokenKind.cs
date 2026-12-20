namespace Sharak.Domain;

public enum TokenKind
{
    /// <summary>A URL an operator plants in a document, bookmark or wiki page.</summary>
    Url = 0,

    /// <summary>A hostname under the service zone. Detection happens on resolution.</summary>
    Dns = 1,

    /// <summary>An access key pair shaped like a cloud provider credential.</summary>
    CloudCredential = 2
}

public enum Severity
{
    Low = 0,
    Medium = 1,
    High = 2,
    Critical = 3
}

public static class TokenKindExtensions
{
    public static string ToWire(this TokenKind kind) => kind switch
    {
        TokenKind.Url => "url",
        TokenKind.Dns => "dns",
        TokenKind.CloudCredential => "cloud",
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, null)
    };

    public static bool TryParse(string? value, out TokenKind kind)
    {
        switch (value?.Trim().ToLowerInvariant())
        {
            case "url":
            case "document":
                kind = TokenKind.Url;
                return true;
            case "dns":
                kind = TokenKind.Dns;
                return true;
            case "cloud":
            case "cloudcredential":
            case "aws":
                kind = TokenKind.CloudCredential;
                return true;
            default:
                kind = TokenKind.Url;
                return false;
        }
    }
}

public static class SeverityExtensions
{
    public static string ToWire(this Severity severity) => severity.ToString().ToLowerInvariant();

    public static bool TryParse(string? value, out Severity severity)
        => Enum.TryParse(value, ignoreCase: true, out severity) && Enum.IsDefined(severity);

    public static Severity Max(Severity a, Severity b) => a >= b ? a : b;
}
