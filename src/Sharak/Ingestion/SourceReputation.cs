using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Options;

namespace Sharak.Ingestion;

/// <summary>
/// Where a hit came from, in the coarse terms an analyst needs: a single address is
/// too noisy to correlate on and a whole internet is too broad, so sources are
/// grouped by /24 (IPv4) or /64 (IPv6).
/// </summary>
public sealed record SourceProfile(string SourceKey, string NetworkClass, string Ip);

public sealed class SourceReputation
{
    // Starter list of hosting and crawler space. A production deployment replaces this
    // with an ASN feed; keeping it in code makes the demo self-contained and reviewable.
    private static readonly string[] BuiltInHostingRanges =
    [
        "13.32.0.0/15",     // AWS CloudFront
        "20.0.0.0/8",       // Azure
        "34.64.0.0/10",     // Google Cloud
        "35.184.0.0/13",    // Google Cloud
        "40.64.0.0/10",     // Azure
        "52.0.0.0/8",       // AWS
        "54.0.0.0/8",       // AWS
        "66.249.64.0/19",   // Googlebot
        "104.16.0.0/13",    // Cloudflare
        "157.240.0.0/16",   // Meta crawlers
        "172.64.0.0/13",    // Cloudflare
        "185.199.108.0/22"  // GitHub Pages
    ];

    private static readonly string[] PrivateRanges =
    [
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16"
    ];

    // Automation and scanning user agents. Deliberately matched as substrings because
    // most of them append a version or a comment.
    private static readonly string[] ScannerAgents =
    [
        "curl/", "wget/", "python-requests", "python-urllib", "aiohttp", "httpx",
        "go-http-client", "java/", "libwww-perl", "okhttp", "node-fetch", "axios",
        "zgrab", "masscan", "nmap", "nuclei", "nikto", "sqlmap", "dirbuster",
        "gobuster", "ffuf", "feroxbuster", "nessus", "openvas", "acunetix",
        "shodan", "censys", "internetmeasurement", "expanse", "binaryedge"
    ];

    private static readonly string[] BrowserAgents =
    [
        "mozilla/5.0", "chrome/", "safari/", "firefox/", "edg/", "opr/", "gecko/"
    ];

    private readonly List<(uint Network, int Bits)> _hosting = new();

    public SourceReputation(IOptions<SharakOptions> options)
    {
        foreach (var range in BuiltInHostingRanges)
        {
            if (TryParseCidr(range, out var network, out var bits))
            {
                _hosting.Add((network, bits));
            }
        }

        var extra = options.Value.ExtraHostingRanges;
        if (!string.IsNullOrWhiteSpace(extra))
        {
            foreach (var range in extra.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (TryParseCidr(range, out var network, out var bits))
                {
                    _hosting.Add((network, bits));
                }
            }
        }
    }

    public SourceProfile Describe(string? ip)
    {
        var address = ParseAddress(ip);
        if (address is null)
        {
            return new SourceProfile(NormalizeSource(ip), "unknown", ip ?? "unknown");
        }

        var key = NormalizeSource(address.ToString());
        var text = address.ToString();

        if (IsPrivate(address))
        {
            return new SourceProfile(key, "private", text);
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var value = ToUInt32(address);
            foreach (var (network, bits) in _hosting)
            {
                if (InRange(value, network, bits))
                {
                    return new SourceProfile(key, "hosting", text);
                }
            }
        }

        return new SourceProfile(key, "unknown", text);
    }

    /// <summary>Collapses an address to the network an analyst should correlate on.</summary>
    public static string NormalizeSource(string? ip)
    {
        var address = ParseAddress(ip);
        if (address is null)
        {
            return string.IsNullOrWhiteSpace(ip) ? "unknown" : ip!.Trim();
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var bytes = address.GetAddressBytes();
            return $"{bytes[0]}.{bytes[1]}.{bytes[2]}.0/24";
        }

        var v6 = address.GetAddressBytes();
        Array.Clear(v6, 8, 8);
        return $"{new IPAddress(v6)}/64";
    }

    public bool IsKnownScannerAgent(string? userAgent)
    {
        if (string.IsNullOrWhiteSpace(userAgent))
        {
            return false;
        }

        var lowered = userAgent.ToLowerInvariant();
        return ScannerAgents.Any(agent => lowered.Contains(agent, StringComparison.Ordinal));
    }

    public static bool LooksLikeBrowser(string? userAgent)
    {
        if (string.IsNullOrWhiteSpace(userAgent))
        {
            return false;
        }

        var lowered = userAgent.ToLowerInvariant();
        return BrowserAgents.Any(agent => lowered.Contains(agent, StringComparison.Ordinal));
    }

    private static IPAddress? ParseAddress(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var trimmed = value.Trim();
        if (!IPAddress.TryParse(trimmed, out var address))
        {
            return null;
        }

        // ::ffff:203.0.113.5 arrives when a listener binds dual stack.
        if (address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4();
        }

        return address;
    }

    private static bool IsPrivate(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (IPAddress.IPv6Loopback.Equals(address) || IPAddress.IPv6Any.Equals(address))
            {
                return true;
            }

            var bytes = address.GetAddressBytes();
            return (bytes[0] & 0xFE) == 0xFC || (bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80);
        }

        var value = ToUInt32(address);
        foreach (var range in PrivateRanges)
        {
            if (TryParseCidr(range, out var network, out var bits) && InRange(value, network, bits))
            {
                return true;
            }
        }

        return false;
    }

    private static uint ToUInt32(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
    }

    private static bool InRange(uint value, uint network, int bits)
    {
        if (bits <= 0)
        {
            return true;
        }

        var mask = bits == 32 ? uint.MaxValue : ~(uint.MaxValue >> bits);
        return (value & mask) == (network & mask);
    }

    internal static bool TryParseCidr(string? cidr, out uint network, out int bits)
    {
        network = 0;
        bits = 0;
        if (string.IsNullOrWhiteSpace(cidr))
        {
            return false;
        }

        var parts = cidr.Split('/');
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var address) ||
            address.AddressFamily != AddressFamily.InterNetwork || !int.TryParse(parts[1], out bits) ||
            bits is < 0 or > 32)
        {
            return false;
        }

        network = ToUInt32(address);
        return true;
    }
}
