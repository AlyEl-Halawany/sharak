using Sharak.Domain;

namespace Sharak.Ingestion;

public sealed record ClassificationInput(
    TokenKind TokenKind,
    string? UserAgent,
    string Method,
    string Path,
    string? Stage,
    string NetworkClass,
    int PriorHitsFromSource,
    int DistinctTokensFromSource,
    DateTimeOffset TokenCreatedAt,
    DateTimeOffset Now,
    bool PageThenPixel);

public sealed record Classification(string Label, int Score, Severity Severity, IReadOnlyList<string> Reasons);

/// <summary>
/// Turns raw request facts into a label an analyst can triage on, plus a score.
///
/// The design goal is asymmetric: a noisy scanner should land Low and stay out of the
/// way, while a deliberate human or a credential use should reach High or Critical on
/// its own, without needing a second event to confirm it.
/// </summary>
public sealed class HitClassifier
{
    private readonly SourceReputation _reputation;

    public HitClassifier(SourceReputation reputation)
    {
        _reputation = reputation;
    }

    public Classification Classify(ClassificationInput input)
    {
        var reasons = new List<string>();
        var score = input.TokenKind switch
        {
            TokenKind.CloudCredential => 75,
            TokenKind.Url => 55,
            TokenKind.Dns => 50,
            _ => 50
        };
        reasons.Add($"base weight for a {input.TokenKind.ToWire()} token is {score}");

        var scanner = _reputation.IsKnownScannerAgent(input.UserAgent);
        var browser = SourceReputation.LooksLikeBrowser(input.UserAgent);

        if (scanner)
        {
            score -= 30;
            reasons.Add("user agent matches a known scanner or automation library");
        }
        else if (string.IsNullOrWhiteSpace(input.UserAgent))
        {
            score -= 10;
            reasons.Add("no user agent was supplied");
        }
        else if (browser)
        {
            score += 15;
            reasons.Add("user agent is a mainstream browser");
        }

        switch (input.NetworkClass)
        {
            case "hosting":
                score -= 12;
                reasons.Add("source address sits in hosting or datacenter space");
                break;
            case "private":
                reasons.Add("source address is on a private or loopback network");
                break;
        }

        if (input.Stage == "pixel" && input.PageThenPixel)
        {
            score += 20;
            reasons.Add("document was loaded and its tracking pixel fetched, which a rendered client does and a fetcher does not");
        }

        if (input.Now - input.TokenCreatedAt > TimeSpan.FromHours(1))
        {
            score += 5;
            reasons.Add("token had been planted for more than an hour before it was used");
        }

        if (input.PriorHitsFromSource > 0)
        {
            score += 8;
            reasons.Add("source has triggered canary infrastructure before");
        }

        if (input.DistinctTokensFromSource >= 3)
        {
            score += 15;
            reasons.Add($"source has touched {input.DistinctTokensFromSource} distinct tokens");
        }

        var clamped = Math.Clamp(score, 0, 100);

        string label;
        if (input.DistinctTokensFromSource >= 3)
        {
            label = "deliberate_sweeper";
        }
        else if (scanner)
        {
            label = "automated_scanner";
        }
        else if (input.TokenKind == TokenKind.CloudCredential)
        {
            label = "cloud_credential_use";
        }
        else if (browser || input.Stage == "pixel")
        {
            label = "interactive_human";
        }
        else if (input.TokenKind == TokenKind.Dns)
        {
            label = "dns_lookup";
        }
        else
        {
            label = "unclassified";
        }

        var severity = clamped switch
        {
            >= 85 => Severity.Critical,
            >= 65 => Severity.High,
            >= 40 => Severity.Medium,
            _ => Severity.Low
        };

        return new Classification(label, clamped, severity, reasons);
    }
}
