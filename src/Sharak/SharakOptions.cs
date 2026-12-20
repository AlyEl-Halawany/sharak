namespace Sharak;

/// <summary>
/// Every knob a deployment may want to turn. Bound from the "Sharak" configuration
/// section, so environment variables (Sharak__DnsPort and friends) work without a rebuild.
/// </summary>
public sealed class SharakOptions
{
    /// <summary>Zone the DNS listener answers for. Tokens live at &lt;token&gt;.Zone.</summary>
    public string Zone { get; set; } = "canary.test";

    /// <summary>UDP port for the DNS listener. 53 in production, 5353 for a local run.</summary>
    public int DnsPort { get; set; } = 5353;

    /// <summary>Address returned for every token lookup. A sinkhole, never a live host.</summary>
    public string DnsAnswer { get; set; } = "10.66.0.1";

    /// <summary>Base URL printed when an operator asks for a URL token.</summary>
    public string PublicBaseUrl { get; set; } = "http://localhost:5080";

    /// <summary>Hits from the same token, source and kind inside one window collapse into one row.</summary>
    public int DedupWindowSeconds { get; set; } = 600;

    /// <summary>Distinct tokens one source must touch before a campaign case opens.</summary>
    public int CampaignTokenThreshold { get; set; } = 3;

    /// <summary>Window those distinct tokens must be touched in.</summary>
    public int CampaignWindowHours { get; set; } = 24;

    /// <summary>Seconds after a page hit in which a pixel hit counts as the same interaction.</summary>
    public int InteractionWindowSeconds { get; set; } = 15;

    /// <summary>Required in X-Admin-Key on mutating API calls.</summary>
    public string AdminKey { get; set; } = "dev-admin-key-change-me";

    /// <summary>HMAC key for the evidence chain. Must not be stored in the database.</summary>
    public string EvidenceKey { get; set; } = "dev-evidence-key-change-me-please-32";

    /// <summary>Shared secret expected on the CloudTrail delivery path.</summary>
    public string CloudTrailHmacKey { get; set; } = "dev-cloudtrail-key-change-me";

    /// <summary>Optional webhook for case alerts. Empty disables outbound delivery.</summary>
    public string? AlertWebhookUrl { get; set; }

    /// <summary>SQLite file. Empty means canary.db under the content root.</summary>
    public string? DatabasePath { get; set; }

    /// <summary>Extra IPv4 ranges treated as datacenter or hosting space, comma separated.</summary>
    public string? ExtraHostingRanges { get; set; }
}
