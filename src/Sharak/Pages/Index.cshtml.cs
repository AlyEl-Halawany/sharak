using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using Sharak.Correlation;
using Sharak.Data;
using Sharak.Dns;
using Sharak.Evidence;
using Sharak.Ingestion;
using Sharak.Tokens;

namespace Sharak.Pages;

public class IndexModel : PageModel
{
    private readonly CaseService _cases;
    private readonly TokenService _tokens;
    private readonly HitIngestService _hits;
    private readonly EvidenceChain _chain;
    private readonly Database _db;
    private readonly DnsServer _dns;
    private readonly IOptions<SharakOptions> _options;

    public IndexModel(
        CaseService cases,
        TokenService tokens,
        HitIngestService hits,
        EvidenceChain chain,
        Database db,
        DnsServer dns,
        IOptions<SharakOptions> options)
    {
        _cases = cases;
        _tokens = tokens;
        _hits = hits;
        _chain = chain;
        _db = db;
        _dns = dns;
        _options = options;
    }

    public IReadOnlyList<CaseRow> Cases { get; private set; } = Array.Empty<CaseRow>();
    public IReadOnlyList<HitRow> Hits { get; private set; } = Array.Empty<HitRow>();
    public int ActiveTokens { get; private set; }
    public int OpenCases { get; private set; }
    public int CriticalCases { get; private set; }
    public int HitsToday { get; private set; }
    public int DnsPort { get; private set; }
    public bool ChainIntact { get; private set; } = true;
    public string ChainSummary { get; private set; } = string.Empty;

    public async Task OnGetAsync()
    {
        var tokens = await _tokens.ListAsync();
        ActiveTokens = tokens.Count(t => t.Active);
        DnsPort = _dns.BoundPort > 0 ? _dns.BoundPort : _options.Value.DnsPort;

        var all = await _cases.ListAsync(null, 200);
        Cases = all.Where(c => c.Status != "closed").Take(20).ToList();
        OpenCases = all.Count(c => c.Status != "closed");
        CriticalCases = all.Count(c => c.Status != "closed" && c.Severity is "high" or "critical");

        var hits = await _hits.ListRecentAsync(25);
        Hits = hits;
        var since = DateTimeOffset.UtcNow.AddHours(-24);
        HitsToday = hits.Count(h => h.LastSeenAt >= since);

        await using var connection = _db.Open();
        var verified = 0;
        var failed = 0;
        foreach (var row in all)
        {
            var result = await _chain.VerifyAsync(connection, row.Id);
            if (result.Valid)
            {
                verified++;
            }
            else
            {
                failed++;
            }
        }

        ChainIntact = failed == 0;
        ChainSummary = $"{verified} case chain(s) verified, {failed} failed.";
    }
}
