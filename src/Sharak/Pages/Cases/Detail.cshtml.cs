using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sharak.Correlation;
using Sharak.Data;
using Sharak.Evidence;
using Sharak.Ingestion;

namespace Sharak.Pages.Cases;

public class DetailModel : PageModel
{
    private readonly CaseService _cases;
    private readonly HitIngestService _hits;
    private readonly EvidenceChain _chain;
    private readonly Database _db;
    private readonly TimeProvider _time;

    public DetailModel(CaseService cases, HitIngestService hits, EvidenceChain chain, Database db, TimeProvider time)
    {
        _cases = cases;
        _hits = hits;
        _chain = chain;
        _db = db;
        _time = time;
    }

    public CaseRow? Case { get; private set; }
    public IReadOnlyList<HitRow> Hits { get; private set; } = Array.Empty<HitRow>();

    /// <summary>The strongest classification attached to the case right now.</summary>
    public HitRow? Current { get; private set; }
    public IReadOnlyList<EvidenceEntry> Evidence { get; private set; } = Array.Empty<EvidenceEntry>();
    public ChainVerification Verification { get; private set; } =
        new(false, 0, EvidenceChain.GenesisHash, "not verified", null, null, false);

    public async Task<IActionResult> OnGetAsync(string id)
    {
        await LoadAsync(id);
        return Case is null ? NotFound() : Page();
    }

    public async Task<IActionResult> OnPostAcknowledgeAsync(string id)
    {
        await _cases.SetStatusAsync(id, "acknowledged", "analyst", _time.GetUtcNow());
        return RedirectToPage(new { id });
    }

    public async Task<IActionResult> OnPostCloseAsync(string id)
    {
        await _cases.SetStatusAsync(id, "closed", "analyst", _time.GetUtcNow());
        return RedirectToPage(new { id });
    }

    private async Task LoadAsync(string id)
    {
        Case = await _cases.GetAsync(id);
        if (Case is null)
        {
            return;
        }

        Hits = await _hits.ListForCaseAsync(id);
        Current = Hits.OrderByDescending(hit => hit.Confidence).FirstOrDefault();
        await using var connection = _db.Open();
        Evidence = await _chain.ReadAsync(connection, id);
        Verification = await _chain.VerifyAsync(connection, id);
    }
}
