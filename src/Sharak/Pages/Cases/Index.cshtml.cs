using Microsoft.AspNetCore.Mvc.RazorPages;
using Sharak.Correlation;

namespace Sharak.Pages.Cases;

public class IndexModel : PageModel
{
    private readonly CaseService _cases;

    public IndexModel(CaseService cases)
    {
        _cases = cases;
    }

    public IReadOnlyList<CaseRow> Cases { get; private set; } = Array.Empty<CaseRow>();
    public string? Status { get; private set; }

    public async Task OnGetAsync(string? status)
    {
        Status = string.IsNullOrWhiteSpace(status) ? null : status;
        Cases = await _cases.ListAsync(Status, 200);
    }
}
