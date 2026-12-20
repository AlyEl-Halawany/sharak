using Microsoft.AspNetCore.Mvc.RazorPages;
using Sharak.Alerts;

namespace Sharak.Pages.Alerts;

public class IndexModel : PageModel
{
    private readonly AlertService _alerts;

    public IndexModel(AlertService alerts)
    {
        _alerts = alerts;
    }

    public IReadOnlyList<AlertRecord> Alerts { get; private set; } = Array.Empty<AlertRecord>();

    public async Task OnGetAsync()
    {
        Alerts = await _alerts.ListAsync(100);
    }
}
