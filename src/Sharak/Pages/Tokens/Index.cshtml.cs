using Microsoft.AspNetCore.Mvc.RazorPages;
using Sharak.Tokens;

namespace Sharak.Pages.Tokens;

public class IndexModel : PageModel
{
    private readonly TokenService _tokens;

    public IndexModel(TokenService tokens)
    {
        _tokens = tokens;
    }

    public IReadOnlyList<TokenRecord> Tokens { get; private set; } = Array.Empty<TokenRecord>();

    public async Task OnGetAsync()
    {
        Tokens = await _tokens.ListAsync();
    }
}
