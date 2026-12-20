using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Sharak.Pages.Tokens;

public class CreatedModel : PageModel
{
    public string TokenId { get; private set; } = string.Empty;
    public string Kind { get; private set; } = string.Empty;
    public string Artifact { get; private set; } = string.Empty;
    public string? Secret { get; private set; }
    public string? AccessKey { get; private set; }

    public IActionResult OnGet()
    {
        TokenId = TempData["token_id"] as string ?? string.Empty;
        Kind = TempData["token_kind"] as string ?? string.Empty;
        Artifact = TempData["artifact"] as string ?? string.Empty;
        Secret = TempData["secret"] as string;
        AccessKey = TempData["access_key"] as string;

        if (string.IsNullOrEmpty(TokenId))
        {
            return RedirectToPage("/Tokens");
        }

        return Page();
    }
}
