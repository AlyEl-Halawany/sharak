using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Sharak.Domain;
using Sharak.Tokens;

namespace Sharak.Pages.Tokens;

public class NewModel : PageModel
{
    private readonly TokenService _tokens;

    public NewModel(TokenService tokens)
    {
        _tokens = tokens;
    }

    public void OnGet()
    {
    }

    public async Task<IActionResult> OnPostAsync(string kind, string label, string? memo)
    {
        if (!TokenKindExtensions.TryParse(kind, out var parsed))
        {
            ModelState.AddModelError(string.Empty, "Choose url, dns or cloud.");
            return Page();
        }

        if (string.IsNullOrWhiteSpace(label))
        {
            ModelState.AddModelError(string.Empty, "A label is required.");
            return Page();
        }

        var issued = await _tokens.CreateAsync(parsed, label, memo, "analyst");
        TempData["token_id"] = issued.Token.Id;
        TempData["token_kind"] = issued.Token.Kind.ToWire();
        TempData["artifact"] = issued.Artifact;
        TempData["secret"] = issued.Secret;
        TempData["access_key"] = issued.AccessKeyId;
        return RedirectToPage("/Tokens/Created");
    }
}
