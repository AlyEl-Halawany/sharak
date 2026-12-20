using Microsoft.Extensions.Options;
using Sharak;
using Sharak.Alerts;
using Sharak.Correlation;
using Sharak.Data;
using Sharak.Dns;
using Sharak.Endpoints;
using Sharak.Evidence;
using Sharak.Ingestion;
using Sharak.Tokens;

var builder = WebApplication.CreateBuilder(args);

builder.Services.Configure<SharakOptions>(builder.Configuration.GetSection("Sharak"));
builder.Services.AddSingleton<TimeProvider>(TimeProvider.System);
builder.Services.AddSingleton<Database>();
builder.Services.AddSingleton<EvidenceChain>();
builder.Services.AddSingleton<TokenFactory>();
builder.Services.AddSingleton<TokenService>();
builder.Services.AddSingleton<SourceReputation>();
builder.Services.AddSingleton<HitClassifier>();
builder.Services.AddSingleton<AlertService>();
builder.Services.AddSingleton<CaseService>();
builder.Services.AddSingleton<HitIngestService>();
builder.Services.AddSingleton<DnsServer>();
builder.Services.AddHostedService(provider => provider.GetRequiredService<DnsServer>());
builder.Services.AddHttpClient();
builder.Services.AddRazorPages();

var app = builder.Build();

app.Services.GetRequiredService<Database>().Initialize();

var options = app.Services.GetRequiredService<IOptions<SharakOptions>>().Value;
if (options.AdminKey.StartsWith("dev-", StringComparison.Ordinal) ||
    options.EvidenceKey.StartsWith("dev-", StringComparison.Ordinal) ||
    options.CloudTrailHmacKey.StartsWith("dev-", StringComparison.Ordinal))
{
    app.Logger.LogWarning(
        "One or more signing keys are still set to their development defaults. Set Sharak:AdminKey, Sharak:EvidenceKey and Sharak:CloudTrailHmacKey before exposing this service.");
}

app.UseStaticFiles();
app.MapRazorPages();
app.MapCanaryEndpoints();

app.Run();

public partial class Program;
