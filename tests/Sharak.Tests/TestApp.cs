using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Sharak.Tests;

/// <summary>
/// One isolated service instance per test: its own SQLite file, its own ephemeral
/// DNS port, fixed signing keys.
/// </summary>
public sealed class TestApp : IDisposable
{
    public const string AdminKey = "test-admin-key";
    public const string CloudTrailKey = "test-cloudtrail-key";

    private readonly string _root;

    public TestApp(Action<Dictionary<string, string?>>? configure = null)
    {
        _root = Path.Combine(Path.GetTempPath(), "sharak-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_root);
        DatabasePath = Path.Combine(_root, "canary.db");

        var settings = new Dictionary<string, string?>
        {
            ["Sharak:DatabasePath"] = DatabasePath,
            ["Sharak:DnsPort"] = "0",
            ["Sharak:PublicBaseUrl"] = "http://localhost",
            ["Sharak:AdminKey"] = AdminKey,
            ["Sharak:EvidenceKey"] = "test-evidence-key-0123456789abcdef",
            ["Sharak:CloudTrailHmacKey"] = CloudTrailKey,
            ["Sharak:AlertWebhookUrl"] = "",
            ["Sharak:DedupWindowSeconds"] = "600",
            ["Sharak:CampaignTokenThreshold"] = "3",
            ["Sharak:CampaignWindowHours"] = "24"
        };
        configure?.Invoke(settings);

        Factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureAppConfiguration((_, configuration) =>
                configuration.AddInMemoryCollection(settings));
        });
    }

    public string DatabasePath { get; }

    public WebApplicationFactory<Program> Factory { get; }

    public HttpClient CreateClient() => Factory.CreateClient();

    public T Service<T>() where T : notnull => Factory.Services.GetRequiredService<T>();

    public HttpClient CreateAdminClient()
    {
        var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-Admin-Key", AdminKey);
        return client;
    }

    public void Dispose()
    {
        Factory.Dispose();
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
            // A pooled SQLite handle can outlive the host on some systems; the temp
            // directory is disposable either way.
        }
    }
}
