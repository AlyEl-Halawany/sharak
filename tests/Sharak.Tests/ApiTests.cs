using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Sharak.Correlation;

namespace Sharak.Tests;

public class ApiTests
{
    private const string BrowserAgent =
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15";

    private static async Task<JsonElement> CreateTokenAsync(TestApp app, string kind, string label)
    {
        using var client = app.CreateAdminClient();
        using var response = await client.PostAsJsonAsync("/api/tokens", new { kind, label, memo = "api test" });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return document.RootElement.Clone();
    }

    private static async Task<HttpResponseMessage> TriggerDocumentAsync(TestApp app, string tokenId, string userAgent)
    {
        using var client = app.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, $"/t/{tokenId}");
        request.Headers.Add("User-Agent", userAgent);
        return await client.SendAsync(request);
    }

    [Fact]
    public async Task HealthIsPublic()
    {
        using var app = new TestApp();
        using var client = app.CreateClient();

        using var response = await client.GetAsync("/api/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task TokenCreationRequiresTheAdminKey()
    {
        using var app = new TestApp();
        using var client = app.CreateClient();

        using var anonymous = await client.PostAsJsonAsync("/api/tokens", new { kind = "url", label = "x" });
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);

        using var wrong = await client.PostAsJsonAsync("/api/tokens", new { kind = "url", label = "x" });
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
    }

    [Fact]
    public async Task EachKindIsIssuedWithTheRightArtifact()
    {
        using var app = new TestApp();

        var url = await CreateTokenAsync(app, "url", "wiki page");
        var dns = await CreateTokenAsync(app, "dns", "dns name");
        var cloud = await CreateTokenAsync(app, "cloud", "ci runner key");

        Assert.StartsWith("http://localhost/t/", url.GetProperty("artifact").GetString());
        Assert.EndsWith(".canary.test", dns.GetProperty("artifact").GetString());
        Assert.Matches("^AKIA[A-Z2-7]{16}$", cloud.GetProperty("access_key_id").GetString()!);
        Assert.Equal(40, cloud.GetProperty("secret_access_key").GetString()!.Length);
    }

    [Fact]
    public async Task ADocumentHitOpensACaseAndTheEvidenceVerifies()
    {
        using var app = new TestApp();
        var token = await CreateTokenAsync(app, "url", "supplier pack");
        var id = token.GetProperty("id").GetString()!;

        using var response = await TriggerDocumentAsync(app, id, BrowserAgent);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("Vendor onboarding pack", await response.Content.ReadAsStringAsync());

        using var client = app.CreateClient();
        using var cases = JsonDocument.Parse(await client.GetStringAsync("/api/cases"));
        Assert.Equal(1, cases.RootElement.GetArrayLength());
        var caseId = cases.RootElement[0].GetProperty("id").GetString()!;
        Assert.Equal("high", cases.RootElement[0].GetProperty("severity").GetString());

        using var verification = JsonDocument.Parse(await client.GetStringAsync($"/api/cases/{caseId}/evidence/verify"));
        Assert.True(verification.RootElement.GetProperty("valid").GetBoolean());
        Assert.Equal(2, verification.RootElement.GetProperty("entries").GetInt32());
    }

    [Fact]
    public async Task APixelFetchAfterThePageEscalatesTheCase()
    {
        using var app = new TestApp();
        var token = await CreateTokenAsync(app, "url", "supplier pack");
        var id = token.GetProperty("id").GetString()!;

        await TriggerDocumentAsync(app, id, BrowserAgent);

        using var client = app.CreateClient();
        using var pixelRequest = new HttpRequestMessage(HttpMethod.Get, $"/t/{id}/pixel.png");
        pixelRequest.Headers.Add("User-Agent", BrowserAgent);
        using var pixel = await client.SendAsync(pixelRequest);
        Assert.Equal(HttpStatusCode.OK, pixel.StatusCode);
        Assert.Equal("image/png", pixel.Content.Headers.ContentType?.MediaType);

        using var cases = JsonDocument.Parse(await client.GetStringAsync("/api/cases"));
        Assert.Equal("critical", cases.RootElement[0].GetProperty("severity").GetString());
    }

    [Fact]
    public async Task ARetiredTokenStopsAnswering()
    {
        using var app = new TestApp();
        var token = await CreateTokenAsync(app, "url", "retired soon");
        var id = token.GetProperty("id").GetString()!;

        using var client = app.CreateAdminClient();
        using var retire = await client.PostAsync($"/api/tokens/{id}/retire", null);
        Assert.Equal(HttpStatusCode.OK, retire.StatusCode);

        using var response = await TriggerDocumentAsync(app, id, BrowserAgent);
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task CloudTrailDeliveryRejectsAnUnsignedBody()
    {
        using var app = new TestApp();
        var token = await CreateTokenAsync(app, "cloud", "ci runner key");
        var key = token.GetProperty("access_key_id").GetString()!;

        using var client = app.CreateClient();
        var body = CloudTrailBody(key);
        using var content = new StringContent(body, Encoding.UTF8, "application/json");
        content.Headers.Add("X-Sharak-Signature", "deadbeef");

        using var response = await client.PostAsync("/ingest/cloudtrail", content);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task CloudTrailDeliveryRecordsASignedEvent()
    {
        using var app = new TestApp();
        var token = await CreateTokenAsync(app, "cloud", "ci runner key");
        var key = token.GetProperty("access_key_id").GetString()!;
        var body = CloudTrailBody(key);

        using var client = app.CreateClient();
        using var content = new StringContent(body, Encoding.UTF8, "application/json");
        content.Headers.Add("X-Sharak-Signature", Sign(body));

        using var response = await client.PostAsync("/ingest/cloudtrail", content);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.True(document.RootElement.GetProperty("accepted").GetBoolean());
        Assert.Equal("cloud_credential_use", document.RootElement.GetProperty("classification").GetString());
        Assert.True(document.RootElement.GetProperty("severity").GetString() is "high" or "critical");
    }

    [Fact]
    public async Task APresentedCloudKeyIsRecordedAndRefused()
    {
        using var app = new TestApp();
        var token = await CreateTokenAsync(app, "cloud", "ci runner key");
        var key = token.GetProperty("access_key_id").GetString()!;

        using var client = app.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/sts?Action=GetCallerIdentity&Version=2011-06-15");
        request.Headers.Add("Authorization",
            $"AWS4-HMAC-SHA256 Credential={key}/20261220/us-east-1/sts/aws4_request, SignedHeaders=host, Signature=abc123");
        request.Headers.Add("User-Agent", "aws-cli/2.15.0 Python/3.11.6");

        using var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("InvalidClientTokenId", await response.Content.ReadAsStringAsync());

        using var cases = JsonDocument.Parse(await client.GetStringAsync("/api/cases"));
        Assert.Equal(1, cases.RootElement.GetArrayLength());
        Assert.Contains("cloud", cases.RootElement[0].GetProperty("title").GetString());
    }

    [Fact]
    public async Task ClosingACaseThroughTheApiSealsIt()
    {
        using var app = new TestApp();
        var token = await CreateTokenAsync(app, "url", "supplier pack");
        var id = token.GetProperty("id").GetString()!;
        await TriggerDocumentAsync(app, id, BrowserAgent);

        using var client = app.CreateAdminClient();
        using var cases = JsonDocument.Parse(await client.GetStringAsync("/api/cases"));
        var caseId = cases.RootElement[0].GetProperty("id").GetString()!;

        using var close = await client.PostAsJsonAsync($"/api/cases/{caseId}/status", new { status = "closed" });
        Assert.Equal(HttpStatusCode.OK, close.StatusCode);

        using var verification = JsonDocument.Parse(await client.GetStringAsync($"/api/cases/{caseId}/evidence/verify"));
        Assert.True(verification.RootElement.GetProperty("valid").GetBoolean());
        Assert.True(verification.RootElement.GetProperty("sealMatches").GetBoolean());
    }

    [Fact]
    public async Task AnalystPagesRender()
    {
        using var app = new TestApp();
        var token = await CreateTokenAsync(app, "url", "supplier pack");
        var id = token.GetProperty("id").GetString()!;
        await TriggerDocumentAsync(app, id, BrowserAgent);

        using var client = app.CreateClient();
        foreach (var path in new[] { "/", "/Cases", "/Tokens", "/Alerts" })
        {
            using var response = await client.GetAsync(path);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        using var cases = JsonDocument.Parse(await client.GetStringAsync("/api/cases"));
        var caseId = cases.RootElement[0].GetProperty("id").GetString()!;
        using var detail = await client.GetAsync($"/Cases/{caseId}");
        Assert.Equal(HttpStatusCode.OK, detail.StatusCode);
        Assert.Contains("Evidence chain", await detail.Content.ReadAsStringAsync());
    }

    private static string CloudTrailBody(string accessKey) => $$"""
        {
          "eventVersion": "1.09",
          "eventTime": "2026-12-20T09:14:22Z",
          "eventName": "GetCallerIdentity",
          "sourceIPAddress": "198.51.100.23",
          "userAgent": "aws-cli/2.15.0 Python/3.11.6",
          "userIdentity": { "type": "IAMUser", "accessKeyId": "{{accessKey}}" },
          "requestParameters": { "accessKeyId": "{{accessKey}}" }
        }
        """;

    private static string Sign(string body) => Convert.ToHexStringLower(
        HMACSHA256.HashData(Encoding.UTF8.GetBytes(TestApp.CloudTrailKey), Encoding.UTF8.GetBytes(body)));
}
