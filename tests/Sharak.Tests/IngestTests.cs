using Microsoft.Data.Sqlite;
using Sharak.Alerts;
using Sharak.Correlation;
using Sharak.Data;
using Sharak.Domain;
using Sharak.Evidence;
using Sharak.Ingestion;
using Sharak.Tokens;

namespace Sharak.Tests;

public class IngestTests
{
    private const string BrowserAgent =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    private static Task<IssuedToken> NewTokenAsync(TestApp app, TokenKind kind = TokenKind.Url, string label = "finance share")
        => app.Service<TokenService>().CreateAsync(kind, label, "planted in the supplier pack", "test");

    private static Task<IngestOutcome> HitAsync(
        TestApp app,
        string tokenId,
        string sourceIp = "198.51.100.7",
        string? userAgent = "curl/8.5.0",
        string stage = "page")
        => app.Service<HitIngestService>().IngestAsync(new HitRequest(
            tokenId, sourceIp, userAgent, "GET", $"/t/{tokenId}", stage));

    [Fact]
    public async Task FirstHitOpensACaseWithEvidence()
    {
        using var app = new TestApp();
        var token = await NewTokenAsync(app);

        var outcome = await HitAsync(app, token.Token.Id);

        Assert.True(outcome.Accepted);
        Assert.False(outcome.Duplicate);
        Assert.NotNull(outcome.CaseId);
        Assert.Equal("automated_scanner", outcome.Classification);
        Assert.Equal(Severity.Low, outcome.Severity);

        var row = await app.Service<CaseService>().GetAsync(outcome.CaseId!);
        Assert.NotNull(row);
        Assert.Equal("token", row!.Kind);
        Assert.Equal(1, row.HitCount);
        Assert.Equal("open", row.Status);

        await using var connection = app.Service<Database>().Open();
        var evidence = await app.Service<EvidenceChain>().ReadAsync(connection, outcome.CaseId!);
        Assert.Equal(2, evidence.Count);
        Assert.Equal("case_opened", evidence[0].Kind);
        Assert.Equal("hit_observed", evidence[1].Kind);
    }

    [Fact]
    public async Task RepeatedHitInsideTheWindowCollapses()
    {
        using var app = new TestApp();
        var token = await NewTokenAsync(app);

        var first = await HitAsync(app, token.Token.Id);
        var second = await HitAsync(app, token.Token.Id);
        var third = await HitAsync(app, token.Token.Id);

        Assert.False(first.Duplicate);
        Assert.True(second.Duplicate);
        Assert.True(third.Duplicate);
        Assert.Equal(3, third.Occurrences);
        Assert.Equal(first.CaseId, third.CaseId);

        var hits = await app.Service<HitIngestService>().ListForCaseAsync(first.CaseId!);
        Assert.Single(hits);
        Assert.Equal(3, hits[0].Occurrences);

        await using var connection = app.Service<Database>().Open();
        var evidence = await app.Service<EvidenceChain>().ReadAsync(connection, first.CaseId!);
        Assert.Equal(2, evidence.Count);
    }

    [Fact]
    public async Task ADifferentStageIsADifferentHit()
    {
        using var app = new TestApp();
        var token = await NewTokenAsync(app);

        var page = await HitAsync(app, token.Token.Id, userAgent: BrowserAgent, stage: "page");
        var pixel = await HitAsync(app, token.Token.Id, userAgent: BrowserAgent, stage: "pixel");

        Assert.False(page.Duplicate);
        Assert.False(pixel.Duplicate);
        Assert.Equal(page.CaseId, pixel.CaseId);

        var hits = await app.Service<HitIngestService>().ListForCaseAsync(page.CaseId!);
        Assert.Equal(2, hits.Count);
        Assert.True(pixel.Confidence > page.Confidence, "the pixel after the page should carry the rendered client bonus");
    }

    [Fact]
    public async Task ARepeatHitThatClassifiesStrongerEscalatesTheCase()
    {
        using var app = new TestApp();
        var token = await NewTokenAsync(app);

        var scanner = await HitAsync(app, token.Token.Id);
        var human = await HitAsync(app, token.Token.Id, userAgent: BrowserAgent);

        Assert.Equal(Severity.Low, scanner.Severity);
        Assert.True(human.Duplicate, "same stage inside the same window is a duplicate");
        Assert.True(human.Severity >= Severity.High, "the stronger classification should be reported back");

        var row = await app.Service<CaseService>().GetAsync(scanner.CaseId!);
        Assert.True(Enum.Parse<Severity>(row!.Severity, ignoreCase: true) >= Severity.High);

        await using var connection = app.Service<Database>().Open();
        var evidence = await app.Service<EvidenceChain>().ReadAsync(connection, row.Id);
        Assert.Contains(evidence, entry => entry.Kind == "severity_escalated");
    }

    [Fact]
    public async Task UnknownAndRetiredTokensAreRejected()
    {
        using var app = new TestApp();

        var unknown = await HitAsync(app, "tkthisdoesnotexist0000");
        Assert.False(unknown.Accepted);
        Assert.Equal("unknown token", unknown.RejectReason);

        var token = await NewTokenAsync(app);
        await app.Service<TokenService>().SetActiveAsync(token.Token.Id, false);
        var retired = await HitAsync(app, token.Token.Id);
        Assert.False(retired.Accepted);
        Assert.Equal("token retired", retired.RejectReason);
    }

    [Fact]
    public async Task ASourceTouchingThreeTokensGetsACampaignCase()
    {
        using var app = new TestApp();
        var tokens = new List<IssuedToken>();
        for (var i = 0; i < 3; i++)
        {
            tokens.Add(await NewTokenAsync(app, label: $"document {i}"));
        }

        IngestOutcome? last = null;
        foreach (var token in tokens)
        {
            last = await HitAsync(app, token.Token.Id, sourceIp: "198.51.100.99", userAgent: BrowserAgent);
        }

        Assert.NotNull(last);
        var row = await app.Service<CaseService>().GetAsync(last!.CaseId!);
        Assert.NotNull(row);
        Assert.Equal("campaign", row!.Kind);
        Assert.True(Enum.Parse<Severity>(row.Severity, ignoreCase: true) >= Severity.High);
        Assert.Equal(3, row.DistinctTokens);

        await using var connection = app.Service<Database>().Open();
        var evidence = await app.Service<EvidenceChain>().ReadAsync(connection, row.Id);
        Assert.Contains(evidence, entry => entry.Kind == "campaign_detected");
    }

    [Fact]
    public async Task AFreshScannerHitDoesNotEscalateButAHumanOneDoes()
    {
        using var app = new TestApp();
        var token = await NewTokenAsync(app);

        var scanner = await HitAsync(app, token.Token.Id);
        Assert.Equal(Severity.Low, scanner.Severity);

        var human = await HitAsync(app, token.Token.Id, userAgent: BrowserAgent, stage: "pixel");
        Assert.True(human.Severity >= Severity.High);

        var row = await app.Service<CaseService>().GetAsync(scanner.CaseId!);
        Assert.Equal("critical", row!.Severity);

        await using var connection = app.Service<Database>().Open();
        var evidence = await app.Service<EvidenceChain>().ReadAsync(connection, row.Id);
        Assert.Contains(evidence, entry => entry.Kind == "severity_escalated");

        var alerts = await app.Service<AlertService>().ListAsync();
        Assert.True(alerts.Count >= 2, "the case open and the escalation should each raise an alert");
    }

    [Fact]
    public async Task SourceStatisticsAreRecorded()
    {
        using var app = new TestApp();
        var first = await NewTokenAsync(app);
        var second = await NewTokenAsync(app, label: "second document");

        await HitAsync(app, first.Token.Id, sourceIp: "198.51.100.10");
        await HitAsync(app, second.Token.Id, sourceIp: "203.0.113.11");

        await using var connection = app.Service<Database>().Open();
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*), SUM(hit_count) FROM sources;";
        await using var reader = await command.ExecuteReaderAsync();
        Assert.True(await reader.ReadAsync());
        Assert.Equal(2, reader.GetInt32(0));
        Assert.Equal(2, reader.GetInt32(1));
    }

    [Fact]
    public async Task TamperingWithAPayloadBreaksTheChain()
    {
        using var app = new TestApp();
        var token = await NewTokenAsync(app);
        var outcome = await HitAsync(app, token.Token.Id);

        await using var connection = app.Service<Database>().Open();
        await using (var tamper = connection.CreateCommand())
        {
            tamper.CommandText = "UPDATE evidence SET payload = replace(payload, '198.51.100.7', '203.0.113.200') WHERE case_id = $case AND seq = 2;";
            tamper.Parameters.AddWithValue("$case", outcome.CaseId!);
            Assert.Equal(1, await tamper.ExecuteNonQueryAsync());
        }

        var verification = await app.Service<EvidenceChain>().VerifyAsync(connection, outcome.CaseId!);
        Assert.False(verification.Valid);
        Assert.Equal(2L, verification.FailureSeq);
        Assert.Contains("hash does not match", verification.Failure);
    }

    [Fact]
    public async Task DeletingAnEntryIsDetected()
    {
        using var app = new TestApp();
        var token = await NewTokenAsync(app);
        var page = await HitAsync(app, token.Token.Id, userAgent: BrowserAgent, stage: "page");
        await HitAsync(app, token.Token.Id, userAgent: BrowserAgent, stage: "pixel");

        await using var connection = app.Service<Database>().Open();
        await using (var delete = connection.CreateCommand())
        {
            delete.CommandText = "DELETE FROM evidence WHERE case_id = $case AND seq = 2;";
            delete.Parameters.AddWithValue("$case", page.CaseId!);
            Assert.Equal(1, await delete.ExecuteNonQueryAsync());
        }

        var verification = await app.Service<EvidenceChain>().VerifyAsync(connection, page.CaseId!);
        Assert.False(verification.Valid);
        Assert.Equal(2L, verification.FailureSeq);
    }

    [Fact]
    public async Task ASealedCaseNoticesEvidenceAddedAfterwards()
    {
        using var app = new TestApp();
        var token = await NewTokenAsync(app);
        var outcome = await HitAsync(app, token.Token.Id);

        var chain = app.Service<EvidenceChain>();
        await using var connection = app.Service<Database>().Open();
        await chain.SealAsync(connection, outcome.CaseId!, DateTimeOffset.UtcNow);

        var sealedVerification = await chain.VerifyAsync(connection, outcome.CaseId!);
        Assert.True(sealedVerification.Valid);
        Assert.True(sealedVerification.SealMatches);

        await HitAsync(app, token.Token.Id, userAgent: BrowserAgent, stage: "pixel");

        var afterVerification = await chain.VerifyAsync(connection, outcome.CaseId!);
        Assert.False(afterVerification.Valid);
        Assert.Contains("seal", afterVerification.Failure);
    }

    [Fact]
    public async Task ClosingACaseSealsItAndKeepsTheChainVerifiable()
    {
        using var app = new TestApp();
        var token = await NewTokenAsync(app);
        var outcome = await HitAsync(app, token.Token.Id, userAgent: BrowserAgent);

        var closed = await app.Service<CaseService>().SetStatusAsync(
            outcome.CaseId!, "closed", "analyst", DateTimeOffset.UtcNow);
        Assert.True(closed);

        await using var connection = app.Service<Database>().Open();
        var verification = await app.Service<EvidenceChain>().VerifyAsync(connection, outcome.CaseId!);
        Assert.True(verification.Valid);
        Assert.NotNull(verification.SealRoot);

        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT status FROM cases WHERE id = $id;";
        command.Parameters.AddWithValue("$id", outcome.CaseId!);
        Assert.Equal("closed", (string?)await command.ExecuteScalarAsync());
    }
}
