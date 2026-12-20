using System.Net;
using Sharak;
using Sharak.Dns;
using Sharak.Domain;
using Sharak.Evidence;
using Sharak.Ingestion;
using Sharak.Tokens;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Sharak.Tests;

public class TokenFactoryTests
{
    [Fact]
    public void TokenIds_AreUniqueAndSafeAsDnsLabels()
    {
        var factory = new TokenFactory();
        var ids = Enumerable.Range(0, 500).Select(_ => factory.NewTokenId()).ToHashSet();

        Assert.Equal(500, ids.Count);
        Assert.All(ids, id =>
        {
            Assert.StartsWith("tk", id);
            Assert.Equal(22, id.Length);
            Assert.Matches("^tk[a-z2-7]{20}$", id);
        });
    }

    [Fact]
    public void AccessKeyIds_LookLikeLongLivedCloudKeys()
    {
        var factory = new TokenFactory();
        var keys = Enumerable.Range(0, 200).Select(_ => factory.NewAccessKeyId()).ToHashSet();

        Assert.Equal(200, keys.Count);
        Assert.All(keys, key => Assert.Matches("^AKIA[A-Z2-7]{16}$", key));
    }

    [Fact]
    public void Secrets_AreFortyCharacters_AndHashIsStable()
    {
        var factory = new TokenFactory();
        var secret = factory.NewSecret();

        Assert.Equal(40, secret.Length);
        Assert.Equal(TokenFactory.HashSecret(secret), TokenFactory.HashSecret(secret));
        Assert.NotEqual(TokenFactory.HashSecret(secret), TokenFactory.HashSecret(secret + "x"));
        Assert.Equal(64, TokenFactory.HashSecret(secret).Length);
    }
}

public class SourceReputationTests
{
    private static SourceReputation Build(params string[] extra) => new(Options.Create(new SharakOptions
    {
        ExtraHostingRanges = extra.Length == 0 ? null : string.Join(',', extra)
    }));

    [Theory]
    [InlineData("203.0.113.45", "203.0.113.0/24")]
    [InlineData("::ffff:198.51.100.9", "198.51.100.0/24")]
    [InlineData("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64")]
    public void SourceKeys_CollapseToTheCorrelatingNetwork(string address, string expected)
    {
        Assert.Equal(expected, SourceReputation.NormalizeSource(address));
    }

    [Fact]
    public void HostingAndPrivateSpaceAreClassified()
    {
        var reputation = Build();

        Assert.Equal("hosting", reputation.Describe("52.94.12.7").NetworkClass);
        Assert.Equal("hosting", reputation.Describe("104.16.44.1").NetworkClass);
        Assert.Equal("private", reputation.Describe("127.0.0.1").NetworkClass);
        Assert.Equal("private", reputation.Describe("10.4.5.6").NetworkClass);
        Assert.Equal("unknown", reputation.Describe("203.0.113.45").NetworkClass);
    }

    [Fact]
    public void ExtraHostingRangesAreHonoured()
    {
        var reputation = Build("203.0.113.0/24");
        Assert.Equal("hosting", reputation.Describe("203.0.113.45").NetworkClass);
    }

    [Theory]
    [InlineData("curl/8.5.0", true)]
    [InlineData("python-requests/2.31.0", true)]
    [InlineData("Mozilla/5.0 zgrab/0.x", true)]
    [InlineData("Mozilla/5.0 (Macintosh) Chrome/131.0 Safari/537.36", false)]
    public void ScannerAgentsAreRecognised(string userAgent, bool expected)
    {
        Assert.Equal(expected, Build().IsKnownScannerAgent(userAgent));
    }
}

public class HitClassifierTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);

    private static Classification Classify(
        TokenKind kind = TokenKind.Url,
        string? userAgent = "curl/8.5.0",
        string networkClass = "unknown",
        string? stage = "page",
        int priorHits = 0,
        int distinctTokens = 1,
        bool pageThenPixel = false,
        TimeSpan? tokenAge = null)
    {
        var classifier = new HitClassifier(new SourceReputation(Options.Create(new SharakOptions())));
        return classifier.Classify(new ClassificationInput(
            kind,
            userAgent,
            "GET",
            "/t/tktoken",
            stage,
            networkClass,
            priorHits,
            distinctTokens,
            Now - (tokenAge ?? TimeSpan.FromMinutes(5)),
            Now,
            pageThenPixel));
    }

    [Fact]
    public void ScannerOnAUrlTokenStaysLow()
    {
        var result = Classify();

        Assert.Equal("automated_scanner", result.Label);
        Assert.Equal(Severity.Low, result.Severity);
        Assert.Contains(result.Reasons, reason => reason.Contains("scanner"));
    }

    [Fact]
    public void BrowserOnAUrlTokenReachesHigh()
    {
        var result = Classify(userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 Safari/537.36");

        Assert.Equal("interactive_human", result.Label);
        Assert.Equal(Severity.High, result.Severity);
        Assert.InRange(result.Score, 65, 100);
    }

    [Fact]
    public void CloudCredentialUseIsHighOrCriticalOnItsOwn()
    {
        var result = Classify(
            kind: TokenKind.CloudCredential,
            userAgent: "aws-cli/2.15.0 Python/3.11",
            stage: "sts");

        Assert.Equal("cloud_credential_use", result.Label);
        Assert.True(result.Severity >= Severity.High, $"expected high or critical, got {result.Severity}");
    }

    [Fact]
    public void HostingSpaceReducesConfidence()
    {
        var fromHosting = Classify(networkClass: "hosting");
        var fromUnknown = Classify(networkClass: "unknown");

        Assert.True(fromHosting.Score < fromUnknown.Score);
        Assert.Contains(fromHosting.Reasons, reason => reason.Contains("hosting"));
    }

    [Fact]
    public void PixelAfterPageAddsTheRenderedClientBonus()
    {
        var withPixel = Classify(stage: "pixel", pageThenPixel: true, userAgent: "Mozilla/5.0 Chrome/131.0");
        var withoutPixel = Classify(stage: "pixel", pageThenPixel: false, userAgent: "Mozilla/5.0 Chrome/131.0");

        Assert.True(withPixel.Score - withoutPixel.Score >= 20);
    }

    [Fact]
    public void SourceTouchingSeveralTokensIsLabelledASweeper()
    {
        var result = Classify(distinctTokens: 3);

        Assert.Equal("deliberate_sweeper", result.Label);
        Assert.Contains(result.Reasons, reason => reason.Contains("distinct tokens"));
    }

    [Fact]
    public void AgedTokensCarryMoreWeightThanFreshOnes()
    {
        var fresh = Classify(tokenAge: TimeSpan.FromMinutes(2));
        var aged = Classify(tokenAge: TimeSpan.FromDays(3));

        Assert.True(aged.Score > fresh.Score);
    }
}

public class DnsMessageTests
{
    internal static byte[] BuildQuery(string name, ushort id = 0x4242, ushort type = 1)
    {
        var bytes = new List<byte>();
        bytes.Add((byte)(id >> 8));
        bytes.Add((byte)(id & 0xFF));
        bytes.AddRange([0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        foreach (var label in name.Split('.'))
        {
            bytes.Add((byte)label.Length);
            bytes.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
        }

        bytes.Add(0);
        bytes.Add((byte)(type >> 8));
        bytes.Add((byte)(type & 0xFF));
        bytes.Add(0x00);
        bytes.Add(0x01);
        return bytes.ToArray();
    }

    [Fact]
    public void ParsesTheQuestion()
    {
        var packet = BuildQuery("tkabcdefghijklmnopqrst.canary.test");

        Assert.True(DnsMessage.TryParseQuery(packet, out var query, out var questionLength));
        Assert.Equal("tkabcdefghijklmnopqrst.canary.test", query.Name);
        Assert.Equal(DnsMessage.TypeA, query.Type);
        Assert.Equal(packet.Length - 12, questionLength);
    }

    [Fact]
    public void RejectsAResponse()
    {
        var packet = BuildQuery("tkabcdefghijklmnopqrst.canary.test");
        packet[2] = 0x81;
        packet[3] = 0x80;

        Assert.False(DnsMessage.TryParseQuery(packet, out _, out _));
    }

    [Fact]
    public void UnknownNamesGetNxDomain()
    {
        var packet = BuildQuery("nothing.canary.test");
        Assert.True(DnsMessage.TryParseQuery(packet, out var query, out var length));

        var response = DnsMessage.BuildResponse(packet, query, length, null);

        Assert.Equal(0x8183, (response[2] << 8) | response[3]);
        Assert.Equal(0, (response[6] << 8) | response[7]);
    }

    [Fact]
    public void KnownNamesGetTheSinkholeAddress()
    {
        var packet = BuildQuery("tkabcdefghijklmnopqrst.canary.test");
        Assert.True(DnsMessage.TryParseQuery(packet, out var query, out var length));

        var response = DnsMessage.BuildResponse(packet, query, length, IPAddress.Parse("10.66.0.1"));

        Assert.Equal(1, (response[6] << 8) | response[7]);
        Assert.Equal(IPAddress.Parse("10.66.0.1").GetAddressBytes(), response[^4..]);
    }
}

public class EvidenceChainGuardTests
{
    [Fact]
    public void AShortKeyIsRefused()
    {
        Assert.Throws<InvalidOperationException>(() => new EvidenceChain(
            Options.Create(new SharakOptions { EvidenceKey = "short" }),
            NullLogger<EvidenceChain>.Instance));
    }
}
