using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Sharak.Domain;
using Sharak.Ingestion;
using Sharak.Tokens;

namespace Sharak.Dns;

/// <summary>
/// Authoritative-style UDP listener for the token zone. A resolution of
/// &lt;token&gt;.Zone is the hit; the answer is a sinkhole address so nothing
/// downstream can be reached through it.
/// </summary>
public sealed class DnsServer : BackgroundService
{
    private readonly TokenService _tokens;
    private readonly HitIngestService _ingest;
    private readonly IOptions<SharakOptions> _options;
    private readonly ILogger<DnsServer> _log;
    private readonly TaskCompletionSource _ready = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public DnsServer(
        TokenService tokens,
        HitIngestService ingest,
        IOptions<SharakOptions> options,
        ILogger<DnsServer> log)
    {
        _tokens = tokens;
        _ingest = ingest;
        _options = options;
        _log = log;
    }

    /// <summary>Port actually bound. Differs from configuration when 0 was requested.</summary>
    public int BoundPort { get; private set; } = -1;

    /// <summary>Completes once the socket is listening, so a test can send a query without polling.</summary>
    public Task Ready => _ready.Task;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var options = _options.Value;
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Any, options.DnsPort));
        BoundPort = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        _ready.TrySetResult();
        _log.LogInformation("DNS listener for zone {Zone} bound on udp/{Port}, answering {Answer}",
            options.Zone, BoundPort, options.DnsAnswer);

        while (!stoppingToken.IsCancellationRequested)
        {
            UdpReceiveResult received;
            try
            {
                received = await udp.ReceiveAsync(stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (SocketException ex)
            {
                _log.LogWarning(ex, "DNS receive failed");
                continue;
            }

            try
            {
                await HandleAsync(udp, received, stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _log.LogWarning(ex, "DNS query handling failed for {Remote}", received.RemoteEndPoint);
            }
        }
    }

    internal async Task HandleAsync(UdpClient udp, UdpReceiveResult received, CancellationToken cancellationToken)
    {
        var packet = received.Buffer;
        if (!DnsMessage.TryParseQuery(packet, out var query, out var questionLength))
        {
            return;
        }

        var options = _options.Value;
        var zone = options.Zone.TrimEnd('.').ToLowerInvariant();
        var name = query.Name.TrimEnd('.').ToLowerInvariant();
        var suffix = "." + zone;

        IPAddress? answer = null;
        string? tokenId = null;

        if (name.EndsWith(suffix, StringComparison.Ordinal))
        {
            var label = name[..^suffix.Length];
            if (label.Length > 0 && !label.Contains('.'))
            {
                var token = await _tokens.FindAsync(label, cancellationToken);
                if (token is { Kind: TokenKind.Dns, Active: true })
                {
                    answer = IPAddress.Parse(options.DnsAnswer);
                    tokenId = token.Id;
                }
            }
        }

        var response = DnsMessage.BuildResponse(packet, query, questionLength, answer);
        await udp.SendAsync(response, received.RemoteEndPoint, cancellationToken);

        if (tokenId is null)
        {
            return;
        }

        await _ingest.IngestAsync(new HitRequest(
            tokenId,
            received.RemoteEndPoint.Address.ToString(),
            null,
            "QUERY",
            $"dns:{name}",
            "dns",
            JsonSerializer.Serialize(new
            {
                qtype = query.Type,
                resolver = received.RemoteEndPoint.ToString(),
                answer = options.DnsAnswer
            })), cancellationToken);
    }
}
