using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;
using Sharak.Alerts;
using Sharak.Correlation;
using Sharak.Data;
using Sharak.Domain;
using Sharak.Tokens;

namespace Sharak.Ingestion;

public sealed record HitRequest(
    string TokenId,
    string SourceIp,
    string? UserAgent,
    string Method,
    string Path,
    string? Stage = null,
    string? Detail = null);

public sealed record IngestOutcome(
    bool Accepted,
    string? RejectReason,
    long HitId,
    bool Duplicate,
    string? CaseId,
    string Classification,
    int Confidence,
    Severity Severity,
    IReadOnlyList<string> Reasons,
    int Occurrences)
{
    public static IngestOutcome Rejected(string reason) =>
        new(false, reason, 0, false, null, "rejected", 0, Domain.Severity.Low, Array.Empty<string>(), 0);
}

public sealed record HitRow(
    long Id,
    string TokenId,
    string Kind,
    string SourceIp,
    string SourceKey,
    string NetworkClass,
    string? UserAgent,
    string Method,
    string Path,
    string? Stage,
    string Classification,
    int Confidence,
    string Severity,
    int Occurrences,
    DateTimeOffset FirstSeenAt,
    DateTimeOffset LastSeenAt,
    string? CaseId);

/// <summary>
/// The ingest path: identify the token, describe the source, classify, deduplicate,
/// then hand a new hit to correlation. Duplicates only bump a counter; they never
/// create a second case or a second piece of evidence.
/// </summary>
public sealed class HitIngestService
{
    private readonly Database _db;
    private readonly TokenService _tokens;
    private readonly HitClassifier _classifier;
    private readonly SourceReputation _reputation;
    private readonly CaseService _cases;
    private readonly AlertService _alerts;
    private readonly IOptions<SharakOptions> _options;
    private readonly TimeProvider _time;
    private readonly ILogger<HitIngestService> _log;

    public HitIngestService(
        Database db,
        TokenService tokens,
        HitClassifier classifier,
        SourceReputation reputation,
        CaseService cases,
        AlertService alerts,
        IOptions<SharakOptions> options,
        TimeProvider time,
        ILogger<HitIngestService> log)
    {
        _db = db;
        _tokens = tokens;
        _classifier = classifier;
        _reputation = reputation;
        _cases = cases;
        _alerts = alerts;
        _options = options;
        _time = time;
        _log = log;
    }

    public async Task<IngestOutcome> IngestAsync(HitRequest request, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(request.TokenId))
        {
            return IngestOutcome.Rejected("token id missing");
        }

        var token = await _tokens.FindAsync(request.TokenId, cancellationToken);
        if (token is null)
        {
            return IngestOutcome.Rejected("unknown token");
        }

        if (!token.Active)
        {
            return IngestOutcome.Rejected("token retired");
        }

        var options = _options.Value;
        var now = _time.GetUtcNow();
        var profile = _reputation.Describe(request.SourceIp);

        await using var connection = _db.Open();
        await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(cancellationToken);

        var (priorHits, distinctTokens) = await ReadSourceStatsAsync(
            connection, transaction, profile.SourceKey, token.Id, now, options.CampaignWindowHours, cancellationToken);

        var pageThenPixel = request.Stage == "pixel" && await HasRecentStageAsync(
            connection, transaction, token.Id, profile.SourceKey, "page",
            now.AddSeconds(-Math.Max(1, options.InteractionWindowSeconds)), cancellationToken);

        var classification = _classifier.Classify(new ClassificationInput(
            token.Kind,
            request.UserAgent,
            request.Method,
            request.Path,
            request.Stage,
            profile.NetworkClass,
            priorHits,
            distinctTokens,
            token.CreatedAt,
            now,
            pageThenPixel));

        var window = Math.Max(1, options.DedupWindowSeconds);
        var bucket = now.ToUnixTimeSeconds() / window;
        var dedupKey = $"{token.Id}|{profile.SourceKey}|{request.Stage ?? "hit"}|{bucket}";

        var existing = await FindByDedupAsync(connection, transaction, dedupKey, cancellationToken);
        if (existing is not null)
        {
            long? escalationAlert = null;
            var upgraded = false;

            // A repeat inside the window normally just bumps a counter. If this request
            // classifies stronger than the first one, the stored row and the case are
            // raised instead, so a scanner that arrives first cannot mask a human behind it.
            if (classification.Severity > existing.Value.Severity)
            {
                upgraded = true;
                await using (var upgrade = connection.CreateCommand())
                {
                    upgrade.Transaction = transaction;
                    upgrade.CommandText = """
                        UPDATE hits SET classification = $classification, confidence = $confidence,
                                        severity = $severity, reasons = $reasons
                        WHERE id = $id;
                        """;
                    upgrade.Parameters.AddWithValue("$classification", classification.Label);
                    upgrade.Parameters.AddWithValue("$confidence", classification.Score);
                    upgrade.Parameters.AddWithValue("$severity", classification.Severity.ToWire());
                    upgrade.Parameters.AddWithValue("$reasons", JsonSerializer.Serialize(classification.Reasons));
                    upgrade.Parameters.AddWithValue("$id", existing.Value.HitId);
                    await upgrade.ExecuteNonQueryAsync(cancellationToken);
                }

                if (existing.Value.CaseId is not null)
                {
                    escalationAlert = await _cases.EscalateAsync(
                        connection, transaction, existing.Value.CaseId, classification,
                        "repeat hit inside the deduplication window", now, cancellationToken);
                }
            }

            await using (var bump = connection.CreateCommand())
            {
                bump.Transaction = transaction;
                bump.CommandText = "UPDATE hits SET occurrences = occurrences + 1, last_seen_at = $at WHERE id = $id;";
                bump.Parameters.AddWithValue("$at", now.ToString("O"));
                bump.Parameters.AddWithValue("$id", existing.Value.HitId);
                await bump.ExecuteNonQueryAsync(cancellationToken);
            }

            await transaction.CommitAsync(cancellationToken);

            if (escalationAlert is not null)
            {
                await _alerts.DeliverAsync(escalationAlert.Value, cancellationToken);
            }

            return new IngestOutcome(
                true, null, existing.Value.HitId, true, existing.Value.CaseId,
                upgraded ? classification.Label : existing.Value.Classification,
                upgraded ? classification.Score : existing.Value.Confidence,
                upgraded ? classification.Severity : existing.Value.Severity,
                classification.Reasons, existing.Value.Occurrences + 1);
        }

        long hitId;
        await using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO hits (token_id, kind, source_ip, source_key, network_class, user_agent, method, path, stage, detail,
                                  received_at, classification, confidence, severity, reasons, dedup_key, occurrences,
                                  first_seen_at, last_seen_at, case_id)
                VALUES ($token, $kind, $ip, $source, $class, $ua, $method, $path, $stage, $detail,
                        $at, $classification, $confidence, $severity, $reasons, $dedup, 1, $at, $at, NULL);
                SELECT last_insert_rowid();
                """;
            insert.Parameters.AddWithValue("$token", token.Id);
            insert.Parameters.AddWithValue("$kind", token.Kind.ToWire());
            insert.Parameters.AddWithValue("$ip", profile.Ip);
            insert.Parameters.AddWithValue("$source", profile.SourceKey);
            insert.Parameters.AddWithValue("$class", profile.NetworkClass);
            insert.Parameters.AddWithValue("$ua", (object?)request.UserAgent ?? DBNull.Value);
            insert.Parameters.AddWithValue("$method", request.Method);
            insert.Parameters.AddWithValue("$path", request.Path);
            insert.Parameters.AddWithValue("$stage", (object?)request.Stage ?? DBNull.Value);
            insert.Parameters.AddWithValue("$detail", (object?)request.Detail ?? DBNull.Value);
            insert.Parameters.AddWithValue("$at", now.ToString("O"));
            insert.Parameters.AddWithValue("$classification", classification.Label);
            insert.Parameters.AddWithValue("$confidence", classification.Score);
            insert.Parameters.AddWithValue("$severity", classification.Severity.ToWire());
            insert.Parameters.AddWithValue("$reasons", JsonSerializer.Serialize(classification.Reasons));
            insert.Parameters.AddWithValue("$dedup", dedupKey);
            hitId = (long)(await insert.ExecuteScalarAsync(cancellationToken) ?? 0L);
        }

        var snapshot = new HitSnapshot(
            hitId,
            token.Id,
            token.Kind,
            profile.SourceKey,
            profile.Ip,
            request.UserAgent,
            request.Method,
            request.Path,
            request.Stage,
            request.Detail,
            now,
            classification,
            distinctTokens);

        var attach = await _cases.AttachAsync(connection, transaction, snapshot, now, cancellationToken);

        await using (var source = connection.CreateCommand())
        {
            source.Transaction = transaction;
            source.CommandText = """
                INSERT INTO sources (source_key, network_class, first_seen, last_seen, hit_count, distinct_tokens, note)
                VALUES ($key, $class, $at, $at, 1,
                        (SELECT COUNT(DISTINCT token_id) FROM hits WHERE source_key = $key), NULL)
                ON CONFLICT(source_key) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    hit_count = sources.hit_count + 1,
                    distinct_tokens = excluded.distinct_tokens,
                    network_class = excluded.network_class;
                """;
            source.Parameters.AddWithValue("$key", profile.SourceKey);
            source.Parameters.AddWithValue("$class", profile.NetworkClass);
            source.Parameters.AddWithValue("$at", now.ToString("O"));
            await source.ExecuteNonQueryAsync(cancellationToken);
        }

        await transaction.CommitAsync(cancellationToken);

        if (attach.AlertId is not null)
        {
            await _alerts.DeliverAsync(attach.AlertId.Value, cancellationToken);
        }

        _log.LogInformation(
            "Hit {HitId} on token {TokenId} from {Source} classified {Classification}/{Confidence} case {CaseId} created={Created}",
            hitId, token.Id, profile.SourceKey, classification.Label, classification.Score, attach.CaseId, attach.Created);

        return new IngestOutcome(
            true, null, hitId, false, attach.CaseId, classification.Label,
            classification.Score, classification.Severity, classification.Reasons, 1);
    }

    public async Task<IReadOnlyList<HitRow>> ListForCaseAsync(string caseId, CancellationToken cancellationToken = default)
    {
        var list = new List<HitRow>();
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, token_id, kind, source_ip, source_key, network_class, user_agent, method, path, stage,
                   classification, confidence, severity, occurrences, first_seen_at, last_seen_at, case_id
            FROM hits WHERE case_id = $case ORDER BY first_seen_at ASC;
            """;
        command.Parameters.AddWithValue("$case", caseId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            list.Add(Map(reader));
        }

        return list;
    }

    public async Task<IReadOnlyList<HitRow>> ListRecentAsync(int limit = 50, CancellationToken cancellationToken = default)
    {
        var list = new List<HitRow>();
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, token_id, kind, source_ip, source_key, network_class, user_agent, method, path, stage,
                   classification, confidence, severity, occurrences, first_seen_at, last_seen_at, case_id
            FROM hits ORDER BY last_seen_at DESC LIMIT $limit;
            """;
        command.Parameters.AddWithValue("$limit", limit);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            list.Add(Map(reader));
        }

        return list;
    }

    private static async Task<(int PriorHits, int DistinctTokens)> ReadSourceStatsAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string sourceKey,
        string tokenId,
        DateTimeOffset now,
        int windowHours,
        CancellationToken cancellationToken)
    {
        // Distinct tokens counts the token being hit now, so a source that reaches its
        // third token is escalated on that hit rather than one hit later.
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT COUNT(*),
                   (SELECT COUNT(*) FROM (
                        SELECT token_id FROM hits
                        WHERE source_key = $key AND first_seen_at >= $cutoff
                        UNION
                        SELECT $token))
            FROM hits WHERE source_key = $key;
            """;
        command.Parameters.AddWithValue("$key", sourceKey);
        command.Parameters.AddWithValue("$token", tokenId);
        command.Parameters.AddWithValue("$cutoff", now.AddHours(-Math.Max(1, windowHours)).ToString("O"));
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return (0, 0);
        }

        return (reader.GetInt32(0), reader.GetInt32(1));
    }

    private static async Task<bool> HasRecentStageAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string tokenId,
        string sourceKey,
        string stage,
        DateTimeOffset since,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT 1 FROM hits
            WHERE token_id = $token AND source_key = $source AND stage = $stage AND first_seen_at >= $since
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$token", tokenId);
        command.Parameters.AddWithValue("$source", sourceKey);
        command.Parameters.AddWithValue("$stage", stage);
        command.Parameters.AddWithValue("$since", since.ToString("O"));
        return await command.ExecuteScalarAsync(cancellationToken) is not null;
    }

    private static async Task<(long HitId, string? CaseId, string Classification, int Confidence, Severity Severity, int Occurrences)?> FindByDedupAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string dedupKey,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT id, case_id, classification, confidence, severity, occurrences
            FROM hits WHERE dedup_key = $key LIMIT 1;
            """;
        command.Parameters.AddWithValue("$key", dedupKey);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        return (
            reader.GetInt64(0),
            reader.IsDBNull(1) ? null : reader.GetString(1),
            reader.GetString(2),
            reader.GetInt32(3),
            SeverityExtensions.TryParse(reader.GetString(4), out var severity) ? severity : Severity.Low,
            reader.GetInt32(5));
    }

    private static HitRow Map(SqliteDataReader reader) => new(
        reader.GetInt64(0),
        reader.GetString(1),
        reader.GetString(2),
        reader.GetString(3),
        reader.GetString(4),
        reader.GetString(5),
        reader.IsDBNull(6) ? null : reader.GetString(6),
        reader.GetString(7),
        reader.GetString(8),
        reader.IsDBNull(9) ? null : reader.GetString(9),
        reader.GetString(10),
        reader.GetInt32(11),
        reader.GetString(12),
        reader.GetInt32(13),
        DateTimeOffset.Parse(reader.GetString(14)),
        DateTimeOffset.Parse(reader.GetString(15)),
        reader.IsDBNull(16) ? null : reader.GetString(16));
}
