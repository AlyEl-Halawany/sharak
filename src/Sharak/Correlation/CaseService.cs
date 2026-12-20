using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;
using Sharak.Alerts;
using Sharak.Data;
using Sharak.Domain;
using Sharak.Evidence;
using Sharak.Ingestion;

namespace Sharak.Correlation;

public sealed record HitSnapshot(
    long Id,
    string TokenId,
    TokenKind TokenKind,
    string SourceKey,
    string SourceIp,
    string? UserAgent,
    string Method,
    string Path,
    string? Stage,
    string? Detail,
    DateTimeOffset ReceivedAt,
    Classification Classification,
    int DistinctTokensFromSource);

public sealed record CaseAttachResult(string CaseId, string Title, bool Created, bool Escalated, Severity Severity, long? AlertId);

public sealed record CaseRow(
    string Id,
    string Kind,
    string TokenId,
    string SourceKey,
    string Title,
    string Severity,
    string Status,
    string? Summary,
    int HitCount,
    int DistinctTokens,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt);

/// <summary>
/// Correlation. One open case per token and source, and a campaign case once a source
/// has touched enough distinct tokens. Attaching a hit, escalating a case and appending
/// its evidence all happen in the caller's transaction.
/// </summary>
public sealed class CaseService
{
    private readonly Database _db;
    private readonly EvidenceChain _chain;
    private readonly AlertService _alerts;
    private readonly IOptions<SharakOptions> _options;
    private readonly ILogger<CaseService> _log;

    public CaseService(
        Database db,
        EvidenceChain chain,
        AlertService alerts,
        IOptions<SharakOptions> options,
        ILogger<CaseService> log)
    {
        _db = db;
        _chain = chain;
        _alerts = alerts;
        _options = options;
        _log = log;
    }

    public async Task<CaseAttachResult> AttachAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        HitSnapshot hit,
        DateTimeOffset now,
        CancellationToken cancellationToken = default)
    {
        var options = _options.Value;
        var campaign = hit.DistinctTokensFromSource >= Math.Max(2, options.CampaignTokenThreshold);
        var caseKind = campaign ? "campaign" : "token";
        var tokenKey = campaign ? string.Empty : hit.TokenId;

        var existing = await FindOpenAsync(connection, transaction, caseKind, tokenKey, hit.SourceKey, cancellationToken);

        string caseId;
        string title;
        var created = false;
        var escalated = false;
        long? alertId = null;
        Severity severity;

        if (existing is null)
        {
            created = true;
            caseId = NewCaseId();
            severity = campaign
                ? SeverityExtensions.Max(hit.Classification.Severity, Severity.High)
                : hit.Classification.Severity;
            title = campaign
                ? $"Multiple canary tokens triggered from {hit.SourceKey}"
                : $"{hit.TokenKind.ToWire()} token {hit.TokenId} used from {hit.SourceKey}";

            await using (var insert = connection.CreateCommand())
            {
                insert.Transaction = transaction;
                insert.CommandText = """
                    INSERT INTO cases (id, kind, token_id, source_key, title, severity, status, summary, hit_count, distinct_tokens, created_at, updated_at)
                    VALUES ($id, $kind, $token, $source, $title, $severity, 'open', $summary, 0, $distinct, $at, $at);
                    """;
                insert.Parameters.AddWithValue("$id", caseId);
                insert.Parameters.AddWithValue("$kind", caseKind);
                insert.Parameters.AddWithValue("$token", tokenKey);
                insert.Parameters.AddWithValue("$source", hit.SourceKey);
                insert.Parameters.AddWithValue("$title", title);
                insert.Parameters.AddWithValue("$severity", severity.ToWire());
                insert.Parameters.AddWithValue("$summary", BuildSummary(hit, campaign));
                insert.Parameters.AddWithValue("$distinct", hit.DistinctTokensFromSource);
                insert.Parameters.AddWithValue("$at", now.ToString("O"));
                await insert.ExecuteNonQueryAsync(cancellationToken);
            }

            await _chain.AppendAsync(connection, transaction, caseId, "case_opened", JsonSerializer.Serialize(new
            {
                case_id = caseId,
                kind = caseKind,
                token_id = hit.TokenId,
                source_key = hit.SourceKey,
                source_ip = hit.SourceIp,
                severity = severity.ToWire(),
                classification = hit.Classification.Label,
                confidence = hit.Classification.Score,
                opened_at = now
            }), now, cancellationToken);

            if (campaign)
            {
                await _chain.AppendAsync(connection, transaction, caseId, "campaign_detected", JsonSerializer.Serialize(new
                {
                    source_key = hit.SourceKey,
                    distinct_tokens = hit.DistinctTokensFromSource,
                    threshold = Math.Max(2, options.CampaignTokenThreshold),
                    window_hours = options.CampaignWindowHours
                }), now, cancellationToken);
            }

            alertId = await _alerts.RaiseAsync(
                connection,
                transaction,
                caseId,
                severity,
                $"{severity.ToWire().ToUpperInvariant()} case opened: {title} (classification {hit.Classification.Label}, confidence {hit.Classification.Score})",
                now,
                cancellationToken);
        }
        else
        {
            (caseId, title, severity) = existing.Value;
            var escalationAlert = await EscalateAsync(
                connection, transaction, caseId, hit.Classification, "new hit", now, cancellationToken);
            if (escalationAlert is not null)
            {
                escalated = true;
                severity = hit.Classification.Severity;
                alertId = escalationAlert;
            }
        }

        await _chain.AppendAsync(connection, transaction, caseId, "hit_observed", JsonSerializer.Serialize(new
        {
            hit_id = hit.Id,
            token_id = hit.TokenId,
            token_kind = hit.TokenKind.ToWire(),
            source_ip = hit.SourceIp,
            source_key = hit.SourceKey,
            user_agent = hit.UserAgent,
            method = hit.Method,
            path = hit.Path,
            stage = hit.Stage,
            detail = hit.Detail,
            classification = hit.Classification.Label,
            confidence = hit.Classification.Score,
            severity = hit.Classification.Severity.ToWire(),
            reasons = hit.Classification.Reasons,
            received_at = hit.ReceivedAt
        }), now, cancellationToken);

        await using (var bump = connection.CreateCommand())
        {
            bump.Transaction = transaction;
            bump.CommandText = """
                UPDATE cases SET
                    hit_count = hit_count + 1,
                    distinct_tokens = MAX(distinct_tokens, $distinct),
                    updated_at = $at
                WHERE id = $id;
                """;
            bump.Parameters.AddWithValue("$distinct", hit.DistinctTokensFromSource);
            bump.Parameters.AddWithValue("$at", now.ToString("O"));
            bump.Parameters.AddWithValue("$id", caseId);
            await bump.ExecuteNonQueryAsync(cancellationToken);
        }

        await using (var link = connection.CreateCommand())
        {
            link.Transaction = transaction;
            link.CommandText = "UPDATE hits SET case_id = $case WHERE id = $hit;";
            link.Parameters.AddWithValue("$case", caseId);
            link.Parameters.AddWithValue("$hit", hit.Id);
            await link.ExecuteNonQueryAsync(cancellationToken);
        }

        return new CaseAttachResult(caseId, title, created, escalated, severity, alertId);
    }

    /// <summary>
    /// Raises a case to a higher severity, appends the evidence that says why, and alerts.
    /// Used both by a new hit and by a repeat hit whose classification came back stronger,
    /// so a scanner that arrives first cannot mask the human who follows it.
    /// </summary>
    public async Task<long?> EscalateAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string caseId,
        Classification classification,
        string trigger,
        DateTimeOffset now,
        CancellationToken cancellationToken = default)
    {
        string? currentText = null;
        string? title = null;
        await using (var read = connection.CreateCommand())
        {
            read.Transaction = transaction;
            read.CommandText = "SELECT severity, title FROM cases WHERE id = $id;";
            read.Parameters.AddWithValue("$id", caseId);
            await using var reader = await read.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
            {
                return null;
            }

            currentText = reader.GetString(0);
            title = reader.GetString(1);
        }

        var current = SeverityExtensions.TryParse(currentText, out var parsed) ? parsed : Severity.Low;
        if (classification.Severity <= current)
        {
            return null;
        }

        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = "UPDATE cases SET severity = $severity, updated_at = $at WHERE id = $id;";
            update.Parameters.AddWithValue("$severity", classification.Severity.ToWire());
            update.Parameters.AddWithValue("$at", now.ToString("O"));
            update.Parameters.AddWithValue("$id", caseId);
            await update.ExecuteNonQueryAsync(cancellationToken);
        }

        await _chain.AppendAsync(connection, transaction, caseId, "severity_escalated", JsonSerializer.Serialize(new
        {
            case_id = caseId,
            from = current.ToWire(),
            to = classification.Severity.ToWire(),
            trigger,
            classification = classification.Label,
            confidence = classification.Score,
            reasons = classification.Reasons,
            at = now
        }), now, cancellationToken);

        return await _alerts.RaiseAsync(
            connection,
            transaction,
            caseId,
            classification.Severity,
            $"Case {caseId} escalated to {classification.Severity.ToWire().ToUpperInvariant()}: {title} ({classification.Label}, confidence {classification.Score})",
            now,
            cancellationToken);
    }

    public async Task<IReadOnlyList<CaseRow>> ListAsync(string? status = null, int limit = 100, CancellationToken cancellationToken = default)
    {
        var list = new List<CaseRow>();
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, kind, token_id, source_key, title, severity, status, summary, hit_count, distinct_tokens, created_at, updated_at
            FROM cases
            WHERE ($status IS NULL OR status = $status)
            ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
                     updated_at DESC
            LIMIT $limit;
            """;
        command.Parameters.AddWithValue("$status", (object?)status ?? DBNull.Value);
        command.Parameters.AddWithValue("$limit", limit);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            list.Add(Map(reader));
        }

        return list;
    }

    public async Task<CaseRow?> GetAsync(string caseId, CancellationToken cancellationToken = default)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, kind, token_id, source_key, title, severity, status, summary, hit_count, distinct_tokens, created_at, updated_at
            FROM cases WHERE id = $id;
            """;
        command.Parameters.AddWithValue("$id", caseId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? Map(reader) : null;
    }

    public async Task<bool> SetStatusAsync(string caseId, string status, string actor, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        if (status is not ("open" or "acknowledged" or "closed"))
        {
            throw new ArgumentException("status must be open, acknowledged or closed", nameof(status));
        }

        await using var connection = _db.Open();
        await using var transaction = (SqliteTransaction)await connection.BeginTransactionAsync(cancellationToken);

        await using var update = connection.CreateCommand();
        update.Transaction = transaction;
        update.CommandText = "UPDATE cases SET status = $status, updated_at = $at WHERE id = $id;";
        update.Parameters.AddWithValue("$status", status);
        update.Parameters.AddWithValue("$at", now.ToString("O"));
        update.Parameters.AddWithValue("$id", caseId);
        var affected = await update.ExecuteNonQueryAsync(cancellationToken);
        if (affected == 0)
        {
            return false;
        }

        await _chain.AppendAsync(connection, transaction, caseId, "status_changed", JsonSerializer.Serialize(new
        {
            case_id = caseId,
            status,
            actor,
            at = now
        }), now, cancellationToken);

        if (status == "closed")
        {
            await _chain.SealAsync(connection, caseId, now, cancellationToken);
        }

        await transaction.CommitAsync(cancellationToken);
        return true;
    }

    private static async Task<(string Id, string Title, Severity Severity)?> FindOpenAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string kind,
        string tokenId,
        string sourceKey,
        CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT id, title, severity FROM cases
            WHERE kind = $kind AND token_id = $token AND source_key = $source AND status <> 'closed'
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$kind", kind);
        command.Parameters.AddWithValue("$token", tokenId);
        command.Parameters.AddWithValue("$source", sourceKey);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
        {
            return null;
        }

        var id = reader.GetString(0);
        var title = reader.GetString(1);
        var severity = SeverityExtensions.TryParse(reader.GetString(2), out var parsed) ? parsed : Severity.Low;
        return (id, title, severity);
    }

    private static string BuildSummary(HitSnapshot hit, bool campaign)
    {
        var lead = campaign
            ? $"A single source triggered {hit.DistinctTokensFromSource} distinct canary tokens."
            : $"Canary token {hit.TokenId} ({hit.TokenKind.ToWire()}) was used.";
        return $"{lead} Classification {hit.Classification.Label} at confidence {hit.Classification.Score}. Last seen from {hit.SourceIp} using {hit.UserAgent ?? "no user agent"}.";
    }

    private static string NewCaseId() => "case_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));

    private static CaseRow Map(SqliteDataReader reader) => new(
        reader.GetString(0),
        reader.GetString(1),
        reader.GetString(2),
        reader.GetString(3),
        reader.GetString(4),
        reader.GetString(5),
        reader.GetString(6),
        reader.IsDBNull(7) ? null : reader.GetString(7),
        reader.GetInt32(8),
        reader.GetInt32(9),
        DateTimeOffset.Parse(reader.GetString(10)),
        DateTimeOffset.Parse(reader.GetString(11)));
}
