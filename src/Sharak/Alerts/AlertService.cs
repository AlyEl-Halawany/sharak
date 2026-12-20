using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;
using Sharak.Data;
using Sharak.Domain;

namespace Sharak.Alerts;

public sealed record AlertRecord(long Id, string CaseId, string Severity, string Message, DateTimeOffset CreatedAt, bool Delivered, string? DeliveryNote);

/// <summary>
/// Case alerts. The row is written in the same transaction as the case, so an alert can
/// never exist without its case or the other way round. Outbound delivery happens after
/// commit and never blocks ingest.
/// </summary>
public sealed class AlertService
{
    private readonly Database _db;
    private readonly IHttpClientFactory _http;
    private readonly IOptions<SharakOptions> _options;
    private readonly ILogger<AlertService> _log;

    public AlertService(Database db, IHttpClientFactory http, IOptions<SharakOptions> options, ILogger<AlertService> log)
    {
        _db = db;
        _http = http;
        _options = options;
        _log = log;
    }

    public async Task<long> RaiseAsync(
        SqliteConnection connection,
        SqliteTransaction? transaction,
        string caseId,
        Severity severity,
        string message,
        DateTimeOffset now,
        CancellationToken cancellationToken = default)
    {
        await using var insert = connection.CreateCommand();
        insert.Transaction = transaction;
        insert.CommandText = """
            INSERT INTO alerts (case_id, severity, message, created_at, delivered, delivery_note)
            VALUES ($case, $severity, $message, $at, 0, NULL);
            SELECT last_insert_rowid();
            """;
        insert.Parameters.AddWithValue("$case", caseId);
        insert.Parameters.AddWithValue("$severity", severity.ToWire());
        insert.Parameters.AddWithValue("$message", message);
        insert.Parameters.AddWithValue("$at", now.ToString("O"));
        var id = (long)(await insert.ExecuteScalarAsync(cancellationToken) ?? 0L);
        _log.LogInformation("Alert {AlertId} raised for case {CaseId}: {Severity} {Message}", id, caseId, severity.ToWire(), message);
        return id;
    }

    /// <summary>Best-effort webhook delivery. Failure is recorded, never thrown.</summary>
    public async Task DeliverAsync(long alertId, CancellationToken cancellationToken = default)
    {
        AlertRecord? alert;
        await using (var connection = _db.Open())
        {
            await using var read = connection.CreateCommand();
            read.CommandText = "SELECT id, case_id, severity, message, created_at, delivered, delivery_note FROM alerts WHERE id = $id;";
            read.Parameters.AddWithValue("$id", alertId);
            await using var reader = await read.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
            {
                return;
            }

            alert = new AlertRecord(
                reader.GetInt64(0),
                reader.GetString(1),
                reader.GetString(2),
                reader.GetString(3),
                DateTimeOffset.Parse(reader.GetString(4)),
                reader.GetInt32(5) != 0,
                reader.IsDBNull(6) ? null : reader.GetString(6));
        }

        var url = _options.Value.AlertWebhookUrl;
        if (string.IsNullOrWhiteSpace(url))
        {
            await MarkAsync(alert.Id, false, "no webhook configured", cancellationToken);
            return;
        }

        try
        {
            var client = _http.CreateClient("alerts");
            client.Timeout = TimeSpan.FromSeconds(5);
            var payload = JsonSerializer.Serialize(new
            {
                id = alert.Id,
                case_id = alert.CaseId,
                severity = alert.Severity,
                message = alert.Message,
                created_at = alert.CreatedAt
            });
            using var content = new StringContent(payload, System.Text.Encoding.UTF8, "application/json");
            using var response = await client.PostAsync(url, content, cancellationToken);
            await MarkAsync(alert.Id, response.IsSuccessStatusCode, $"http {(int)response.StatusCode}", cancellationToken);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            _log.LogWarning(ex, "Alert {AlertId} webhook delivery failed", alert.Id);
            await MarkAsync(alert.Id, false, ex.GetType().Name, cancellationToken);
        }
    }

    public async Task<IReadOnlyList<AlertRecord>> ListAsync(int limit = 50, CancellationToken cancellationToken = default)
    {
        var list = new List<AlertRecord>();
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, case_id, severity, message, created_at, delivered, delivery_note
            FROM alerts ORDER BY id DESC LIMIT $limit;
            """;
        command.Parameters.AddWithValue("$limit", limit);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            list.Add(new AlertRecord(
                reader.GetInt64(0),
                reader.GetString(1),
                reader.GetString(2),
                reader.GetString(3),
                DateTimeOffset.Parse(reader.GetString(4)),
                reader.GetInt32(5) != 0,
                reader.IsDBNull(6) ? null : reader.GetString(6)));
        }

        return list;
    }

    private async Task MarkAsync(long alertId, bool delivered, string note, CancellationToken cancellationToken)
    {
        await using var connection = _db.Open();
        await using var update = connection.CreateCommand();
        update.CommandText = "UPDATE alerts SET delivered = $delivered, delivery_note = $note WHERE id = $id;";
        update.Parameters.AddWithValue("$delivered", delivered ? 1 : 0);
        update.Parameters.AddWithValue("$note", note);
        update.Parameters.AddWithValue("$id", alertId);
        await update.ExecuteNonQueryAsync(cancellationToken);
    }
}
