using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;
using Sharak.Data;
using Sharak.Domain;

namespace Sharak.Tokens;

public sealed record TokenRecord(
    string Id,
    TokenKind Kind,
    string Label,
    string? Memo,
    string? AccessKeyId,
    bool Active,
    DateTimeOffset CreatedAt,
    string CreatedBy);

/// <summary>A freshly minted token. Secret is only available at creation time.</summary>
public sealed record IssuedToken(TokenRecord Token, string Artifact, string? AccessKeyId, string? Secret);

public sealed class TokenService
{
    private readonly Database _db;
    private readonly TokenFactory _factory;
    private readonly IOptions<SharakOptions> _options;
    private readonly TimeProvider _time;

    public TokenService(Database db, TokenFactory factory, IOptions<SharakOptions> options, TimeProvider time)
    {
        _db = db;
        _factory = factory;
        _options = options;
        _time = time;
    }

    public async Task<IssuedToken> CreateAsync(
        TokenKind kind,
        string label,
        string? memo,
        string createdBy,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(label))
        {
            throw new ArgumentException("A label is required so an analyst knows where the token was planted.", nameof(label));
        }

        var now = _time.GetUtcNow();
        var id = _factory.NewTokenId();
        string? accessKeyId = null;
        string? secret = null;
        string? secretHash = null;

        if (kind == TokenKind.CloudCredential)
        {
            accessKeyId = _factory.NewAccessKeyId();
            secret = _factory.NewSecret();
            secretHash = TokenFactory.HashSecret(secret);
        }

        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO tokens (id, kind, label, memo, access_key_id, secret_hash, active, created_at, created_by)
            VALUES ($id, $kind, $label, $memo, $key, $secret, 1, $at, $by);
            """;
        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$kind", kind.ToWire());
        command.Parameters.AddWithValue("$label", label.Trim());
        command.Parameters.AddWithValue("$memo", (object?)memo?.Trim() ?? DBNull.Value);
        command.Parameters.AddWithValue("$key", (object?)accessKeyId ?? DBNull.Value);
        command.Parameters.AddWithValue("$secret", (object?)secretHash ?? DBNull.Value);
        command.Parameters.AddWithValue("$at", now.ToString("O"));
        command.Parameters.AddWithValue("$by", string.IsNullOrWhiteSpace(createdBy) ? "operator" : createdBy);
        await command.ExecuteNonQueryAsync(cancellationToken);

        var record = new TokenRecord(id, kind, label.Trim(), memo?.Trim(), accessKeyId, true, now, createdBy);
        var artifact = kind switch
        {
            TokenKind.Url => $"{_options.Value.PublicBaseUrl.TrimEnd('/')}/t/{id}",
            TokenKind.Dns => $"{id}.{_options.Value.Zone}",
            TokenKind.CloudCredential => accessKeyId!,
            _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, null)
        };

        return new IssuedToken(record, artifact, accessKeyId, secret);
    }

    public async Task<TokenRecord?> FindAsync(string id, CancellationToken cancellationToken = default)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, kind, label, memo, access_key_id, active, created_at, created_by
            FROM tokens WHERE id = $id;
            """;
        command.Parameters.AddWithValue("$id", id);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? Map(reader) : null;
    }

    public async Task<TokenRecord?> FindByAccessKeyAsync(string accessKeyId, CancellationToken cancellationToken = default)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, kind, label, memo, access_key_id, active, created_at, created_by
            FROM tokens WHERE access_key_id = $key;
            """;
        command.Parameters.AddWithValue("$key", accessKeyId);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? Map(reader) : null;
    }

    public async Task<IReadOnlyList<TokenRecord>> ListAsync(CancellationToken cancellationToken = default)
    {
        var list = new List<TokenRecord>();
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, kind, label, memo, access_key_id, active, created_at, created_by
            FROM tokens ORDER BY created_at DESC;
            """;
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            list.Add(Map(reader));
        }

        return list;
    }

    public async Task<bool> SetActiveAsync(string id, bool active, CancellationToken cancellationToken = default)
    {
        await using var connection = _db.Open();
        await using var command = connection.CreateCommand();
        command.CommandText = "UPDATE tokens SET active = $active WHERE id = $id;";
        command.Parameters.AddWithValue("$active", active ? 1 : 0);
        command.Parameters.AddWithValue("$id", id);
        return await command.ExecuteNonQueryAsync(cancellationToken) > 0;
    }

    private static TokenRecord Map(SqliteDataReader reader) => new(
        reader.GetString(0),
        TokenKindExtensions.TryParse(reader.GetString(1), out var kind) ? kind : TokenKind.Url,
        reader.GetString(2),
        reader.IsDBNull(3) ? null : reader.GetString(3),
        reader.IsDBNull(4) ? null : reader.GetString(4),
        reader.GetInt32(5) != 0,
        DateTimeOffset.Parse(reader.GetString(6)),
        reader.GetString(7));
}
