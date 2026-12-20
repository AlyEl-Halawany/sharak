using Microsoft.Data.Sqlite;

namespace Sharak.Data;

/// <summary>
/// SQLite access. One connection per unit of work, WAL on, busy timeout set so
/// ingest and the analyst UI do not fight over the write lock.
/// </summary>
public sealed class Database
{
    private readonly string _connectionString;
    private readonly ILogger<Database> _log;

    public Database(IConfiguration configuration, IHostEnvironment environment, ILogger<Database> log)
    {
        _log = log;
        var configured = configuration["Sharak:DatabasePath"];
        var path = string.IsNullOrWhiteSpace(configured)
            ? Path.Combine(environment.ContentRootPath, "canary.db")
            : configured!;
        var directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            Pooling = true
        }.ToString();
        FilePath = path;
    }

    public string FilePath { get; }

    public SqliteConnection Open()
    {
        var connection = new SqliteConnection(_connectionString);
        connection.Open();
        using var pragma = connection.CreateCommand();
        pragma.CommandText = "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;";
        pragma.ExecuteNonQuery();
        return connection;
    }

    public void Initialize()
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = Schema;
        command.ExecuteNonQuery();
        _log.LogInformation("Sharak database ready at {Path}", FilePath);
    }

    private const string Schema = """
        CREATE TABLE IF NOT EXISTS tokens (
            id            TEXT PRIMARY KEY,
            kind          TEXT NOT NULL,
            label         TEXT NOT NULL,
            memo          TEXT,
            access_key_id TEXT,
            secret_hash   TEXT,
            active        INTEGER NOT NULL DEFAULT 1,
            created_at    TEXT NOT NULL,
            created_by    TEXT NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS ux_tokens_access_key ON tokens(access_key_id) WHERE access_key_id IS NOT NULL;

        CREATE TABLE IF NOT EXISTS hits (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            token_id       TEXT NOT NULL,
            kind           TEXT NOT NULL,
            source_ip      TEXT NOT NULL,
            source_key     TEXT NOT NULL,
            network_class  TEXT NOT NULL,
            user_agent     TEXT,
            method         TEXT NOT NULL,
            path           TEXT NOT NULL,
            stage          TEXT,
            detail         TEXT,
            received_at    TEXT NOT NULL,
            classification TEXT NOT NULL,
            confidence     INTEGER NOT NULL,
            severity       TEXT NOT NULL,
            reasons        TEXT NOT NULL,
            dedup_key      TEXT NOT NULL,
            occurrences    INTEGER NOT NULL DEFAULT 1,
            first_seen_at  TEXT NOT NULL,
            last_seen_at   TEXT NOT NULL,
            case_id        TEXT
        );
        CREATE UNIQUE INDEX IF NOT EXISTS ux_hits_dedup ON hits(dedup_key);
        CREATE INDEX IF NOT EXISTS ix_hits_source ON hits(source_key, first_seen_at);
        CREATE INDEX IF NOT EXISTS ix_hits_token ON hits(token_id, first_seen_at);

        CREATE TABLE IF NOT EXISTS cases (
            id              TEXT PRIMARY KEY,
            kind            TEXT NOT NULL,
            token_id        TEXT NOT NULL,
            source_key      TEXT NOT NULL,
            title           TEXT NOT NULL,
            severity        TEXT NOT NULL,
            status          TEXT NOT NULL,
            summary         TEXT,
            hit_count       INTEGER NOT NULL DEFAULT 0,
            distinct_tokens INTEGER NOT NULL DEFAULT 1,
            created_at      TEXT NOT NULL,
            updated_at      TEXT NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS ux_cases_open
            ON cases(kind, token_id, source_key) WHERE status <> 'closed';

        CREATE TABLE IF NOT EXISTS evidence (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id    TEXT NOT NULL,
            seq        INTEGER NOT NULL,
            kind       TEXT NOT NULL,
            payload    TEXT NOT NULL,
            prev_hash  TEXT NOT NULL,
            hash       TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS ux_evidence_seq ON evidence(case_id, seq);

        CREATE TABLE IF NOT EXISTS case_seals (
            case_id        TEXT PRIMARY KEY,
            root_hash      TEXT NOT NULL,
            evidence_count INTEGER NOT NULL,
            sealed_at      TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sources (
            source_key      TEXT PRIMARY KEY,
            network_class   TEXT NOT NULL,
            first_seen      TEXT NOT NULL,
            last_seen       TEXT NOT NULL,
            hit_count       INTEGER NOT NULL DEFAULT 0,
            distinct_tokens INTEGER NOT NULL DEFAULT 0,
            note            TEXT
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id       TEXT NOT NULL,
            severity      TEXT NOT NULL,
            message       TEXT NOT NULL,
            created_at    TEXT NOT NULL,
            delivered     INTEGER NOT NULL DEFAULT 0,
            delivery_note TEXT
        );
        """;
}
