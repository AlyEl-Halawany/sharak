using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;

namespace Sharak.Evidence;

public sealed record EvidenceEntry(
    long Seq,
    string Kind,
    string Payload,
    string PrevHash,
    string Hash,
    DateTimeOffset CreatedAt);

public sealed record ChainVerification(
    bool Valid,
    int Entries,
    string Head,
    string? Failure,
    long? FailureSeq,
    string? SealRoot,
    bool SealMatches);

/// <summary>
/// Append-only evidence chain, one chain per case.
///
/// Each entry hashes its predecessor, its position, its kind and its payload with
/// HMAC-SHA256 under a key held outside the database. Editing a row in SQLite breaks
/// that row's hash and every hash after it, and an attacker cannot rebuild the chain
/// without the key, so a sealed case stays verifiable even with full write access to
/// the file.
/// </summary>
public sealed class EvidenceChain
{
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

    private readonly byte[] _key;
    private readonly ILogger<EvidenceChain> _log;

    public EvidenceChain(IOptions<SharakOptions> options, ILogger<EvidenceChain> log)
    {
        _log = log;
        var material = options.Value.EvidenceKey;
        if (string.IsNullOrWhiteSpace(material) || material.Length < 16)
        {
            throw new InvalidOperationException(
                "Sharak:EvidenceKey must be set to at least 16 characters. Evidence integrity depends on it.");
        }

        _key = Encoding.UTF8.GetBytes(material);
    }

    public string ComputeHash(string prevHash, long seq, string kind, string payload)
    {
        var material = Encoding.UTF8.GetBytes($"{prevHash}\n{seq}\n{kind}\n{payload}");
        return Convert.ToHexStringLower(HMACSHA256.HashData(_key, material));
    }

    public async Task<EvidenceEntry> AppendAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string caseId,
        string kind,
        string payload,
        DateTimeOffset now,
        CancellationToken cancellationToken = default)
    {
        long seq = 1;
        var prev = GenesisHash;

        await using (var head = connection.CreateCommand())
        {
            head.Transaction = transaction;
            head.CommandText = "SELECT seq, hash FROM evidence WHERE case_id = $case ORDER BY seq DESC LIMIT 1;";
            head.Parameters.AddWithValue("$case", caseId);
            await using var reader = await head.ExecuteReaderAsync(cancellationToken);
            if (await reader.ReadAsync(cancellationToken))
            {
                seq = reader.GetInt64(0) + 1;
                prev = reader.GetString(1);
            }
        }

        var hash = ComputeHash(prev, seq, kind, payload);

        await using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO evidence (case_id, seq, kind, payload, prev_hash, hash, created_at)
                VALUES ($case, $seq, $kind, $payload, $prev, $hash, $at);
                """;
            insert.Parameters.AddWithValue("$case", caseId);
            insert.Parameters.AddWithValue("$seq", seq);
            insert.Parameters.AddWithValue("$kind", kind);
            insert.Parameters.AddWithValue("$payload", payload);
            insert.Parameters.AddWithValue("$prev", prev);
            insert.Parameters.AddWithValue("$hash", hash);
            insert.Parameters.AddWithValue("$at", now.ToString("O"));
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }

        return new EvidenceEntry(seq, kind, payload, prev, hash, now);
    }

    /// <summary>Seals the current head so later truncation is detectable.</summary>
    public async Task<EvidenceEntry?> SealAsync(
        SqliteConnection connection,
        string caseId,
        DateTimeOffset now,
        CancellationToken cancellationToken = default)
    {
        long seq;
        string hash;
        int count;

        await using (var head = connection.CreateCommand())
        {
            head.CommandText = """
                SELECT seq, hash, (SELECT COUNT(*) FROM evidence WHERE case_id = $case)
                FROM evidence WHERE case_id = $case ORDER BY seq DESC LIMIT 1;
                """;
            head.Parameters.AddWithValue("$case", caseId);
            await using var reader = await head.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
            {
                return null;
            }

            seq = reader.GetInt64(0);
            hash = reader.GetString(1);
            count = reader.GetInt32(2);
        }

        await using (var upsert = connection.CreateCommand())
        {
            upsert.CommandText = """
                INSERT INTO case_seals (case_id, root_hash, evidence_count, sealed_at)
                VALUES ($case, $hash, $count, $at)
                ON CONFLICT(case_id) DO UPDATE SET
                    root_hash = excluded.root_hash,
                    evidence_count = excluded.evidence_count,
                    sealed_at = excluded.sealed_at;
                """;
            upsert.Parameters.AddWithValue("$case", caseId);
            upsert.Parameters.AddWithValue("$hash", hash);
            upsert.Parameters.AddWithValue("$count", count);
            upsert.Parameters.AddWithValue("$at", now.ToString("O"));
            await upsert.ExecuteNonQueryAsync(cancellationToken);
        }

        return new EvidenceEntry(seq, "seal", string.Empty, string.Empty, hash, now);
    }

    /// <summary>
    /// Walks the chain from entry one and recomputes every hash. Reports the first
    /// entry that does not match, so an operator knows exactly which record was altered.
    /// </summary>
    public async Task<ChainVerification> VerifyAsync(
        SqliteConnection connection,
        string caseId,
        CancellationToken cancellationToken = default)
    {
        var entries = new List<(long Seq, string Kind, string Payload, string PrevHash, string Hash)>();

        await using (var read = connection.CreateCommand())
        {
            read.CommandText = "SELECT seq, kind, payload, prev_hash, hash FROM evidence WHERE case_id = $case ORDER BY seq ASC;";
            read.Parameters.AddWithValue("$case", caseId);
            await using var reader = await read.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                entries.Add((reader.GetInt64(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), reader.GetString(4)));
            }
        }

        string? sealRoot = null;
        await using (var seal = connection.CreateCommand())
        {
            seal.CommandText = "SELECT root_hash FROM case_seals WHERE case_id = $case;";
            seal.Parameters.AddWithValue("$case", caseId);
            await using var reader = await seal.ExecuteReaderAsync(cancellationToken);
            if (await reader.ReadAsync(cancellationToken))
            {
                sealRoot = reader.GetString(0);
            }
        }

        var prev = GenesisHash;
        long expectedSeq = 1;
        var head = GenesisHash;

        foreach (var entry in entries)
        {
            if (entry.Seq != expectedSeq)
            {
                _log.LogWarning("Evidence chain for {Case} is missing entry {Seq}", caseId, expectedSeq);
                return new ChainVerification(false, entries.Count, head, "evidence entry is missing from the chain", expectedSeq, sealRoot, false);
            }

            if (!string.Equals(entry.PrevHash, prev, StringComparison.Ordinal))
            {
                return new ChainVerification(false, entries.Count, head, "previous hash does not match the preceding entry", entry.Seq, sealRoot, false);
            }

            var recomputed = ComputeHash(entry.PrevHash, entry.Seq, entry.Kind, entry.Payload);
            if (!string.Equals(recomputed, entry.Hash, StringComparison.Ordinal))
            {
                return new ChainVerification(false, entries.Count, head, "entry hash does not match its content", entry.Seq, sealRoot, false);
            }

            prev = entry.Hash;
            head = entry.Hash;
            expectedSeq++;
        }

        var sealMatches = sealRoot is null || string.Equals(sealRoot, head, StringComparison.Ordinal);
        if (!sealMatches)
        {
            return new ChainVerification(false, entries.Count, head, "chain head does not match the recorded seal", null, sealRoot, false);
        }

        return new ChainVerification(true, entries.Count, head, null, null, sealRoot, sealMatches);
    }

    public async Task<IReadOnlyList<EvidenceEntry>> ReadAsync(
        SqliteConnection connection,
        string caseId,
        CancellationToken cancellationToken = default)
    {
        var list = new List<EvidenceEntry>();
        await using var read = connection.CreateCommand();
        read.CommandText = "SELECT seq, kind, payload, prev_hash, hash, created_at FROM evidence WHERE case_id = $case ORDER BY seq ASC;";
        read.Parameters.AddWithValue("$case", caseId);
        await using var reader = await read.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            list.Add(new EvidenceEntry(
                reader.GetInt64(0),
                reader.GetString(1),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetString(4),
                DateTimeOffset.Parse(reader.GetString(5))));
        }

        return list;
    }
}
