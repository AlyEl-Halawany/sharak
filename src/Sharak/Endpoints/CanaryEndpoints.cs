using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Sharak.Correlation;
using Sharak.Data;
using Sharak.Domain;
using Sharak.Evidence;
using Sharak.Ingestion;
using Sharak.Tokens;

namespace Sharak.Endpoints;

/// <summary>
/// HTTP surface. Three ingest paths (document, cloud credential, CloudTrail delivery),
/// the analyst JSON API, and the health probe.
/// </summary>
public static class CanaryEndpoints
{
    private const string PixelBase64 =
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";

    public static IEndpointRouteBuilder MapCanaryEndpoints(this IEndpointRouteBuilder app)
    {
        MapDocumentToken(app);
        MapCloudCredential(app);
        MapApi(app);
        return app;
    }

    private static void MapDocumentToken(IEndpointRouteBuilder app)
    {
        app.MapGet("/t/{id}", async (
            string id,
            HttpContext http,
            TokenService tokens,
            HitIngestService ingest,
            CancellationToken cancellationToken) =>
        {
            var token = await tokens.FindAsync(id, cancellationToken);
            if (token is not { Kind: TokenKind.Url, Active: true })
            {
                return Results.NotFound();
            }

            await ingest.IngestAsync(new HitRequest(
                token.Id,
                ClientIp(http),
                Truncate(http.Request.Headers.UserAgent.ToString(), 400),
                http.Request.Method,
                http.Request.Path,
                "page",
                JsonSerializer.Serialize(new
                {
                    accept = Truncate(http.Request.Headers.Accept.ToString(), 300),
                    referer = Truncate(http.Request.Headers.Referer.ToString(), 300),
                    language = Truncate(http.Request.Headers.AcceptLanguage.ToString(), 120)
                })), cancellationToken);

            return Results.Content(DecoyPage(token), "text/html; charset=utf-8");
        });

        app.MapGet("/t/{id}/pixel.png", async (
            string id,
            HttpContext http,
            TokenService tokens,
            HitIngestService ingest,
            CancellationToken cancellationToken) =>
        {
            var token = await tokens.FindAsync(id, cancellationToken);
            if (token is not { Kind: TokenKind.Url, Active: true })
            {
                return Results.NotFound();
            }

            await ingest.IngestAsync(new HitRequest(
                token.Id,
                ClientIp(http),
                Truncate(http.Request.Headers.UserAgent.ToString(), 400),
                http.Request.Method,
                http.Request.Path,
                "pixel",
                JsonSerializer.Serialize(new
                {
                    referer = Truncate(http.Request.Headers.Referer.ToString(), 300)
                })), cancellationToken);

            return Results.File(Convert.FromBase64String(PixelBase64), "image/png");
        });
    }

    private static void MapCloudCredential(IEndpointRouteBuilder app)
    {
        // A credential that is used somewhere will be presented to a token endpoint.
        // The reply mimics the provider's own error so a scripted attacker learns nothing
        // except that the key is not valid.
        app.MapMethods("/sts", ["GET", "POST"], async (
            HttpContext http,
            TokenService tokens,
            HitIngestService ingest,
            CancellationToken cancellationToken) =>
        {
            var accessKey = ExtractAccessKey(http);
            if (string.IsNullOrEmpty(accessKey))
            {
                return Xml(403, "MissingAuthenticationToken", "Request is missing Authentication Token");
            }

            var token = await tokens.FindByAccessKeyAsync(accessKey, cancellationToken);
            if (token is not { Kind: TokenKind.CloudCredential, Active: true })
            {
                return Xml(403, "InvalidClientTokenId", "The security token included in the request is invalid.");
            }

            await ingest.IngestAsync(new HitRequest(
                token.Id,
                ClientIp(http),
                Truncate(http.Request.Headers.UserAgent.ToString(), 400),
                http.Request.Method,
                http.Request.Path + http.Request.QueryString,
                "sts",
                JsonSerializer.Serialize(new
                {
                    action = Truncate(http.Request.Query["Action"].ToString(), 80),
                    key_hint = accessKey[..8] + "****",
                    credential_source = "authorization header or query"
                })), cancellationToken);

            return Xml(403, "InvalidClientTokenId", "The security token included in the request is invalid.");
        });

        app.MapPost("/ingest/cloudtrail", async (
            HttpContext http,
            TokenService tokens,
            HitIngestService ingest,
            IOptions<SharakOptions> options,
            CancellationToken cancellationToken) =>
        {
            using var reader = new StreamReader(http.Request.Body, Encoding.UTF8);
            var body = await reader.ReadToEndAsync(cancellationToken);
            var signature = http.Request.Headers["X-Sharak-Signature"].ToString();
            var expected = Convert.ToHexStringLower(HMACSHA256.HashData(
                Encoding.UTF8.GetBytes(options.Value.CloudTrailHmacKey),
                Encoding.UTF8.GetBytes(body)));

            if (!FixedTimeEquals(signature, expected))
            {
                return Results.Json(new { accepted = false, reason = "signature rejected" }, statusCode: StatusCodes.Status401Unauthorized);
            }

            string? accessKey;
            string eventName = "unknown";
            string? sourceIp = null;
            string? userAgent = null;
            try
            {
                using var document = JsonDocument.Parse(body);
                var root = document.RootElement;
                eventName = root.TryGetProperty("eventName", out var name) ? name.GetString() ?? "unknown" : "unknown";
                sourceIp = root.TryGetProperty("sourceIPAddress", out var ip) ? ip.GetString() : null;
                userAgent = root.TryGetProperty("userAgent", out var agent) ? agent.GetString() : null;
                accessKey = ReadNested(root, "userIdentity", "accessKeyId") ?? ReadNested(root, "requestParameters", "accessKeyId");
            }
            catch (JsonException)
            {
                return Results.BadRequest(new { accepted = false, reason = "body is not valid json" });
            }

            if (string.IsNullOrEmpty(accessKey))
            {
                return Results.BadRequest(new { accepted = false, reason = "no access key in event" });
            }

            var token = await tokens.FindByAccessKeyAsync(accessKey, cancellationToken);
            if (token is not { Kind: TokenKind.CloudCredential, Active: true })
            {
                return Results.NotFound(new { accepted = false, reason = "key is not a registered token" });
            }

            var outcome = await ingest.IngestAsync(new HitRequest(
                token.Id,
                string.IsNullOrWhiteSpace(sourceIp) ? ClientIp(http) : sourceIp!,
                Truncate(userAgent, 400),
                "POST",
                "/ingest/cloudtrail",
                "cloudtrail",
                JsonSerializer.Serialize(new { event_name = eventName, key_hint = accessKey[..8] + "****" })), cancellationToken);

            return Results.Json(new
            {
                accepted = outcome.Accepted,
                hit_id = outcome.HitId,
                duplicate = outcome.Duplicate,
                case_id = outcome.CaseId,
                classification = outcome.Classification,
                severity = outcome.Severity.ToWire(),
                confidence = outcome.Confidence
            });
        });
    }

    private static void MapApi(IEndpointRouteBuilder app)
    {
        app.MapGet("/api/health", (Database db) => Results.Json(new
        {
            status = "ok",
            database = db.FilePath,
            at = DateTimeOffset.UtcNow
        }));

        app.MapGet("/api/tokens", async (TokenService tokens, CancellationToken cancellationToken) =>
        {
            var list = await tokens.ListAsync(cancellationToken);
            return Results.Json(list.Select(t => new
            {
                id = t.Id,
                kind = t.Kind.ToWire(),
                label = t.Label,
                memo = t.Memo,
                access_key_id = t.AccessKeyId,
                active = t.Active,
                created_at = t.CreatedAt,
                created_by = t.CreatedBy
            }));
        });

        app.MapPost("/api/tokens", async (
            HttpContext http,
            TokenRequest request,
            TokenService tokens,
            IOptions<SharakOptions> options,
            CancellationToken cancellationToken) =>
        {
            if (!IsAdmin(http, options.Value))
            {
                return Results.Json(new { error = "admin key required" }, statusCode: StatusCodes.Status401Unauthorized);
            }

            if (!TokenKindExtensions.TryParse(request.Kind, out var kind))
            {
                return Results.BadRequest(new { error = "kind must be url, dns or cloud" });
            }

            try
            {
                var issued = await tokens.CreateAsync(kind, request.Label ?? string.Empty, request.Memo, "api", cancellationToken);
                return Results.Json(new
                {
                    id = issued.Token.Id,
                    kind = issued.Token.Kind.ToWire(),
                    label = issued.Token.Label,
                    artifact = issued.Artifact,
                    access_key_id = issued.AccessKeyId,
                    secret_access_key = issued.Secret,
                    created_at = issued.Token.CreatedAt
                }, statusCode: StatusCodes.Status201Created);
            }
            catch (ArgumentException ex)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
        });

        app.MapPost("/api/tokens/{id}/retire", async (
            string id,
            HttpContext http,
            TokenService tokens,
            IOptions<SharakOptions> options,
            CancellationToken cancellationToken) =>
        {
            if (!IsAdmin(http, options.Value))
            {
                return Results.Json(new { error = "admin key required" }, statusCode: StatusCodes.Status401Unauthorized);
            }

            return await tokens.SetActiveAsync(id, false, cancellationToken)
                ? Results.Json(new { id, active = false })
                : Results.NotFound(new { error = "unknown token" });
        });

        app.MapGet("/api/cases", async (string? status, CaseService cases, CancellationToken cancellationToken) =>
        {
            var list = await cases.ListAsync(status, 200, cancellationToken);
            return Results.Json(list);
        });

        app.MapGet("/api/cases/{id}", async (
            string id,
            CaseService cases,
            HitIngestService ingest,
            EvidenceChain chain,
            Database db,
            CancellationToken cancellationToken) =>
        {
            var row = await cases.GetAsync(id, cancellationToken);
            if (row is null)
            {
                return Results.NotFound(new { error = "unknown case" });
            }

            var hits = await ingest.ListForCaseAsync(id, cancellationToken);
            await using var connection = db.Open();
            var evidence = await chain.ReadAsync(connection, id, cancellationToken);
            var verification = await chain.VerifyAsync(connection, id, cancellationToken);
            return Results.Json(new { @case = row, hits, evidence, verification });
        });

        app.MapPost("/api/cases/{id}/status", async (
            string id,
            HttpContext http,
            CaseStatusRequest request,
            CaseService cases,
            IOptions<SharakOptions> options,
            CancellationToken cancellationToken) =>
        {
            if (!IsAdmin(http, options.Value))
            {
                return Results.Json(new { error = "admin key required" }, statusCode: StatusCodes.Status401Unauthorized);
            }

            try
            {
                var changed = await cases.SetStatusAsync(id, request.Status ?? string.Empty, "api", DateTimeOffset.UtcNow, cancellationToken);
                return changed
                    ? Results.Json(new { id, status = request.Status })
                    : Results.NotFound(new { error = "unknown case" });
            }
            catch (ArgumentException ex)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
        });

        app.MapGet("/api/cases/{id}/evidence", async (
            string id,
            EvidenceChain chain,
            Database db,
            CancellationToken cancellationToken) =>
        {
            await using var connection = db.Open();
            var evidence = await chain.ReadAsync(connection, id, cancellationToken);
            return evidence.Count == 0
                ? Results.NotFound(new { error = "no evidence for that case" })
                : Results.Json(evidence);
        });

        app.MapGet("/api/cases/{id}/evidence/verify", async (
            string id,
            EvidenceChain chain,
            Database db,
            CancellationToken cancellationToken) =>
        {
            await using var connection = db.Open();
            var verification = await chain.VerifyAsync(connection, id, cancellationToken);
            return Results.Json(verification);
        });

        app.MapPost("/api/cases/{id}/seal", async (
            string id,
            HttpContext http,
            EvidenceChain chain,
            Database db,
            IOptions<SharakOptions> options,
            CancellationToken cancellationToken) =>
        {
            if (!IsAdmin(http, options.Value))
            {
                return Results.Json(new { error = "admin key required" }, statusCode: StatusCodes.Status401Unauthorized);
            }

            await using var connection = db.Open();
            var entry = await chain.SealAsync(connection, id, DateTimeOffset.UtcNow, cancellationToken);
            return entry is null
                ? Results.NotFound(new { error = "no evidence for that case" })
                : Results.Json(new { id, @sealed = true, root = entry.Hash, seq = entry.Seq });
        });

        app.MapGet("/api/alerts", async (Alerts.AlertService alerts, CancellationToken cancellationToken) =>
            Results.Json(await alerts.ListAsync(100, cancellationToken)));

        app.MapGet("/api/sources", async (Database db, CancellationToken cancellationToken) =>
        {
            var list = new List<object>();
            await using var connection = db.Open();
            await using var command = connection.CreateCommand();
            command.CommandText = """
                SELECT source_key, network_class, first_seen, last_seen, hit_count, distinct_tokens
                FROM sources ORDER BY hit_count DESC LIMIT 100;
                """;
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                list.Add(new
                {
                    source_key = reader.GetString(0),
                    network_class = reader.GetString(1),
                    first_seen = reader.GetString(2),
                    last_seen = reader.GetString(3),
                    hit_count = reader.GetInt32(4),
                    distinct_tokens = reader.GetInt32(5)
                });
            }

            return Results.Json(list);
        });
    }

    private static string? ExtractAccessKey(HttpContext http)
    {
        var authorization = http.Request.Headers.Authorization.ToString();
        var marker = authorization.IndexOf("Credential=", StringComparison.OrdinalIgnoreCase);
        if (marker >= 0)
        {
            var rest = authorization[(marker + "Credential=".Length)..];
            var slash = rest.IndexOf('/');
            return slash > 0 ? rest[..slash] : rest.Trim();
        }

        var query = http.Request.Query["X-Amz-Credential"].ToString();
        if (!string.IsNullOrEmpty(query))
        {
            var slash = query.IndexOf('/');
            return slash > 0 ? query[..slash] : query;
        }

        return null;
    }

    private static string? ReadNested(JsonElement root, string parent, string child)
    {
        if (!root.TryGetProperty(parent, out var node) || node.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        return node.TryGetProperty(child, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
    }

    private static bool IsAdmin(HttpContext http, SharakOptions options)
    {
        var supplied = http.Request.Headers["X-Admin-Key"].ToString();
        if (string.IsNullOrEmpty(supplied) || string.IsNullOrEmpty(options.AdminKey))
        {
            return false;
        }

        return FixedTimeEquals(supplied, options.AdminKey);
    }

    private static bool FixedTimeEquals(string left, string right)
    {
        var a = Encoding.UTF8.GetBytes(left);
        var b = Encoding.UTF8.GetBytes(right);
        return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
    }

    private static string ClientIp(HttpContext http) =>
        http.Connection.RemoteIpAddress?.ToString() ?? "unknown";

    private static string Truncate(string? value, int max) =>
        string.IsNullOrEmpty(value) ? string.Empty : value.Length <= max ? value : value[..max];

    private static IResult Xml(int status, string code, string message) =>
        Results.Content(
            $"""
             <ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
               <Error>
                 <Type>Sender</Type>
                 <Code>{code}</Code>
                 <Message>{message}</Message>
               </Error>
               <RequestId>{Guid.NewGuid():N}</RequestId>
             </ErrorResponse>
             """,
            "application/xml",
            statusCode: status);

    private static string DecoyPage(TokenRecord token) => $$"""
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="robots" content="noindex, nofollow">
          <title>Vendor onboarding pack</title>
          <style>
            body { font-family: Georgia, serif; margin: 4rem auto; max-width: 42rem; line-height: 1.6; color: #222; }
            h1 { font-size: 1.5rem; }
            table { border-collapse: collapse; width: 100%; margin: 1.5rem 0; }
            td, th { border: 1px solid #ddd; padding: .4rem .6rem; text-align: left; font-size: .95rem; }
          </style>
        </head>
        <body>
          <h1>Vendor onboarding pack</h1>
          <p>This document lists the accounts created for a new supplier and the contact route for each.
             It is shared with finance, procurement and the supplier's own onboarding team.</p>
          <table>
            <tr><th>System</th><th>Account</th><th>Owner</th></tr>
            <tr><td>Purchase ledger</td><td>ap-onboarding</td><td>Finance operations</td></tr>
            <tr><td>Supplier portal</td><td>portal-vendor</td><td>Procurement</td></tr>
            <tr><td>Document exchange</td><td>vendor-drop</td><td>Records</td></tr>
          </table>
          <p>Internal use only. Reference {{token.Id}}.</p>
          <img src="/t/{{token.Id}}/pixel.png" alt="" width="1" height="1">
        </body>
        </html>
        """;
}

public sealed record TokenRequest(string? Kind, string? Label, string? Memo);

public sealed record CaseStatusRequest(string? Status);
