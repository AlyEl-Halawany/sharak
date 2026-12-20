using System.Net;
using System.Net.Sockets;
using Sharak.Data;
using Sharak.Dns;
using Sharak.Domain;
using Sharak.Tokens;

namespace Sharak.Tests;

public class DnsTests
{
    private static byte[] BuildQuery(string name, ushort id = 0x5151)
    {
        var bytes = new List<byte>
        {
            (byte)(id >> 8), (byte)(id & 0xFF),
            0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        };
        foreach (var label in name.Split('.'))
        {
            bytes.Add((byte)label.Length);
            bytes.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
        }

        bytes.Add(0x00);
        bytes.AddRange([0x00, 0x01, 0x00, 0x01]);
        return bytes.ToArray();
    }

    private static async Task<(ushort Id, ushort AnswerCount, ushort Rcode, byte[]? Address)> AskAsync(int port, string name)
    {
        using var udp = new UdpClient(AddressFamily.InterNetwork);
        udp.Client.ReceiveTimeout = 4000;
        var query = BuildQuery(name);
        await udp.SendAsync(query, new IPEndPoint(IPAddress.Loopback, port));
        var received = await udp.ReceiveAsync();

        var response = received.Buffer;
        var id = (ushort)((response[0] << 8) | response[1]);
        var flags = (ushort)((response[2] << 8) | response[3]);
        var answers = (ushort)((response[6] << 8) | response[7]);
        byte[]? address = answers > 0 ? response[^4..] : null;
        return (id, answers, (ushort)(flags & 0x000F), address);
    }

    [Fact]
    public async Task TheListenerAnswersForARegisteredTokenAndRecordsTheHit()
    {
        using var app = new TestApp();
        var issued = await app.Service<TokenService>().CreateAsync(TokenKind.Dns, "internal wiki host", null, "test");
        var server = app.Service<DnsServer>();
        await server.Ready.WaitAsync(TimeSpan.FromSeconds(15));

        var result = await AskAsync(server.BoundPort, $"{issued.Token.Id}.canary.test");

        Assert.Equal(0, result.Rcode);
        Assert.Equal(1, result.AnswerCount);
        Assert.Equal(IPAddress.Parse("10.66.0.1").GetAddressBytes(), result.Address);

        var hits = await WaitForHitsAsync(app, issued.Token.Id);
        Assert.Single(hits);
        Assert.Equal("dns", hits[0].Stage);
        Assert.StartsWith("127.0.0.0/", hits[0].Source);
    }

    [Fact]
    public async Task AnUnknownLabelGetsNxDomainAndNoHit()
    {
        using var app = new TestApp();
        var server = app.Service<DnsServer>();
        await server.Ready.WaitAsync(TimeSpan.FromSeconds(15));

        var result = await AskAsync(server.BoundPort, "tkunknown000000000000.canary.test");

        Assert.Equal(3, result.Rcode);
        Assert.Equal(0, result.AnswerCount);

        await using var connection = app.Service<Database>().Open();
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM hits;";
        Assert.Equal(0L, (long)(await command.ExecuteScalarAsync() ?? 0L));
    }

    [Fact]
    public async Task AnAddressTokenIsNotAnswerableOverDns()
    {
        using var app = new TestApp();
        var issued = await app.Service<TokenService>().CreateAsync(TokenKind.Url, "document", null, "test");
        var server = app.Service<DnsServer>();
        await server.Ready.WaitAsync(TimeSpan.FromSeconds(15));

        var result = await AskAsync(server.BoundPort, $"{issued.Token.Id}.canary.test");

        Assert.Equal(3, result.Rcode);
    }

    private static async Task<IReadOnlyList<(string Stage, string Source)>> WaitForHitsAsync(TestApp app, string tokenId)
    {
        var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        while (DateTimeOffset.UtcNow < deadline)
        {
            await using var connection = app.Service<Database>().Open();
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT stage, source_key FROM hits WHERE token_id = $token;";
            command.Parameters.AddWithValue("$token", tokenId);
            await using var reader = await command.ExecuteReaderAsync();
            var rows = new List<(string, string)>();
            while (await reader.ReadAsync())
            {
                rows.Add((reader.GetString(0), reader.GetString(1)));
            }

            if (rows.Count > 0)
            {
                return rows;
            }

            await Task.Delay(50);
        }

        return Array.Empty<(string, string)>();
    }
}
