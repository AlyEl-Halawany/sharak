using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace Sharak.Dns;

public readonly record struct DnsQuery(ushort Id, string Name, ushort Type, ushort Class);

/// <summary>
/// The minimum DNS wire format needed to answer an A query for one label.
/// No compression on the way in (a question never uses it), a compression pointer
/// on the way out, and NXDOMAIN for anything that is not a live token.
/// </summary>
public static class DnsMessage
{
    public const ushort TypeA = 1;
    public const ushort ClassInternet = 1;

    public static bool TryParseQuery(ReadOnlySpan<byte> packet, out DnsQuery query, out int questionLength)
    {
        query = default;
        questionLength = 0;

        if (packet.Length < 12)
        {
            return false;
        }

        var id = BinaryPrimitives.ReadUInt16BigEndian(packet[..2]);
        var flags = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2, 2));
        var questionCount = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(4, 2));

        if ((flags & 0x8000) != 0 || questionCount != 1)
        {
            return false;
        }

        var offset = 12;
        var labels = new List<string>();
        while (true)
        {
            if (offset >= packet.Length)
            {
                return false;
            }

            var length = packet[offset];
            if (length == 0)
            {
                offset++;
                break;
            }

            if ((length & 0xC0) != 0 || length > 63 || offset + 1 + length > packet.Length)
            {
                return false;
            }

            labels.Add(Encoding.ASCII.GetString(packet.Slice(offset + 1, length)));
            offset += 1 + length;

            if (labels.Count > 32)
            {
                return false;
            }
        }

        if (offset + 4 > packet.Length)
        {
            return false;
        }

        var type = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
        var klass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
        questionLength = offset + 4 - 12;
        query = new DnsQuery(id, string.Join('.', labels), type, klass);
        return true;
    }

    /// <summary>Builds the reply. A null answer produces NXDOMAIN.</summary>
    public static byte[] BuildResponse(ReadOnlySpan<byte> request, DnsQuery query, int questionLength, IPAddress? answer)
    {
        var hasAnswer = answer is not null;
        var buffer = new byte[12 + questionLength + (hasAnswer ? 16 : 0)];

        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(0, 2), query.Id);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(2, 2), hasAnswer ? (ushort)0x8180 : (ushort)0x8183);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(4, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(6, 2), hasAnswer ? (ushort)1 : (ushort)0);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(8, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(10, 2), 0);

        request.Slice(12, questionLength).CopyTo(buffer.AsSpan(12));

        if (hasAnswer)
        {
            var offset = 12 + questionLength;
            buffer[offset] = 0xC0;
            buffer[offset + 1] = 0x0C;
            BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(offset + 2, 2), TypeA);
            BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(offset + 4, 2), ClassInternet);
            // A short TTL keeps resolvers honest: every re-resolution is another signal.
            BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(offset + 6, 4), 60);
            BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(offset + 10, 2), 4);
            answer!.GetAddressBytes().CopyTo(buffer.AsSpan(offset + 12, 4));
        }

        return buffer;
    }
}
