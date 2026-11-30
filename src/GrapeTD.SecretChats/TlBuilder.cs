using System.Buffers.Binary;
using System.Text;

namespace GrapeTD.SecretChats;

/// <summary>Growable TL writer for secret chat plaintext. Lengths are validated before every write.</summary>
internal sealed class TlBuilder
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private byte[] _buffer = new byte[256];
    private int _position;

    public int Length => _position;

    public void WriteUInt32(uint value)
    {
        Ensure(4);
        BinaryPrimitives.WriteUInt32LittleEndian(_buffer.AsSpan(_position, 4), value);
        _position += 4;
    }

    public void WriteInt32(int value)
    {
        Ensure(4);
        BinaryPrimitives.WriteInt32LittleEndian(_buffer.AsSpan(_position, 4), value);
        _position += 4;
    }

    public void WriteInt64(long value)
    {
        Ensure(8);
        BinaryPrimitives.WriteInt64LittleEndian(_buffer.AsSpan(_position, 8), value);
        _position += 8;
    }

    public void WriteDouble(double value)
    {
        Ensure(8);
        BinaryPrimitives.WriteDoubleLittleEndian(_buffer.AsSpan(_position, 8), value);
        _position += 8;
    }

    public void WriteRaw(ReadOnlySpan<byte> value)
    {
        Ensure(value.Length);
        value.CopyTo(_buffer.AsSpan(_position));
        _position += value.Length;
    }

    public void WriteBytes(ReadOnlySpan<byte> value)
    {
        if (value.Length > 0x00FF_FFFF)
            throw new ArgumentException("TL bytes value exceeds the 24-bit length form.", nameof(value));
        int prefix = value.Length < 254 ? 1 : 4;
        int padding = (4 - ((prefix + value.Length) & 3)) & 3;
        Ensure(prefix + value.Length + padding);
        if (prefix == 1)
        {
            _buffer[_position++] = (byte)value.Length;
        }
        else
        {
            _buffer[_position++] = 0xFE;
            _buffer[_position++] = (byte)(value.Length & 0xFF);
            _buffer[_position++] = (byte)((value.Length >> 8) & 0xFF);
            _buffer[_position++] = (byte)((value.Length >> 16) & 0xFF);
        }
        value.CopyTo(_buffer.AsSpan(_position));
        _position += value.Length;
        _buffer.AsSpan(_position, padding).Clear();
        _position += padding;
    }

    public void WriteString(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        int byteCount = StrictUtf8.GetByteCount(value);
        if (byteCount > 0x00FF_FFFF)
            throw new ArgumentException("TL string exceeds the 24-bit length form.", nameof(value));
        int prefix = byteCount < 254 ? 1 : 4;
        int padding = (4 - ((prefix + byteCount) & 3)) & 3;
        Ensure(prefix + byteCount + padding);
        if (prefix == 1)
        {
            _buffer[_position++] = (byte)byteCount;
        }
        else
        {
            _buffer[_position++] = 0xFE;
            _buffer[_position++] = (byte)(byteCount & 0xFF);
            _buffer[_position++] = (byte)((byteCount >> 8) & 0xFF);
            _buffer[_position++] = (byte)((byteCount >> 16) & 0xFF);
        }
        _position += StrictUtf8.GetBytes(value, _buffer.AsSpan(_position));
        _buffer.AsSpan(_position, padding).Clear();
        _position += padding;
    }

    public byte[] ToArray() => _buffer.AsSpan(0, _position).ToArray();

    private void Ensure(int extra)
    {
        if (extra < 0)
            throw new ArgumentOutOfRangeException(nameof(extra));
        int required = checked(_position + extra);
        if (required <= _buffer.Length)
            return;
        int size = _buffer.Length;
        while (size < required)
            size = checked(size * 2);
        Array.Resize(ref _buffer, size);
    }
}
