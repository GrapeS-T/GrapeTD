using System.Buffers.Binary;
using System.Text;

namespace GrapeTD.Tl;

/// <summary>Bounds-checked writer for TL values into a caller-provided buffer.</summary>
public ref struct TlWriter
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly Span<byte> _buffer;
    private int _position;

    /// <summary>Creates a writer over <paramref name="buffer"/>.</summary>
    public TlWriter(Span<byte> buffer)
    {
        _buffer = buffer;
        _position = 0;
    }

    /// <summary>Number of bytes written so far.</summary>
    public int Written => _position;

    /// <summary>Writes a 32-bit signed integer in little-endian order.</summary>
    public void WriteInt32(int value)
    {
        Require(4);
        BinaryPrimitives.WriteInt32LittleEndian(_buffer.Slice(_position, 4), value);
        _position += 4;
    }

    /// <summary>Writes a 64-bit signed integer in little-endian order.</summary>
    public void WriteInt64(long value)
    {
        Require(8);
        BinaryPrimitives.WriteInt64LittleEndian(_buffer.Slice(_position, 8), value);
        _position += 8;
    }

    /// <summary>Writes a 32-bit unsigned integer in little-endian order.</summary>
    public void WriteUInt32(uint value)
    {
        Require(4);
        BinaryPrimitives.WriteUInt32LittleEndian(_buffer.Slice(_position, 4), value);
        _position += 4;
    }

    /// <summary>Writes raw bytes without a length prefix or padding.</summary>
    public void WriteRaw(ReadOnlySpan<byte> value)
    {
        Require(value.Length);
        value.CopyTo(_buffer.Slice(_position, value.Length));
        _position += value.Length;
    }

    /// <summary>Writes a TL <c>bytes</c> value with its length prefix and zero padding.</summary>
    public void WriteBytes(ReadOnlySpan<byte> value)
    {
        int total = SizeOfBytes(value.Length);
        Require(total);
        int prefix = WriteByteStringLength(value.Length);
        value.CopyTo(_buffer.Slice(_position, value.Length));
        _position += value.Length;
        ZeroPadding(total - prefix - value.Length);
    }

    /// <summary>Writes a TL <c>string</c> value as strict UTF-8 with its length prefix and zero padding.</summary>
    public void WriteString(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        int byteCount = EncodedLength(value);
        int total = SizeOfBytes(byteCount);
        Require(total);
        int prefix = WriteByteStringLength(byteCount);
        _position += StrictUtf8.GetBytes(value, _buffer.Slice(_position, byteCount));
        ZeroPadding(total - prefix - byteCount);
    }

    /// <summary>Size of a TL <c>bytes</c> value with <paramref name="length"/> content bytes, including prefix and padding.</summary>
    public static int SizeOfBytes(int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(length, TlReader.MaxBytesLength);
        int prefix = length < 0xFE ? 1 : 4;
        return (prefix + length + 3) & ~3;
    }

    /// <summary>Size of a TL <c>string</c> value, including prefix and padding.</summary>
    public static int SizeOfString(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return SizeOfBytes(EncodedLength(value));
    }

    private static int EncodedLength(string value)
    {
        try
        {
            return StrictUtf8.GetByteCount(value);
        }
        catch (EncoderFallbackException error)
        {
            throw new ArgumentException("TL string is not valid UTF-16.", nameof(value), error);
        }
    }

    private int WriteByteStringLength(int length)
    {
        if (length < 0xFE)
        {
            _buffer[_position++] = (byte)length;
            return 1;
        }
        _buffer[_position++] = 0xFE;
        _buffer[_position++] = (byte)length;
        _buffer[_position++] = (byte)(length >> 8);
        _buffer[_position++] = (byte)(length >> 16);
        return 4;
    }

    private void ZeroPadding(int count)
    {
        if (count <= 0)
            return;
        _buffer.Slice(_position, count).Clear();
        _position += count;
    }

    private void Require(int count)
    {
        if (count > _buffer.Length - _position)
            throw new InvalidOperationException(
                $"TL write of {count} bytes exceeds the {_buffer.Length - _position} bytes available.");
    }
}
