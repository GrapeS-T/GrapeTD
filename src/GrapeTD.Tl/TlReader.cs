using System.Buffers.Binary;
using System.Text;

namespace GrapeTD.Tl;

/// <summary>Bounds-checked reader for TL values over a single borrowed frame.</summary>
public ref struct TlReader
{
    /// <summary>Largest TL byte-array length expressible by the 0xFE length form.</summary>
    public const int MaxBytesLength = 0x00FF_FFFF;

    /// <summary>Upper bound for a vector element count before any allocation or loop.</summary>
    public const int MaxVectorCount = 1_000_000;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly ReadOnlySpan<byte> _buffer;
    private int _position;

    /// <summary>Creates a reader bounded by <paramref name="buffer"/>.</summary>
    public TlReader(ReadOnlySpan<byte> buffer)
    {
        _buffer = buffer;
        _position = 0;
    }

    /// <summary>Number of bytes not yet consumed.</summary>
    public int Remaining => _buffer.Length - _position;

    /// <summary>Reads a 32-bit signed integer in little-endian order.</summary>
    public int ReadInt32()
    {
        Require(4);
        int value = BinaryPrimitives.ReadInt32LittleEndian(_buffer.Slice(_position, 4));
        _position += 4;
        return value;
    }

    /// <summary>Reads a 64-bit signed integer in little-endian order.</summary>
    public long ReadInt64()
    {
        Require(8);
        long value = BinaryPrimitives.ReadInt64LittleEndian(_buffer.Slice(_position, 8));
        _position += 8;
        return value;
    }

    /// <summary>Reads a 32-bit unsigned integer in little-endian order.</summary>
    public uint ReadUInt32()
    {
        Require(4);
        uint value = BinaryPrimitives.ReadUInt32LittleEndian(_buffer.Slice(_position, 4));
        _position += 4;
        return value;
    }

    /// <summary>
    /// Returns the next raw bytes without a length prefix or padding.
    /// A negative length and a length past the frame end are both invalid data, because the
    /// length usually comes from the frame itself.
    /// </summary>
    public ReadOnlySpan<byte> ReadRaw(int length)
    {
        if (length < 0 || length > Remaining)
            throw new InvalidDataException($"TL body has {Remaining} bytes for a raw read of {length}.");
        var value = _buffer.Slice(_position, length);
        _position += length;
        return value;
    }

    /// <summary>Reads a TL <c>bytes</c> value as an independent array.</summary>
    public byte[] ReadBytes()
    {
        var value = ReadByteString();
        return value.IsEmpty ? Array.Empty<byte>() : value.ToArray();
    }

    /// <summary>Reads a TL <c>string</c> value as strict UTF-8 text.</summary>
    public string ReadString()
    {
        var value = ReadByteString();
        if (value.IsEmpty)
            return string.Empty;
        try
        {
            return StrictUtf8.GetString(value);
        }
        catch (DecoderFallbackException error)
        {
            throw new InvalidDataException("TL string is not valid UTF-8.", error);
        }
    }

    /// <summary>
    /// Reads a vector element count, rejecting a negative count, a count above
    /// <see cref="MaxVectorCount"/>, and a count whose minimum element size cannot fit in the remaining bytes.
    /// </summary>
    /// <param name="minSize">Smallest encoded size of one element, or zero when the element can be empty.</param>
    public int ReadCount(int minSize)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(minSize);
        int count = ReadInt32();
        if (count < 0 || count > MaxVectorCount || (minSize > 0 && count > Remaining / minSize))
            throw new InvalidDataException($"TL vector count {count} is out of bounds.");
        return count;
    }

    /// <summary>Ensures the whole frame was consumed.</summary>
    public void RequireEnd()
    {
        if (Remaining != 0)
            throw new InvalidDataException($"TL body has {Remaining} unconsumed bytes.");
    }

    private ReadOnlySpan<byte> ReadByteString()
    {
        int prefix;
        int length;
        if (Remaining < 1)
            throw new InvalidDataException("TL body ended before a byte array length.");
        int marker = _buffer[_position];
        if (marker < 0xFE)
        {
            prefix = 1;
            length = marker;
        }
        else if (marker == 0xFE)
        {
            if (Remaining < 4)
                throw new InvalidDataException("TL body ended inside a byte array length.");
            length = _buffer[_position + 1] | (_buffer[_position + 2] << 8) | (_buffer[_position + 3] << 16);
            if (length < 0xFE)
                throw new InvalidDataException("TL byte array uses a non-canonical length form.");
            prefix = 4;
        }
        else
        {
            throw new InvalidDataException("Invalid TL byte array length marker 0xFF.");
        }

        int available = Remaining - prefix;
        int padding = (4 - ((prefix + length) & 3)) & 3;
        if (length > available || length + padding > available)
            throw new InvalidDataException("TL body ended inside a byte array or its padding.");

        var value = _buffer.Slice(_position + prefix, length);
        var pad = _buffer.Slice(_position + prefix + length, padding);
        for (int i = 0; i < pad.Length; ++i)
        {
            if (pad[i] != 0)
                throw new InvalidDataException("TL byte array has non-zero padding.");
        }

        _position += prefix + length + padding;
        return value;
    }

    private void Require(int count)
    {
        if (count > Remaining)
            throw new InvalidDataException($"TL body ended with {Remaining} of {count} bytes available.");
    }
}
