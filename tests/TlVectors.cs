using GrapeTD.Tl;

namespace GrapeTD.Tests;

/// <summary>
/// Independent TL vectors for <see cref="TlReader"/> and <see cref="TlWriter"/>.
/// Expected bytes come from the TL wire declarations, not from this codec's output.
/// </summary>
internal static class TlVectors
{
    private const int Bytes253Length = 253;
    private const int Bytes254Length = 254;
    private const string Cyrillic = "Привет";
    private static readonly string LoneSurrogate = "\uD800";

    public static void Run()
    {
        CheckScalars();
        CheckBytes253();
        CheckBytes254();
        CheckByteStringPadding();
        CheckNonCanonicalLength();
        CheckByteStringTruncations();
        CheckBytesOwnership();
        CheckStrings();
        CheckCounts();
        CheckSizes();
        CheckWriterBounds();
        CheckRequireEnd();
    }

    private static void CheckScalars()
    {
        var intFrame = Hex("78 56 34 12");
        var intReader = new TlReader(intFrame);
        Require(intReader.ReadInt32() == 0x12345678, "ReadInt32 did not read little-endian bytes.");
        Require(intReader.Remaining == 0, "ReadInt32 left bytes unconsumed.");
        intReader.RequireEnd();

        Span<byte> intDestination = stackalloc byte[4];
        intDestination.Fill(0xAA);
        var intWriter = new TlWriter(intDestination);
        intWriter.WriteInt32(unchecked((int)0x89ABCDEF));
        Require(intWriter.Written == 4, "WriteInt32 reported a wrong size.");
        Require(intDestination.SequenceEqual(Hex("EF CD AB 89")), "WriteInt32 is not little-endian.");

        var longFrame = Hex("08 07 06 05 04 03 02 01");
        var longReader = new TlReader(longFrame);
        Require(longReader.ReadInt64() == 0x0102030405060708L, "ReadInt64 did not read little-endian bytes.");
        Require(longReader.Remaining == 0, "ReadInt64 left bytes unconsumed.");

        Span<byte> longDestination = stackalloc byte[8];
        var longWriter = new TlWriter(longDestination);
        longWriter.WriteInt64(0x0102030405060708L);
        Require(longWriter.Written == 8, "WriteInt64 reported a wrong size.");
        Require(longDestination.SequenceEqual(longFrame), "WriteInt64 is not little-endian.");

        var uintReader = new TlReader(Hex("FF FF FF FF"));
        Require(uintReader.ReadUInt32() == uint.MaxValue, "ReadUInt32 did not preserve the high bit.");

        Span<byte> uintDestination = stackalloc byte[4];
        var uintWriter = new TlWriter(uintDestination);
        uintWriter.WriteUInt32(0x9ABCDEF0u);
        Require(uintWriter.Written == 4, "WriteUInt32 reported a wrong size.");
        Require(uintDestination.SequenceEqual(Hex("F0 DE BC 9A")), "WriteUInt32 is not little-endian.");

        Span<byte> rawDestination = stackalloc byte[4];
        var rawWriter = new TlWriter(rawDestination);
        rawWriter.WriteRaw(Hex("DE AD BE EF"));
        Require(rawDestination.SequenceEqual(Hex("DE AD BE EF")), "WriteRaw did not copy bytes verbatim.");

        var rawReader = new TlReader(Hex("DE AD BE EF"));
        Require(rawReader.ReadRaw(4).SequenceEqual(Hex("DE AD BE EF")), "ReadRaw returned wrong bytes.");
        rawReader.RequireEnd();
        RejectsRaw(Hex("DE AD BE EF"), 5, "Raw read past the frame was accepted.");
        RejectsRaw(Hex("DE AD BE EF"), -1, "Negative raw read was accepted.");
        RejectsRaw(Hex(""), 1, "Raw read from an empty frame was accepted.");
    }

    private static void CheckBytes253()
    {
        // 0xFD length prefix, 253 content bytes, 2 zero padding bytes: 256 bytes total.
        byte[] content = Pattern(Bytes253Length);
        byte[] expected = new byte[256];
        expected[0] = 0xFD;
        content.CopyTo(expected, 1);

        var buffer = new byte[expected.Length + 4];
        buffer.AsSpan().Fill(0xAA);
        var writer = new TlWriter(buffer);
        writer.WriteBytes(content);
        Require(writer.Written == expected.Length, $"253-byte value was written in {writer.Written} bytes.");
        Require(buffer.AsSpan(0, expected.Length).SequenceEqual(expected), "253-byte value has wrong wire bytes.");
        Require(buffer.AsSpan(expected.Length).IndexOfAnyExcept((byte)0xAA) == -1,
            "253-byte write touched bytes past Written.");

        var reader = new TlReader(expected);
        Require(reader.ReadBytes().AsSpan().SequenceEqual(content), "253-byte read returned different bytes.");
        reader.RequireEnd();
    }

    private static void CheckBytes254()
    {
        // 0xFE marker, 0xFE 00 00 length, 254 content bytes, 2 zero padding bytes: 260 bytes total.
        byte[] content = Pattern(Bytes254Length);
        byte[] expected = new byte[260];
        expected[0] = 0xFE;
        expected[1] = 0xFE;
        content.CopyTo(expected, 4);

        var buffer = new byte[expected.Length];
        var writer = new TlWriter(buffer);
        writer.WriteBytes(content);
        Require(writer.Written == expected.Length, $"254-byte value was written in {writer.Written} bytes.");
        Require(buffer.AsSpan().SequenceEqual(expected), "254-byte value has wrong wire bytes.");

        var reader = new TlReader(expected);
        Require(reader.ReadBytes().AsSpan().SequenceEqual(content), "254-byte read returned different bytes.");
        reader.RequireEnd();
    }

    private static void CheckByteStringPadding()
    {
        // Padding aligns the prefix plus the content to 4 bytes: "abc" is 0x03 'a' 'b' 'c',
        // "ab" is 0x02 'a' 'b' 0x00, and an empty value is 0x00 0x00 0x00 0x00.
        RequireString(Hex("03 61 62 63"), "abc", "Unpadded string read is wrong.");
        RequireString(Hex("02 61 62 00"), "ab", "Padded string read is wrong.");
        RequireString(Hex("00 00 00 00"), "", "Empty string read is wrong.");
        RejectsString(Hex("02 61 62 01"), "Non-zero TL padding was accepted.");

        RequireBytesWrite("abc", Hex("03 61 62 63"), "abc");
        RequireBytesWrite("ab", Hex("02 61 62 00"), "ab");
        RequireBytesWrite("", Hex("00 00 00 00"), "");
        RequireBytesWrite("abcd", Hex("04 61 62 63 64 00 00 00"), "abcd");
        RequireBytesWrite("abcde", Hex("05 61 62 63 64 65 00 00"), "abcde");
    }

    private static void CheckNonCanonicalLength()
    {
        // A length below 254 must use the one-byte form.
        RejectsBytes(Hex("FE 05 00 00 68 65 6C 6C 6F 00 00 00"),
            "Non-canonical long length form was accepted.");
        RejectsBytes(Hex("FF 00 00 00"), "0xFF length marker was accepted.");
        RejectsBytes(Hex("00 01 02 03"), "Non-zero padding after an empty value was accepted.");

        // Long form with a dirty padding byte: 0xFE 0xFE 00 00, 254 content bytes, 2 padding bytes.
        byte[] dirtyLong = new byte[260];
        dirtyLong[0] = 0xFE;
        dirtyLong[1] = 0xFE;
        Pattern(Bytes254Length).CopyTo(dirtyLong, 4);
        dirtyLong[^1] = 0x01;
        RejectsBytes(dirtyLong, "Non-zero padding after a long byte array was accepted.");
    }

    private static void CheckByteStringTruncations()
    {
        byte[] content = Pattern(Bytes254Length);
        byte[] full = new byte[260];
        full[0] = 0xFE;
        full[1] = 0xFE;
        content.CopyTo(full, 4);

        for (int length = 0; length < full.Length; ++length)
            RejectsBytes(full.AsSpan(0, length), $"Truncated 254-byte value of {length} bytes was accepted.");
        RequireAcceptBytes(full, "Complete 254-byte value was rejected.");

        byte[] shortForm = new byte[256];
        shortForm[0] = 0xFD;
        Pattern(Bytes253Length).CopyTo(shortForm, 1);
        for (int length = 0; length < shortForm.Length; ++length)
            RejectsBytes(shortForm.AsSpan(0, length), $"Truncated 253-byte value of {length} bytes was accepted.");
        RequireAcceptBytes(shortForm, "Complete 253-byte value was rejected.");

        // Bare content must be complete; a cut inside the content is not a short value.
        RejectsBytes(Hex("03 61 62"), "Truncated string content was accepted.");
        RejectsBytes(Hex("03 61 62 63 00"), "Trailing byte after a complete frame was accepted.");
    }

    private static void CheckBytesOwnership()
    {
        byte[] frame = [0x03, 0xAA, 0xBB, 0xCC];
        var reader = new TlReader(frame);
        byte[] value = reader.ReadBytes();
        reader.RequireEnd();

        frame.AsSpan().Fill(0x00);
        Require(value.AsSpan().SequenceEqual(Hex("AA BB CC")), "ReadBytes retained the input frame.");

        var empty = new TlReader(Hex("00 00 00 00"));
        Require(empty.ReadBytes().Length == 0, "Empty TL bytes did not decode to an empty array.");
        empty.RequireEnd();
    }

    private static void CheckStrings()
    {
        // "Привет": 12 UTF-8 bytes, 0x0C prefix, 3 zero padding bytes.
        byte[] expected = [0x0C, 0xD0, 0x9F, 0xD1, 0x80, 0xD0, 0xB8, 0xD0, 0xB2, 0xD0, 0xB5, 0xD1, 0x82, 0, 0, 0];
        RequireString(expected, Cyrillic, "UTF-8 string read is wrong.");
        Require(TlWriter.SizeOfString(Cyrillic) == 16, "SizeOfString is wrong for a 12-byte string.");

        var buffer = new byte[16];
        var writer = new TlWriter(buffer);
        writer.WriteString(Cyrillic);
        Require(buffer.AsSpan().SequenceEqual(expected), "WriteString produced wrong wire bytes.");

        RejectsString(Hex("02 C3 28 00"), "Invalid UTF-8 was accepted.");
        RejectsString(Hex("01 80 00 00"), "Bare continuation byte was accepted as UTF-8.");
        RejectsString(Hex("03 ED A0 80"), "UTF-8 encoded surrogate was accepted.");

        Require(SizeOfStringThrows(LoneSurrogate), "Lone surrogate was measured.");
        Require(WriteStringThrows(new byte[16], LoneSurrogate), "Lone surrogate was written.");
    }

    private static void CheckCounts()
    {
        var reader = new TlReader(Hex("02 00 00 00 01 02 03 04 05 06 07 08"));
        Require(reader.ReadCount(4) == 2, "ReadCount returned a wrong value.");
        Require(reader.Remaining == 8, "ReadCount consumed element bytes.");

        RejectsCount(Hex("FF FF FF FF"), 1, "Negative vector count was accepted.");
        RejectsCount(Hex("41 42 0F 00 00 00 00 00"), 1, "Vector count above the cap was accepted.");
        RejectsCount(Hex("03 00 00 00 01 02 03 04 05 06 07 08"), 8,
            "Vector count that cannot fit in the remaining bytes was accepted.");
        RejectsCount(Hex("01 00 00 00"), 8, "Vector count beyond remaining bytes was accepted.");

        var zeroElements = new TlReader(Hex("00 00 00 00"));
        Require(zeroElements.ReadCount(16) == 0, "Empty vector count was rejected.");
        zeroElements.RequireEnd();

        var unknownElement = new TlReader(Hex("02 00 00 00 01 02"));
        Require(unknownElement.ReadCount(0) == 2, "Count with no minimum element size was rejected.");
    }

    private static void CheckSizes()
    {
        Require(TlWriter.SizeOfBytes(0) == 4, "SizeOfBytes(0) is wrong.");
        Require(TlWriter.SizeOfBytes(1) == 4, "SizeOfBytes(1) is wrong.");
        Require(TlWriter.SizeOfBytes(3) == 4, "SizeOfBytes(3) is wrong.");
        Require(TlWriter.SizeOfBytes(4) == 8, "SizeOfBytes(4) is wrong.");
        Require(TlWriter.SizeOfBytes(252) == 256, "SizeOfBytes(252) is wrong.");
        Require(TlWriter.SizeOfBytes(253) == 256, "SizeOfBytes(253) is wrong.");
        Require(TlWriter.SizeOfBytes(254) == 260, "SizeOfBytes(254) is wrong.");
        Require(TlWriter.SizeOfBytes(255) == 260, "SizeOfBytes(255) is wrong.");
        Require(TlWriter.SizeOfBytes(TlReader.MaxBytesLength) == 0x1000004, "SizeOfBytes at the wire limit is wrong.");
        Require(TlWriter.SizeOfString("") == 4, "SizeOfString(\"\") is wrong.");
        Require(TlWriter.SizeOfString("abc") == 4, "SizeOfString(\"abc\") is wrong.");
        Require(TlWriter.SizeOfString("abcd") == 8, "SizeOfString(\"abcd\") is wrong.");
        Require(TlWriter.SizeOfString(new string('x', 253)) == 256, "SizeOfString at 253 bytes is wrong.");
        Require(TlWriter.SizeOfString(new string('x', 254)) == 260, "SizeOfString at 254 bytes is wrong.");
        Require(SizeOfBytesThrows(-1), "Negative bytes length was measured.");
        Require(SizeOfBytesThrows(TlReader.MaxBytesLength + 1), "Bytes length above the wire limit was measured.");
        Require(SizeOfStringThrows(null!), "Null string was measured.");
    }

    private static void CheckWriterBounds()
    {
        var intBuffer = new byte[3] { 0xAA, 0xAA, 0xAA };
        Require(WriteInt32Throws(intBuffer), "Overlong int32 write was accepted.");
        Require(intBuffer.AsSpan().IndexOfAnyExcept((byte)0xAA) == -1, "A rejected write modified the buffer.");

        var unchanged = new byte[3];
        var rejected = new TlWriter(unchanged);
        RequireThrowsOnWrite(ref rejected, "WriteInt32 accepted 4 bytes in a 3-byte buffer.");
        Require(rejected.Written == 0, "A rejected write advanced Written.");

        var longBuffer = new byte[7];
        Require(WriteInt64Throws(longBuffer), "Overlong int64 write was accepted.");

        var shortBuffer = new byte[4];
        Require(WriteBytesThrows(shortBuffer, new byte[4]), "Bytes value needing 8 bytes was accepted in 4 bytes.");
        Require(WriteRawThrows(shortBuffer, new byte[5]), "Raw write beyond the buffer was accepted.");
        Require(WriteStringThrows(new byte[4], "abcde"), "String write beyond a 4-byte buffer was accepted.");

        Span<byte> exact = stackalloc byte[8];
        var exactWriter = new TlWriter(exact);
        exactWriter.WriteInt32(1);
        exactWriter.WriteInt32(2);
        Require(exactWriter.Written == 8, "Writer reported a wrong final size.");
    }

    private static void CheckRequireEnd()
    {
        var frame = Hex("01 02 03 04 05 06 07 08");
        var reader = new TlReader(frame);
        _ = reader.ReadInt32();
        Require(reader.Remaining == 4, "Remaining did not track consumption.");
        RequireEndRejects(ref reader, "Trailing bytes were accepted as a complete frame.");
        _ = reader.ReadInt32();
        reader.RequireEnd();
    }

    // Helpers below keep ref struct instances out of lambdas.

    private static void RequireBytesWrite(string value, byte[] expected, string label)
    {
        var buffer = new byte[expected.Length];
        var writer = new TlWriter(buffer);
        writer.WriteBytes(System.Text.Encoding.UTF8.GetBytes(value));
        Require(writer.Written == expected.Length, $"WriteBytes({label}) reported a wrong size.");
        Require(buffer.AsSpan().SequenceEqual(expected), $"WriteBytes({label}) produced wrong wire bytes.");
    }

    private static void RequireString(ReadOnlySpan<byte> frame, string expected, string message)
    {
        var reader = new TlReader(frame);
        Require(reader.ReadString() == expected, message);
        reader.RequireEnd();
    }

    private static void RejectsString(ReadOnlySpan<byte> frame, string message)
    {
        try
        {
            var reader = new TlReader(frame);
            _ = reader.ReadString();
        }
        catch (InvalidDataException)
        {
            return;
        }
        throw new Exception(message);
    }

    private static void RejectsBytes(ReadOnlySpan<byte> frame, string message)
    {
        try
        {
            var reader = new TlReader(frame);
            _ = reader.ReadBytes();
            reader.RequireEnd();
        }
        catch (InvalidDataException)
        {
            return;
        }
        throw new Exception(message);
    }

    private static void RequireAcceptBytes(ReadOnlySpan<byte> frame, string message)
    {
        var reader = new TlReader(frame);
        _ = reader.ReadBytes();
        reader.RequireEnd();
        if (reader.Remaining != 0)
            throw new Exception(message);
    }

    private static void RejectsRaw(ReadOnlySpan<byte> frame, int length, string message)
    {
        try
        {
            var reader = new TlReader(frame);
            _ = reader.ReadRaw(length);
        }
        catch (InvalidDataException)
        {
            return;
        }
        throw new Exception(message);
    }

    private static void RejectsCount(ReadOnlySpan<byte> frame, int minSize, string message)
    {
        try
        {
            var reader = new TlReader(frame);
            _ = reader.ReadCount(minSize);
        }
        catch (InvalidDataException)
        {
            return;
        }
        throw new Exception(message);
    }

    private static void RequireEndRejects(ref TlReader reader, string message)
    {
        try
        {
            reader.RequireEnd();
        }
        catch (InvalidDataException)
        {
            return;
        }
        throw new Exception(message);
    }

    private static bool SizeOfBytesThrows(int length)
    {
        try
        {
            _ = TlWriter.SizeOfBytes(length);
            return false;
        }
        catch (ArgumentOutOfRangeException)
        {
            return true;
        }
    }

    private static bool SizeOfStringThrows(string value)
    {
        try
        {
            _ = TlWriter.SizeOfString(value);
            return false;
        }
        catch (ArgumentException)
        {
            return true;
        }
    }

    private static bool WriteStringThrows(byte[] buffer, string value)
    {
        try
        {
            var writer = new TlWriter(buffer);
            writer.WriteString(value);
            return false;
        }
        catch (ArgumentException)
        {
            return true;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
    }

    private static void RequireThrowsOnWrite(ref TlWriter writer, string message)
    {
        try
        {
            writer.WriteInt32(1);
        }
        catch (InvalidOperationException)
        {
            return;
        }
        throw new Exception(message);
    }

    private static bool WriteInt32Throws(byte[] buffer)
    {
        try
        {
            var writer = new TlWriter(buffer);
            writer.WriteInt32(1);
            return false;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
    }

    private static bool WriteInt64Throws(byte[] buffer)
    {
        try
        {
            var writer = new TlWriter(buffer);
            writer.WriteInt64(1);
            return false;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
    }

    private static bool WriteBytesThrows(byte[] buffer, byte[] value)
    {
        try
        {
            var writer = new TlWriter(buffer);
            writer.WriteBytes(value);
            return false;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
    }

    private static bool WriteRawThrows(byte[] buffer, byte[] value)
    {
        try
        {
            var writer = new TlWriter(buffer);
            writer.WriteRaw(value);
            return false;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
    }

    private static byte[] Hex(string text) => Convert.FromHexString(text.Replace(" ", "", StringComparison.Ordinal));

    private static byte[] Pattern(int length)
    {
        var value = new byte[length];
        for (int i = 0; i < length; ++i)
            value[i] = (byte)(i * 7 + 1);
        return value;
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }
}
