using GrapeTD.Api.Schema;
using GrapeTD.Client;
using GrapeTD.SecretChats;

namespace GrapeTD.Tests;

/// <summary>
/// Deterministic vectors for the secret chat file boundaries: padded ciphertext length, streaming
/// AES-IGE continuation across arbitrary read/write splits, padding trimming, registration handles and
/// metadata validation.
/// </summary>
public static class SecretFileVectors
{
    private static readonly byte[] Key = Enumerable.Range(0, 32).Select(value => (byte)(value * 3 + 1)).ToArray();
    private static readonly byte[] Iv = Enumerable.Range(0, 32).Select(value => (byte)(255 - value)).ToArray();
    private static readonly SecretFileKey FileKey = new(Key, Iv);

    public static void Run()
    {
        CheckEncryptedLength();
        CheckStreamingEncryption();
        CheckPaddedEncryption();
        CheckStreamingDecryption();
        CheckDecryptingStreamRejections();
        CheckUploadHandles();
        CheckMetadataValidation();
    }

    private static void CheckEncryptedLength()
    {
        Require(SecretFileFormat.EncryptedLength(1) == 16, "Length 1 padding mismatch.");
        Require(SecretFileFormat.EncryptedLength(15) == 16, "Length 15 padding mismatch.");
        Require(SecretFileFormat.EncryptedLength(16) == 16, "Length 16 padding mismatch.");
        Require(SecretFileFormat.EncryptedLength(17) == 32, "Length 17 padding mismatch.");
        Require(SecretFileFormat.EncryptedLength(4096) == 4096, "Length 4096 padding mismatch.");
        Require(SecretFileFormat.EncryptedLength(4097) == 4112, "Length 4097 padding mismatch.");
        Require(SecretFileFormat.EncryptedLength(10L * 1024 * 1024) == 10L * 1024 * 1024,
            "Big-file threshold length mismatch.");
        Require(SecretFileFormat.EncryptedLength(10L * 1024 * 1024 + 1) == 10L * 1024 * 1024 + 16,
            "Big-file threshold tail mismatch.");
        Throws<ArgumentOutOfRangeException>(() => SecretFileFormat.EncryptedLength(0), "Zero length was accepted.");
        Throws<ArgumentOutOfRangeException>(() => SecretFileFormat.EncryptedLength(-1), "Negative length was accepted.");
    }

    private static void CheckStreamingEncryption()
    {
        foreach (int length in new[] { 16, 32, 4096, 65552 })
        {
            byte[] plaintext = Pattern(length);
            byte[] expected = SecretFileCryptor.Encrypt(FileKey, plaintext);
            foreach (int chunk in new[] { 1, 7, 4096 })
            {
                using var source = new MemoryStream(plaintext, writable: false);
                using var stream = new SecretFileEncryptingStream(source, length, FileKey);
                byte[] actual = ReadAll(stream, chunk);
                stream.Complete();
                Require(actual.SequenceEqual(expected),
                    $"Encrypted stream differs for {length} bytes read in {chunk}-byte chunks.");
                Require(stream.Length == expected.Length, "Encrypted stream length mismatch.");
                Require(stream.Read(new byte[1], 0, 1) == 0, "Encrypted stream did not report its end.");
            }
        }
    }

    private static void CheckPaddedEncryption()
    {
        foreach (int length in new[] { 1, 15, 17, 31, 4097 })
        {
            byte[] plaintext = Pattern(length);
            int full = length & ~15;
            byte[] expectedPrefix = SecretFileCryptor.Encrypt(FileKey, plaintext.AsSpan(0, full));
            using var source = new MemoryStream(plaintext, writable: false);
            using var stream = new SecretFileEncryptingStream(source, length, FileKey);
            byte[] ciphertext = ReadAll(stream, 7);
            stream.Complete();
            Require(ciphertext.Length == SecretFileFormat.EncryptedLength(length),
                $"Padded ciphertext length mismatch for {length}.");
            Require(ciphertext.AsSpan(0, full).SequenceEqual(expectedPrefix),
                $"Padded ciphertext prefix differs for {length}.");
            Require(SecretFileCryptor.Decrypt(FileKey, ciphertext, length).SequenceEqual(plaintext),
                $"Padded ciphertext roundtrip differs for {length}.");
        }
        using (var shortSource = new MemoryStream(new byte[10], writable: false))
        using (var shortStream = new SecretFileEncryptingStream(shortSource, 32, FileKey))
            Throws<InvalidDataException>(() => ReadAll(shortStream, 7), "Short content stream was accepted.");
        using (var longSource = new MemoryStream(new byte[64], writable: false))
        using (var longStream = new SecretFileEncryptingStream(longSource, 32, FileKey))
        {
            byte[] truncated = ReadAll(longStream, 7);
            longStream.Complete();
            Require(truncated.Length == 32, "The declared content length was not enforced.");
        }
    }

    private static void CheckStreamingDecryption()
    {
        foreach (int length in new[] { 1, 15, 17, 31, 4096, 4097, 65537 })
        {
            byte[] plaintext = Pattern(length);
            byte[] ciphertext = SecretFileCryptor.Encrypt(FileKey, plaintext);
            foreach (int chunk in new[] { 1, 3, 16, 17, 4096 })
            {
                using var destination = new MemoryStream();
                using var stream = new SecretFileDecryptingStream(destination, ciphertext.Length, length, FileKey);
                for (int offset = 0; offset < ciphertext.Length; offset += chunk)
                {
                    int count = Math.Min(chunk, ciphertext.Length - offset);
                    stream.WriteAsync(ciphertext.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
                }
                long written = stream.Complete();
                Require(written == length, $"Decrypted byte count mismatch for {length} in {chunk}-byte chunks.");
                Require(destination.ToArray().SequenceEqual(plaintext),
                    $"Decrypted bytes differ for {length} in {chunk}-byte chunks.");
                Require(destination.Length == length, "Padding was written to the destination.");
            }
        }
    }

    private static void CheckDecryptingStreamRejections()
    {
        byte[] plaintext = Pattern(17);
        byte[] ciphertext = SecretFileCryptor.Encrypt(FileKey, plaintext);
        using (var destination = new MemoryStream())
        using (var stream = new SecretFileDecryptingStream(destination, ciphertext.Length, plaintext.Length, FileKey))
        {
            byte[] tooLong = [.. ciphertext, 0];
            Throws<InvalidDataException>(() => stream.Write(tooLong, 0, tooLong.Length),
                "Extra ciphertext bytes were accepted.");
        }
        using (var destination = new MemoryStream())
        using (var stream = new SecretFileDecryptingStream(destination, ciphertext.Length, plaintext.Length, FileKey))
        {
            stream.Write(ciphertext.AsSpan(0, ciphertext.Length - 16).ToArray(), 0, ciphertext.Length - 16);
            Throws<InvalidDataException>(() => stream.Complete(), "Truncated ciphertext was accepted.");
        }
        using (var destination = new MemoryStream())
        {
            Throws<ArgumentOutOfRangeException>(
                () => new SecretFileDecryptingStream(destination, 32, 16, FileKey),
                "A full padded block beyond the plaintext length was accepted.");
        }
    }

    private static void CheckUploadHandles()
    {
        var small = new MediaUploadResult(new InputFile { Id = 5, Parts = 2, Name = "secret", Md5Checksum = "abc" },
            5, 524288, 2, big: false, totalBytes: 100);
        InputEncryptedFileBase smallHandle = SecretFileFormat.CreateUploadHandle(small, 42);
        Require(smallHandle is InputEncryptedFileUploaded uploaded &&
                uploaded.Id == 5 && uploaded.Parts == 2 && uploaded.KeyFingerprint == 42 &&
                uploaded.Md5Checksum == "abc",
            "Small encrypted upload handle mismatch.");
        var big = new MediaUploadResult(new InputFileBig { Id = 6, Parts = 21, Name = "secret" }, 6, 524288, 21,
            big: true, totalBytes: 11L * 1024 * 1024);
        InputEncryptedFileBase bigHandle = SecretFileFormat.CreateUploadHandle(big, 43);
        Require(bigHandle is InputEncryptedFileBigUploaded bigUploaded &&
                bigUploaded.Id == 6 && bigUploaded.Parts == 21 && bigUploaded.KeyFingerprint == 43,
            "Big encrypted upload handle mismatch.");
    }

    private static void CheckMetadataValidation()
    {
        const long plaintextLength = 17;
        long encryptedLength = SecretFileFormat.EncryptedLength(plaintextLength);
        int fingerprint = FileKey.Fingerprint;
        var file = new SecretChatFileInfo(7, 8, encryptedLength, 2, fingerprint);
        Require(SecretFileFormat.ValidateEncryptedFile(file, FileKey, plaintextLength) == encryptedLength,
            "Valid encrypted file metadata was rejected.");
        Throws<InvalidDataException>(
            () => SecretFileFormat.ValidateEncryptedFile(file with { KeyFingerprint = fingerprint ^ 1 }, FileKey,
                plaintextLength),
            "Wrong key fingerprint was accepted.");
        Throws<InvalidDataException>(
            () => SecretFileFormat.ValidateEncryptedFile(file with { Size = encryptedLength + 16 }, FileKey,
                plaintextLength),
            "Wrong encrypted size was accepted.");
        Throws<InvalidDataException>(
            () => SecretFileFormat.ValidateEncryptedFile(file with { DcId = 0 }, FileKey, plaintextLength),
            "Missing file DC was accepted.");
        Throws<InvalidDataException>(
            () => SecretFileFormat.ValidateEncryptedFile(file with { Id = 0 }, FileKey, plaintextLength),
            "Missing file ID was accepted.");

        var registered = new EncryptedFile
        {
            Id = 7,
            AccessHash = 8,
            Size = encryptedLength,
            DcId = 2,
            KeyFingerprint = fingerprint,
        };
        Require(SecretFileFormat.CreateFileInfo(registered, encryptedLength, fingerprint) == file,
            "Registered encrypted file projection mismatch.");
        Throws<InvalidDataException>(
            () => SecretFileFormat.CreateFileInfo(
                new EncryptedFile
                {
                    Id = 7,
                    AccessHash = 8,
                    Size = encryptedLength + 16,
                    DcId = 2,
                    KeyFingerprint = fingerprint,
                }, encryptedLength, fingerprint),
            "Registered encrypted file with a wrong size was accepted.");
    }

    private static byte[] Pattern(int length)
    {
        byte[] result = new byte[length];
        for (int index = 0; index < length; index++)
            result[index] = (byte)(index * 37 + 11);
        return result;
    }

    private static byte[] ReadAll(Stream stream, int chunk)
    {
        using var result = new MemoryStream();
        byte[] buffer = new byte[chunk];
        int read;
        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
            result.Write(buffer, 0, read);
        return result.ToArray();
    }

    private static void Throws<TException>(Action action, string message)
        where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException)
        {
            return;
        }
        throw new Exception(message);
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }
}
