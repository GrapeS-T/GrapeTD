using System.Buffers.Binary;
using System.Security.Cryptography;

namespace GrapeTD.Client;

/// <summary>AES-256-CTR keystream for encrypted CDN file parts.</summary>
/// <remarks>
/// Telegram derives the counter for a part by replacing the last four bytes of the 16-byte
/// <c>encryption_iv</c> with the absolute block index <c>offset / 16</c> in big-endian order and then
/// incrementing the whole 128-bit counter once per block. Because the counter is absolute, a part can
/// be decrypted independently and retried at the same offset without touching earlier state.
/// </remarks>
internal sealed class AesCtrTransform : IDisposable
{
    private const int BlockSize = 16;
    private const int BatchBlocks = 64;

    private readonly Aes _aes;
    private readonly byte[] _iv;

    internal AesCtrTransform(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        if (key.Length != 32)
            throw new ArgumentException("The CDN encryption key must be 32 bytes.", nameof(key));
        if (iv.Length != 16)
            throw new ArgumentException("The CDN encryption IV must be 16 bytes.", nameof(iv));
        _iv = iv.ToArray();
        _aes = Aes.Create();
        _aes.Key = key.ToArray();
    }

    internal void Transform(long offset, ReadOnlySpan<byte> source, Span<byte> destination)
    {
        if (source.Length != destination.Length)
            throw new ArgumentException("Source and destination must have the same length.", nameof(destination));
        if (source.Length == 0)
            return;
        ArgumentOutOfRangeException.ThrowIfNegative(offset);

        Span<byte> counter = stackalloc byte[BlockSize];
        _iv.CopyTo(counter);
        BinaryPrimitives.WriteUInt32BigEndian(counter[12..], unchecked((uint)(offset / BlockSize)));

        Span<byte> keystream = stackalloc byte[BatchBlocks * BlockSize];
        Span<byte> encrypted = stackalloc byte[BatchBlocks * BlockSize];
        int position = 0;
        int skip = (int)(offset % BlockSize);
        if (skip != 0)
        {
            EncryptBlock(counter, keystream);
            int count = Math.Min(BlockSize - skip, source.Length);
            Xor(source[..count], keystream.Slice(skip, count), destination[..count]);
            position = count;
            Increment(counter);
        }
        while (position < source.Length)
        {
            int blocks = Math.Min(BatchBlocks, (source.Length - position + BlockSize - 1) / BlockSize);
            Span<byte> counters = keystream[..(blocks * BlockSize)];
            for (int block = 0; block < blocks; block++)
            {
                counter.CopyTo(counters[(block * BlockSize)..]);
                Increment(counter);
            }
            Span<byte> stream = encrypted[..counters.Length];
            _aes.EncryptEcb(counters, stream, PaddingMode.None);
            int count = Math.Min(stream.Length, source.Length - position);
            Xor(source.Slice(position, count), stream[..count], destination.Slice(position, count));
            position += count;
        }
    }

    private void EncryptBlock(ReadOnlySpan<byte> counter, Span<byte> destination)
    {
        Span<byte> block = stackalloc byte[BlockSize];
        counter[..BlockSize].CopyTo(block);
        _aes.EncryptEcb(block, destination[..BlockSize], PaddingMode.None);
    }

    private static void Increment(Span<byte> counter)
    {
        for (int index = BlockSize - 1; index >= 0; index--)
        {
            if (++counter[index] != 0)
                return;
        }
    }

    private static void Xor(ReadOnlySpan<byte> source, ReadOnlySpan<byte> keystream, Span<byte> destination)
    {
        for (int index = 0; index < source.Length; index++)
            destination[index] = (byte)(source[index] ^ keystream[index]);
    }

    public void Dispose() => _aes.Dispose();
}
