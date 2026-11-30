using System.Buffers;

namespace GrapeTD.Transport;

/// <summary>
/// A received TCP Intermediate frame body backed by a pooled array.
/// Dispose to return the array and release the link's receive budget. Disposal is
/// idempotent; reading <see cref="Memory"/> after disposal throws <see cref="ObjectDisposedException"/>.
/// </summary>
public sealed class FrameLease : IDisposable
{
    private readonly int _length;
    private readonly int _reservation;
    private readonly ArrayPool<byte> _pool;
    private readonly ByteQuota _quota;
    private byte[]? _buffer;

    internal FrameLease(ByteQuota quota, ArrayPool<byte> pool, byte[] buffer, int length, int reservation)
    {
        _quota = quota;
        _pool = pool;
        _buffer = buffer;
        _length = length;
        _reservation = reservation;
    }

    /// <summary>
    /// The frame body. The memory is valid only until this lease is disposed; callers that need the
    /// bytes past that point must copy them.
    /// </summary>
    public ReadOnlyMemory<byte> Memory
    {
        get
        {
            byte[]? buffer = Volatile.Read(ref _buffer);
            ObjectDisposedException.ThrowIf(buffer is null, this);
            return new ReadOnlyMemory<byte>(buffer, 0, _length);
        }
    }

    public void Dispose()
    {
        byte[]? buffer = Interlocked.Exchange(ref _buffer, null);
        if (buffer is null)
        {
            return;
        }

        // Return the array before releasing the budget, so a waiting reader can never rent the same
        // buffer through the pool while this lease still owns it.
        _pool.Return(buffer);
        _quota.Release(_reservation);
    }
}
