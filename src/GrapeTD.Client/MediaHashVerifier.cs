using System.Security.Cryptography;
using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

/// <summary>Received plaintext parts kept in file order until they are verified and written.</summary>
internal sealed class MediaDownloadWindow : IDisposable
{
    private sealed class Segment(long offset, byte[] buffer)
    {
        internal long Offset { get; } = offset;
        internal byte[] Buffer { get; } = buffer;
        internal int Length => Buffer.Length;
        internal long End => Offset + Length;
    }

    private readonly List<Segment> _segments = [];
    private long _next;
    private bool _started;

    internal long Start => _segments.Count == 0 ? _next : _segments[0].Offset;

    internal long End => _next;

    internal bool IsEmpty => _segments.Count == 0;

    internal void Append(long offset, byte[] buffer)
    {
        if (buffer.Length == 0)
            throw new InvalidDataException("An empty part cannot be appended to the download window.");
        if (!_started)
        {
            _started = true;
            _next = offset;
        }
        else if (offset != _next)
        {
            throw new InvalidDataException($"Download part at offset {offset} is not contiguous with the window end {_next}.");
        }
        _segments.Add(new Segment(offset, buffer));
        _next = offset + buffer.Length;
    }

    internal bool Contains(long offset, long length)
    {
        if (length <= 0)
            return false;
        long start = Start;
        return offset >= start && offset + length <= _next;
    }

    internal void HashInto(long offset, long length, IncrementalHash hash)
    {
        long end = offset + length;
        foreach (Segment segment in _segments)
        {
            if (segment.End <= offset)
                continue;
            if (segment.Offset >= end)
                break;
            long from = Math.Max(offset, segment.Offset);
            long to = Math.Min(end, segment.End);
            hash.AppendData(segment.Buffer.AsSpan((int)(from - segment.Offset), (int)(to - from)));
        }
    }

    internal async ValueTask WriteToAsync(Stream destination, long from, long to, CancellationToken cancellationToken)
    {
        foreach (Segment segment in _segments)
        {
            if (segment.End <= from)
                continue;
            if (segment.Offset >= to)
                break;
            long start = Math.Max(from, segment.Offset);
            long end = Math.Min(to, segment.End);
            await destination.WriteAsync(segment.Buffer.AsMemory((int)(start - segment.Offset), (int)(end - start)),
                cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Releases parts that end at or before <paramref name="offset"/>; a part that straddles it stays.</summary>
    internal void DiscardBefore(long offset)
    {
        int remove = 0;
        while (remove < _segments.Count && _segments[remove].End <= offset)
            remove++;
        if (remove != 0)
            _segments.RemoveRange(0, remove);
    }

    public void Dispose() => _segments.Clear();
}

/// <summary>Verifies SHA-256 hash ranges before any plaintext becomes visible to the caller.</summary>
/// <remarks>
/// Ranges are keyed by their absolute start. Verification advances only across contiguous ranges
/// whose bytes are fully present, so a range that straddles two downloads is hashed as one unit.
/// The final range may extend past the file end; it is clamped once the total length is known.
/// </remarks>
internal sealed class MediaHashRegistry
{
    private readonly SortedDictionary<long, (int Limit, byte[] Hash)> _ranges = [];
    private readonly object _sync = new();

    internal MediaHashRegistry(bool enabled) => Enabled = enabled;

    internal bool Enabled { get; }

    internal long VerifiedEnd { get; private set; }

    internal int Count
    {
        get
        {
            lock (_sync)
                return _ranges.Count;
        }
    }

    internal void SetBaseline(long offset)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        lock (_sync)
        {
            VerifiedEnd = offset;
            DropVerified();
        }
    }

    internal void Add(IReadOnlyList<FileHash> hashes)
    {
        if (!Enabled)
            return;
        lock (_sync)
            AddCore(hashes);
    }

    private void AddCore(IReadOnlyList<FileHash> hashes)
    {
        foreach (FileHash fileHash in hashes)
        {
            if (fileHash.Offset < 0 || fileHash.Limit <= 0)
                throw new InvalidDataException("Telegram returned a hash range with an invalid offset or limit.");
            if (fileHash.Hash.Length != 32)
                throw new InvalidDataException("Telegram returned a hash range with an unexpected digest length.");
            long end = checked(fileHash.Offset + fileHash.Limit);
            if (end <= VerifiedEnd)
                continue;
            if (_ranges.TryGetValue(fileHash.Offset, out (int Limit, byte[] Hash) existing))
            {
                if (!CryptographicOperations.FixedTimeEquals(existing.Hash, fileHash.Hash))
                    throw new MediaIntegrityException(fileHash.Offset,
                        "Telegram supplied two different hashes for the same file range.");
                continue;
            }
            _ranges.Add(fileHash.Offset, (fileHash.Limit, fileHash.Hash));
        }
    }

    internal bool HasRangeAt(long offset)
    {
        lock (_sync)
            return _ranges.ContainsKey(offset);
    }

    /// <summary>Returns the start of the range containing <paramref name="offset"/>, if any.</summary>
    internal long? CoveringStart(long offset)
    {
        lock (_sync)
        {
            foreach ((long start, (int limit, _)) in _ranges)
            {
                if (start > offset)
                    break;
                if (offset < start + limit)
                    return start;
            }
            return null;
        }
    }

    /// <summary>Verifies every complete contiguous range and returns the newly verified end.</summary>
    internal long Advance(MediaDownloadWindow window, long totalLength)
    {
        if (!Enabled)
            return Math.Min(window.End, totalLength >= 0 ? totalLength : long.MaxValue);
        lock (_sync)
            return AdvanceCore(window, totalLength);
    }

    private long AdvanceCore(MediaDownloadWindow window, long totalLength)
    {
        DropVerified();
        Span<byte> actual = stackalloc byte[32];
        while (true)
        {
            if (!_ranges.TryGetValue(VerifiedEnd, out (int Limit, byte[] Hash) range))
                return VerifiedEnd;
            long end = VerifiedEnd + range.Limit;
            if (totalLength >= 0 && end > totalLength)
                end = totalLength;
            if (end <= VerifiedEnd)
            {
                _ranges.Remove(VerifiedEnd);
                continue;
            }
            if (!window.Contains(VerifiedEnd, end - VerifiedEnd))
                return VerifiedEnd;
            using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            window.HashInto(VerifiedEnd, end - VerifiedEnd, hash);
            hash.GetHashAndReset(actual);
            if (!CryptographicOperations.FixedTimeEquals(actual, range.Hash))
                throw new MediaIntegrityException(VerifiedEnd, "The downloaded file range does not match its Telegram hash.");
            _ranges.Remove(VerifiedEnd);
            VerifiedEnd = end;
            if (totalLength >= 0 && VerifiedEnd >= totalLength)
                return VerifiedEnd;
        }
    }

    private void DropVerified()
    {
        while (_ranges.Count != 0)
        {
            long first = 0;
            foreach (long key in _ranges.Keys)
            {
                first = key;
                break;
            }
            if (first >= VerifiedEnd)
                return;
            _ranges.Remove(first);
        }
    }
}
