using System.Numerics;

namespace GrapeTD.Transport;

/// <summary>
/// Maps a frame length to the capacity reserved before renting from <c>ArrayPool&lt;byte&gt;.Shared</c>.
/// The shared pool buckets every request up to 1 GiB at the next power of two, starting at 16 bytes,
/// and a rented array is never larger than its bucket. Larger requests are allocated at their exact
/// length. Reserving the bucket, not the body length, bounds the memory actually held in flight; the
/// rented array is compared against the reservation after <c>Rent</c>.
/// </summary>
internal static class FrameSizeClass
{
    private const int MinimumCapacity = 16;
    private const int LargestBucketedCapacity = 1 << 30;

    internal static int Capacity(int length)
    {
        if (length <= MinimumCapacity)
        {
            return MinimumCapacity;
        }

        if (length > LargestBucketedCapacity)
        {
            return length;
        }

        return (int)BitOperations.RoundUpToPowerOf2((uint)length);
    }
}
