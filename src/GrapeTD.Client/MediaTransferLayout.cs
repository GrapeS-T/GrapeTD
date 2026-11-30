namespace GrapeTD.Client;

/// <summary>Chunk, part and resume boundaries accepted by <c>upload.*</c>.</summary>
/// <remarks>
/// Telegram requires an upload <c>part_size</c> that is a multiple of 1024 and divides 512 KiB.
/// A download <c>offset</c> and <c>limit</c> must be multiples of 4096, the limit must divide
/// 1 MiB, and a single request may not cross a 1 MiB window. The final request of a file still
/// asks for a full chunk; the server answers with fewer bytes.
/// </remarks>
internal static class MediaTransferLayout
{
    internal const int MinimumPartSize = 1024;
    internal const int DefaultUploadPartSize = 512 * 1024;
    internal const int MaximumPartSize = 512 * 1024;
    internal const long BigUploadThreshold = 10L * 1024 * 1024;
    internal const int Alignment = 4096;
    internal const int DownloadWindow = 1024 * 1024;
    internal const int MinimumDownloadChunkSize = Alignment;
    internal const int DefaultDownloadChunkSize = DownloadWindow;
    internal const int DefaultMaximumParts = 4000;

    internal static bool IsValidUploadPartSize(int size) =>
        size is >= MinimumPartSize and <= MaximumPartSize &&
        size % MinimumPartSize == 0 &&
        MaximumPartSize % size == 0;

    internal static int NormalizeUploadPartSize(int requested) =>
        IsValidUploadPartSize(requested)
            ? requested
            : throw new ArgumentOutOfRangeException(nameof(requested), requested,
                "Upload part size must be a multiple of 1024 that divides 512 KiB.");

    internal static int UploadPartCount(long length, int partSize)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        int count = checked((int)((length + partSize - 1) / partSize));
        return count;
    }

    internal static bool IsValidDownloadChunkSize(int size) =>
        size is >= MinimumDownloadChunkSize and <= DownloadWindow &&
        size % Alignment == 0 &&
        DownloadWindow % size == 0;

    internal static int NormalizeDownloadChunkSize(int requested) =>
        IsValidDownloadChunkSize(requested)
            ? requested
            : throw new ArgumentOutOfRangeException(nameof(requested), requested,
                "Download chunk size must be a multiple of 4096 that divides 1 MiB.");

    internal static void ValidateDownloadRange(long offset, int limit)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        if (!IsValidDownloadChunkSize(limit))
            throw new ArgumentOutOfRangeException(nameof(limit), limit, "Download limit is not a legal chunk size.");
        if (offset % Alignment != 0)
            throw new ArgumentOutOfRangeException(nameof(offset), offset, "Download offset must be a multiple of 4096.");
        if (offset / DownloadWindow != (offset + limit - 1) / DownloadWindow)
            throw new ArgumentOutOfRangeException(nameof(offset), offset, "A download request must stay inside one 1 MiB window.");
    }

    internal static long AlignDown(long value, int alignment) => value / alignment * alignment;

    internal static long AlignDown(long value, long alignment) => value / alignment * alignment;

    internal static void ValidateUploadCheckpoint(MediaUploadCheckpoint checkpoint, long length, int partSize, int partCount, bool big)
    {
        if (checkpoint.FileId == 0)
            throw new ArgumentException("The upload checkpoint has no file ID.", nameof(checkpoint));
        if (checkpoint.PartSize != partSize)
            throw new ArgumentException("The upload checkpoint uses a different part size.", nameof(checkpoint));
        if (checkpoint.PartCount != partCount)
            throw new ArgumentException("The upload checkpoint does not match the file length.", nameof(checkpoint));
        if (checkpoint.Big != big)
            throw new ArgumentException("The upload checkpoint does not match the file size class.", nameof(checkpoint));
        if (checkpoint.NextPart < 0 || checkpoint.NextPart > partCount)
            throw new ArgumentException("The upload checkpoint has an invalid next part index.", nameof(checkpoint));
        if (checkpoint.TotalBytes is { } total && total != length)
            throw new ArgumentException("The upload checkpoint does not match the file length.", nameof(checkpoint));
    }
}
