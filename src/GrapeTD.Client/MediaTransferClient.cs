using System.Buffers.Binary;
using System.Security.Cryptography;
using GrapeTD.Api.Schema;
using GrapeTD.MtProto;

#pragma warning disable CA5350, CA5351 // MD5 is mandated by upload.saveFilePart's md5_checksum field; it is not an integrity check here.

namespace GrapeTD.Client;

public enum MediaTransferPhase
{
    Upload,
    Download,
}

/// <summary>One progress observation. <see cref="Total"/> is null while a streamed upload has no known length.</summary>
public readonly record struct MediaTransferProgress(
    MediaTransferPhase Phase,
    long Transferred,
    long? Total,
    int CompletedSteps,
    int TotalSteps);

/// <summary>Limits and policy for one media transfer.</summary>
public sealed class MediaTransferOptions
{
    public static MediaTransferOptions Default { get; } = new();

    /// <summary>Upload part size. Must be a multiple of 1024 that divides 512 KiB.</summary>
    public int UploadPartSize { get; init; } = MediaTransferLayout.DefaultUploadPartSize;

    /// <summary>Download chunk size. Must be a multiple of 4096 that divides 1 MiB.</summary>
    public int DownloadChunkSize { get; init; } = MediaTransferLayout.DefaultDownloadChunkSize;

    /// <summary>Maximum number of parts or chunks in flight; bounds memory to this many buffers.</summary>
    public int MaxInFlight { get; init; } = 4;

    /// <summary>Upload part limit imposed by the server configuration.</summary>
    public int MaxParts { get; init; } = MediaTransferLayout.DefaultMaximumParts;

    /// <summary>Retries for idempotent media RPCs whose outcome is unknown or whose reference expired.</summary>
    public int MaxRetries { get; init; } = 3;

    /// <summary>Verify ordinary downloads with <c>upload.getFileHashes</c>; CDN parts are always verified.</summary>
    public bool VerifyHashes { get; init; }

    /// <summary>Timeout of each media RPC; the whole transfer is bounded by the cancellation token.</summary>
    public TimeSpan? Timeout { get; init; }

    /// <summary>Called after each confirmed part or delivered range; upload callbacks may run concurrently.</summary>
    public Action<MediaTransferProgress>? Progress { get; init; }

    internal void Validate()
    {
        _ = MediaTransferLayout.NormalizeUploadPartSize(UploadPartSize);
        _ = MediaTransferLayout.NormalizeDownloadChunkSize(DownloadChunkSize);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxInFlight, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxInFlight, 16);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxParts, 1);
        ArgumentOutOfRangeException.ThrowIfNegative(MaxRetries);
        if (Timeout is { } timeout && timeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(Timeout), "The media RPC timeout must be positive.");
    }
}

/// <summary>Resume state of a known-length upload: every part below <see cref="NextPart"/> is on the server.</summary>
public readonly record struct MediaUploadCheckpoint(
    long FileId,
    int PartSize,
    int PartCount,
    bool Big,
    int NextPart,
    long? TotalBytes);

/// <summary>Resume state of a download: bytes below <see cref="VerifiedOffset"/> were delivered and verified.</summary>
public readonly record struct MediaDownloadCheckpoint(long VerifiedOffset, long? TotalBytes);

public sealed class MediaUploadResult
{
    internal MediaUploadResult(InputFileBase file, long fileId, int partSize, int partCount, bool big, long totalBytes)
    {
        File = file;
        FileId = fileId;
        PartSize = partSize;
        PartCount = partCount;
        Big = big;
        TotalBytes = totalBytes;
        Checkpoint = new MediaUploadCheckpoint(fileId, partSize, partCount, big, partCount, totalBytes);
    }

    public InputFileBase File { get; }

    public long FileId { get; }

    public int PartSize { get; }

    public int PartCount { get; }

    public bool Big { get; }

    public long TotalBytes { get; }

    /// <summary>A completed checkpoint; change <see cref="MediaUploadCheckpoint.NextPart"/> to resend one part.</summary>
    public MediaUploadCheckpoint Checkpoint { get; }
}

public sealed class MediaDownloadResult
{
    internal MediaDownloadResult(long bytesWritten, MediaDownloadCheckpoint checkpoint)
    {
        BytesWritten = bytesWritten;
        Checkpoint = checkpoint;
    }

    public long BytesWritten { get; }

    public MediaDownloadCheckpoint Checkpoint { get; }
}

/// <summary>A downloaded file range does not match the SHA-256 hash supplied by Telegram.</summary>
public sealed class MediaIntegrityException(long offset, string message) : Exception(message)
{
    public long Offset { get; } = offset;
}

/// <summary>The file reference cannot be refreshed, or a refresh returned another file.</summary>
public sealed class MediaFileReferenceException(string message, Exception? innerException = null)
    : Exception(message, innerException);

/// <summary>
/// Telegram redirected the file to CDN after the download had started. Restart the download from
/// <see cref="MediaDownloadCheckpoint"/>; the restarted transfer probes for the redirect before exposing bytes.
/// </summary>
public sealed class MediaCdnRedirectException(string message, MediaDownloadCheckpoint checkpoint) : Exception(message)
{
    public MediaDownloadCheckpoint Checkpoint { get; } = checkpoint;
}

public sealed class MediaDownloadCanceledException(
    MediaDownloadCheckpoint checkpoint,
    Exception? innerException,
    CancellationToken cancellationToken)
    : OperationCanceledException("The download was canceled; resume from the checkpoint.", innerException, cancellationToken)
{
    public MediaDownloadCheckpoint Checkpoint { get; } = checkpoint;
}

public sealed class MediaUploadCanceledException(
    MediaUploadCheckpoint checkpoint,
    Exception? innerException,
    CancellationToken cancellationToken)
    : OperationCanceledException("The upload was canceled; resume from the checkpoint.", innerException, cancellationToken)
{
    public MediaUploadCheckpoint Checkpoint { get; } = checkpoint;
}

/// <summary>A typed file location plus the callback that refreshes its <c>file_reference</c>.</summary>
public sealed class MediaFileReference
{
    private readonly Func<CancellationToken, ValueTask<MediaFileReference>>? _refresh;

    public MediaFileReference(InputFileLocationBase location, int? fileDcId = null, long? totalSize = null)
        : this(location, fileDcId, totalSize, null, null)
    {
    }

    private MediaFileReference(
        InputFileLocationBase location,
        int? fileDcId,
        long? totalSize,
        Func<CancellationToken, ValueTask<MediaFileReference>>? refresh,
        object? origin)
    {
        ArgumentNullException.ThrowIfNull(location);
        if (fileDcId is { } dc && dc <= 0)
            throw new ArgumentOutOfRangeException(nameof(fileDcId), dc, "The file DC must be positive.");
        if (totalSize is { } size && size < 0)
            throw new ArgumentOutOfRangeException(nameof(totalSize), size, "The file length cannot be negative.");
        Location = location;
        FileDcId = fileDcId;
        TotalSize = totalSize;
        _refresh = refresh;
        Origin = origin;
    }

    public InputFileLocationBase Location { get; }

    /// <summary>The DC that stores the file, when the owning DTO exposes it.</summary>
    public int? FileDcId { get; }

    /// <summary>Plaintext length of the file or thumbnail when known.</summary>
    public long? TotalSize { get; }

    /// <summary>The original reference; a refresh callback is bound to this object.</summary>
    public object? Origin { get; }

    public bool CanRefresh => _refresh is not null;

    internal Func<CancellationToken, ValueTask<MediaFileReference>>? RefreshCallback => _refresh;

    /// <summary>Binds a refresh callback to this reference. The callback must re-resolve the same origin file.</summary>
    public MediaFileReference WithRefresh(
        Func<CancellationToken, ValueTask<MediaFileReference>> refresh,
        object? origin = null)
    {
        ArgumentNullException.ThrowIfNull(refresh);
        return new MediaFileReference(Location, FileDcId, TotalSize, refresh, origin ?? Origin ?? this);
    }

    internal ValueTask<MediaFileReference> RefreshAsync(CancellationToken cancellationToken)
    {
        if (_refresh is null)
            throw new MediaFileReferenceException(
                "The file reference expired and the download was created without a refresh callback.");
        return _refresh(cancellationToken);
    }

    public static MediaFileReference ForDocument(DocumentBase document, string? thumbnailSize = null)
    {
        ArgumentNullException.ThrowIfNull(document);
        if (document is not Document file)
            throw new ArgumentException("The document has no downloadable file.", nameof(document));
        string thumb = thumbnailSize ?? "";
        long? total = thumb.Length == 0
            ? file.Size
            : FindThumbnailSize(file, thumb)
              ?? throw new ArgumentException($"The document has no thumbnail '{thumb}'.", nameof(thumbnailSize));
        var location = new InputDocumentFileLocation
        {
            Id = file.Id,
            AccessHash = file.AccessHash,
            FileReference = file.FileReference,
            ThumbSize = thumb,
        };
        return new MediaFileReference(location, file.DcId, total);
    }

    public static MediaFileReference ForPhoto(PhotoBase photo, string? sizeType = null)
    {
        ArgumentNullException.ThrowIfNull(photo);
        if (photo is not Photo image)
            throw new ArgumentException("The photo has no downloadable file.", nameof(photo));
        (string thumb, long? total) = SelectPhotoSize(image, sizeType);
        var location = new InputPhotoFileLocation
        {
            Id = image.Id,
            AccessHash = image.AccessHash,
            FileReference = image.FileReference,
            ThumbSize = thumb,
        };
        return new MediaFileReference(location, image.DcId, total);
    }

    public static MediaFileReference ForPeerPhoto(
        InputPeerBase peer,
        long photoId,
        bool big = false,
        int? fileDcId = null,
        long? totalSize = null)
    {
        ArgumentNullException.ThrowIfNull(peer);
        if (photoId == 0)
            throw new ArgumentOutOfRangeException(nameof(photoId));
        var location = new InputPeerPhotoFileLocation { Peer = peer, PhotoId = photoId, Big = big };
        return new MediaFileReference(location, fileDcId, totalSize);
    }

    internal static void EnsureSameFile(MediaFileReference original, MediaFileReference refreshed)
    {
        if (!SameIdentity(original.Location, refreshed.Location))
            throw new MediaFileReferenceException(
                "The refresh callback returned a location for a different file than the original reference.");
    }

    private static (string ThumbSize, long? TotalSize) SelectPhotoSize(Photo photo, string? sizeType)
    {
        if (string.IsNullOrEmpty(sizeType))
        {
            string? largestType = null;
            long? largest = null;
            foreach (PhotoSizeBase size in photo.Sizes)
            {
                long? length = PhotoSizeLength(size);
                string? type = PhotoSizeType(size);
                if (type is not null && length is { } value && (largest is null || value > largest))
                {
                    largest = value;
                    largestType = type;
                }
            }
            if (largestType is null)
                throw new ArgumentException("The photo has no server-side size.", nameof(photo));
            return (largestType, largest);
        }
        foreach (PhotoSizeBase size in photo.Sizes)
        {
            if (string.Equals(PhotoSizeType(size), sizeType, StringComparison.Ordinal))
                return (sizeType, PhotoSizeLength(size));
        }
        throw new ArgumentException($"The photo has no server-side size '{sizeType}'.", nameof(sizeType));
    }

    private static long? FindThumbnailSize(Document document, string thumb)
    {
        foreach (PhotoSizeBase size in document.Thumbs ?? [])
        {
            if (string.Equals(PhotoSizeType(size), thumb, StringComparison.Ordinal))
                return PhotoSizeLength(size);
        }
        foreach (VideoSizeBase size in document.VideoThumbs ?? [])
        {
            if (size is VideoSize video && string.Equals(video.Type, thumb, StringComparison.Ordinal))
                return video.Size;
        }
        return null;
    }

    private static string? PhotoSizeType(PhotoSizeBase size) => size switch
    {
        PhotoSize fixedSize => fixedSize.Type,
        PhotoSizeProgressive progressive => progressive.Type,
        _ => null,
    };

    private static long? PhotoSizeLength(PhotoSizeBase size) => size switch
    {
        PhotoSize fixedSize => fixedSize.Size,
        PhotoSizeProgressive progressive => progressive.Sizes.Length == 0 ? null : progressive.Sizes[^1],
        _ => null,
    };

    private static bool SameIdentity(InputFileLocationBase left, InputFileLocationBase right) => (left, right) switch
    {
        (InputDocumentFileLocation a, InputDocumentFileLocation b) =>
            a.Id == b.Id && a.AccessHash == b.AccessHash && string.Equals(a.ThumbSize, b.ThumbSize, StringComparison.Ordinal),
        (InputPhotoFileLocation a, InputPhotoFileLocation b) =>
            a.Id == b.Id && a.AccessHash == b.AccessHash && string.Equals(a.ThumbSize, b.ThumbSize, StringComparison.Ordinal),
        (InputFileLocation a, InputFileLocation b) =>
            a.VolumeId == b.VolumeId && a.LocalId == b.LocalId && a.Secret == b.Secret,
        (InputPeerPhotoFileLocation a, InputPeerPhotoFileLocation b) =>
            a.PhotoId == b.PhotoId && a.Big == b.Big && SamePeer(a.Peer, b.Peer),
        (InputPhotoLegacyFileLocation a, InputPhotoLegacyFileLocation b) =>
            a.Id == b.Id && a.VolumeId == b.VolumeId && a.LocalId == b.LocalId && a.Secret == b.Secret,
        _ => false,
    };

    private static bool SamePeer(InputPeerBase left, InputPeerBase right) => (left, right) switch
    {
        (InputPeerEmpty, InputPeerEmpty) => true,
        (InputPeerSelf, InputPeerSelf) => true,
        (InputPeerUser a, InputPeerUser b) => a.UserId == b.UserId && a.AccessHash == b.AccessHash,
        (InputPeerChat a, InputPeerChat b) => a.ChatId == b.ChatId,
        (InputPeerChannel a, InputPeerChannel b) => a.ChannelId == b.ChannelId && a.AccessHash == b.AccessHash,
        (InputPeerUserFromMessage a, InputPeerUserFromMessage b) =>
            a.UserId == b.UserId && a.MsgId == b.MsgId && SamePeer(a.Peer, b.Peer),
        (InputPeerChannelFromMessage a, InputPeerChannelFromMessage b) =>
            a.ChannelId == b.ChannelId && a.MsgId == b.MsgId && SamePeer(a.Peer, b.Peer),
        _ => false,
    };
}

/// <summary>Streaming upload, verified download and CDN handling for one account.</summary>
public sealed class MediaTransferClient
{
    private readonly RawAccountClient _raw;

    public MediaTransferClient(RawAccountClient raw)
    {
        ArgumentNullException.ThrowIfNull(raw);
        _raw = raw;
    }

    /// <summary>Uploads a stream of known length. Small files carry an MD5 checksum; large files use <c>upload.saveBigFilePart</c>.</summary>
    public Task<MediaUploadResult> UploadAsync(
        Stream source,
        long length,
        string fileName,
        MediaTransferOptions? options = null,
        CancellationToken cancellationToken = default) =>
        UploadCoreAsync(source, length, fileName, null, options, cancellationToken);

    /// <summary>Resumes a known-length upload from a checkpoint; parts below <see cref="MediaUploadCheckpoint.NextPart"/> are not resent.</summary>
    public Task<MediaUploadResult> ResumeUploadAsync(
        Stream source,
        long length,
        string fileName,
        MediaUploadCheckpoint checkpoint,
        MediaTransferOptions? options = null,
        CancellationToken cancellationToken = default) =>
        UploadCoreAsync(source, length, fileName, checkpoint, options, cancellationToken);

    private async Task<MediaUploadResult> UploadCoreAsync(
        Stream source,
        long length,
        string fileName,
        MediaUploadCheckpoint? checkpoint,
        MediaTransferOptions? options,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        ArgumentException.ThrowIfNullOrEmpty(fileName);
        MediaTransferOptions opts = options ?? MediaTransferOptions.Default;
        opts.Validate();
        int partSize = MediaTransferLayout.NormalizeUploadPartSize(opts.UploadPartSize);
        int partCount = MediaTransferLayout.UploadPartCount(length, partSize);
        if (partCount > opts.MaxParts)
            throw new ArgumentOutOfRangeException(nameof(options),
                $"The file needs {partCount} parts, above the configured limit of {opts.MaxParts}.");
        bool big = length > MediaTransferLayout.BigUploadThreshold;
        var run = new UploadRun
        {
            FileId = CreateFileId(),
            PartSize = partSize,
            PartCount = partCount,
            Big = big,
            Length = length,
            Completed = new bool[partCount],
        };
        int firstPart = 0;
        string md5 = "";
        IncrementalHash? md5Hash = null;
        if (checkpoint is { } saved)
        {
            MediaTransferLayout.ValidateUploadCheckpoint(saved, length, partSize, partCount, big);
            if (!source.CanSeek)
                throw new ArgumentException("Resuming an upload requires a seekable source.", nameof(source));
            run.FileId = saved.FileId;
            firstPart = saved.NextPart;
            for (int part = 0; part < firstPart; part++)
                run.Completed[part] = true;
            run.CompletedCount = firstPart;
            run.Confirmed = Math.Min(length, (long)firstPart * partSize);
            if (!big)
            {
                source.Seek(0, SeekOrigin.Begin);
                md5 = await ComputeMd5Async(source, length, cancellationToken).ConfigureAwait(false);
            }
            source.Seek(run.Confirmed, SeekOrigin.Begin);
        }
        else if (!big)
        {
            md5Hash = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        }
        Action<MediaTransferProgress>? progress = opts.Progress;
        using var abort = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var gate = new SemaphoreSlim(opts.MaxInFlight, opts.MaxInFlight);
        var tasks = new List<Task>(Math.Max(1, partCount - firstPart));
        try
        {
            for (int part = firstPart; part < partCount; part++)
            {
                await gate.WaitAsync(abort.Token).ConfigureAwait(false);
                int count = (int)Math.Min(partSize, length - (long)part * partSize);
                byte[] buffer = new byte[count];
                try
                {
                    await source.ReadExactlyAsync(buffer.AsMemory(), abort.Token).ConfigureAwait(false);
                }
                catch
                {
                    gate.Release();
                    throw;
                }
                md5Hash?.AppendData(buffer);
                tasks.Add(SendUploadPartAsync(run, buffer, part, gate, opts, abort.Token, progress));
            }
            await Task.WhenAll(tasks).ConfigureAwait(false);
            if (md5Hash is not null)
                md5 = Convert.ToHexString(md5Hash.GetHashAndReset()).ToLowerInvariant();
        }
        catch (OperationCanceledException error) when (cancellationToken.IsCancellationRequested)
        {
            abort.Cancel();
            await DrainAsync(tasks).ConfigureAwait(false);
            throw new MediaUploadCanceledException(CreateUploadCheckpoint(run), error, cancellationToken);
        }
        catch
        {
            abort.Cancel();
            await DrainAsync(tasks).ConfigureAwait(false);
            throw;
        }
        finally
        {
            md5Hash?.Dispose();
            gate.Dispose();
        }
        InputFileBase file = big
            ? new InputFileBig { Id = run.FileId, Parts = partCount, Name = fileName }
            : new InputFile { Id = run.FileId, Parts = partCount, Name = fileName, Md5Checksum = md5 };
        return new MediaUploadResult(file, run.FileId, partSize, partCount, big, length);
    }

    /// <summary>Uploads a stream whose length is unknown, using <c>upload.saveBigFilePart</c> with an unknown total.</summary>
    public async Task<MediaUploadResult> UploadStreamAsync(
        Stream source,
        string fileName,
        MediaTransferOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentException.ThrowIfNullOrEmpty(fileName);
        MediaTransferOptions opts = options ?? MediaTransferOptions.Default;
        opts.Validate();
        int partSize = MediaTransferLayout.NormalizeUploadPartSize(opts.UploadPartSize);
        long fileId = CreateFileId();
        var state = new StreamUploadState();
        Action<MediaTransferProgress>? progress = opts.Progress;
        using var abort = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var gate = new SemaphoreSlim(opts.MaxInFlight, opts.MaxInFlight);
        var tasks = new List<Task>();
        byte[] terminal;
        int terminalLength;
        int parts = 0;
        try
        {
            while (true)
            {
                byte[] buffer = new byte[partSize];
                int length = await ReadUpToAsync(source, buffer, abort.Token).ConfigureAwait(false);
                if (length != 0 && parts == opts.MaxParts)
                    throw new ArgumentOutOfRangeException(nameof(options),
                        $"The stream exceeds the configured limit of {opts.MaxParts} parts.");
                if (length < partSize)
                {
                    if (parts == 0 && length == 0)
                        throw new ArgumentException("The upload stream is empty.", nameof(source));
                    terminal = buffer;
                    terminalLength = length;
                    break;
                }
                int index = parts++;
                await gate.WaitAsync(abort.Token).ConfigureAwait(false);
                tasks.Add(SendStreamPartAsync(fileId, index, -1, buffer,
                    length, gate, opts, abort.Token, progress, state));
            }
            int totalParts = parts + (terminalLength != 0 ? 1 : 0);
            await Task.WhenAll(tasks).ConfigureAwait(false);
            await gate.WaitAsync(abort.Token).ConfigureAwait(false);
            await SendStreamPartAsync(fileId, parts, totalParts, terminal,
                terminalLength, gate, opts, abort.Token, progress, state).ConfigureAwait(false);
            parts = totalParts;
        }
        catch
        {
            abort.Cancel();
            await DrainAsync(tasks).ConfigureAwait(false);
            throw;
        }
        finally
        {
            gate.Dispose();
        }
        var file = new InputFileBig { Id = fileId, Parts = parts, Name = fileName };
        return new MediaUploadResult(file, fileId, partSize, parts, true, state.Confirmed);
    }

    /// <summary>
    /// Downloads a file or thumbnail into <paramref name="destination"/>, writing only hash-verified plaintext.
    /// The destination must be positioned at <paramref name="resumeFrom"/>; the method appends sequentially.
    /// </summary>
    public async Task<MediaDownloadResult> DownloadAsync(
        MediaFileReference reference,
        Stream destination,
        long? length = null,
        long resumeFrom = 0,
        MediaTransferOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(reference);
        ArgumentNullException.ThrowIfNull(destination);
        if (!destination.CanWrite)
            throw new ArgumentException("The destination stream must be writable.", nameof(destination));
        ArgumentOutOfRangeException.ThrowIfNegative(resumeFrom);
        if (length is < 0)
            throw new ArgumentOutOfRangeException(nameof(length));
        if (length == 0)
            return new MediaDownloadResult(0, new MediaDownloadCheckpoint(resumeFrom, reference.TotalSize));
        MediaTransferOptions opts = options ?? MediaTransferOptions.Default;
        opts.Validate();
        int chunk = MediaTransferLayout.NormalizeDownloadChunkSize(opts.DownloadChunkSize);
        long? total = reference.TotalSize;
        if (total is { } fileSize && resumeFrom > fileSize)
            throw new ArgumentOutOfRangeException(nameof(resumeFrom), resumeFrom, "The resume offset is past the end of the file.");
        long? end;
        if (total is { } knownTotal)
            end = length is { } wanted ? Math.Min(knownTotal, checked(resumeFrom + wanted)) : knownTotal;
        else
            end = length is { } wanted ? checked(resumeFrom + wanted) : null;
        if (end is { } immediate && immediate <= resumeFrom)
            return new MediaDownloadResult(0, new MediaDownloadCheckpoint(resumeFrom, total));

        long requestStart = MediaTransferLayout.AlignDown(resumeFrom, chunk);
        var run = new DownloadRun
        {
            Options = opts,
            References = new ReferenceState(reference),
            Destination = destination,
            ChunkSize = chunk,
            WrittenEnd = resumeFrom,
            Total = total,
            End = end,
        };
        var inFlight = new Queue<(long Offset, Task<ChunkOutcome> Task)>();
        try
        {
            ChunkOutcome probe = await FetchChunkAsync(run, requestStart, chunk, cancellationToken).ConfigureAwait(false);
            bool cdn = probe.Redirect is not null;
            run.Hashes = new MediaHashRegistry(cdn || opts.VerifyHashes);
            if (cdn)
            {
                ActivateCdn(run, probe.Redirect!);
                long? covering = run.Hashes.CoveringStart(resumeFrom);
                if (covering is null)
                    throw new MediaIntegrityException(resumeFrom,
                        "The CDN redirect did not include a hash covering the resume offset.");
                long hashStart = covering.Value;
                long alignedStart = MediaTransferLayout.AlignDown(Math.Min(hashStart, resumeFrom), chunk);
                run.Hashes.SetBaseline(hashStart);
                run.Cursor = alignedStart;
                requestStart = alignedStart;
            }
            else
            {
                if (probe.Data is null)
                    throw new InvalidDataException("Telegram returned neither file bytes nor a CDN redirect.");
                run.Hashes.SetBaseline(requestStart);
                run.Cursor = requestStart;
                await ProcessPartAsync(run, requestStart, probe.Data, cancellationToken).ConfigureAwait(false);
                requestStart += chunk;
            }
            if (run.Total is { } probedTotal)
            {
                if (probedTotal < resumeFrom)
                    throw new ArgumentOutOfRangeException(nameof(resumeFrom), resumeFrom,
                        "The resume offset is past the end of the file.");
                if (probedTotal == resumeFrom)
                    return new MediaDownloadResult(0, new MediaDownloadCheckpoint(resumeFrom, probedTotal));
            }
            long nextRequest = requestStart;
            while (NeedsMore(run))
            {
                while (inFlight.Count < opts.MaxInFlight && NeedsMore(run) &&
                       (run.Total is null || nextRequest < run.Total))
                {
                    inFlight.Enqueue((nextRequest, FetchChunkAsync(run, nextRequest, chunk, cancellationToken).AsTask()));
                    nextRequest += chunk;
                }
                if (inFlight.Count == 0)
                    break;
                (long offset, Task<ChunkOutcome> task) = inFlight.Dequeue();
                ChunkOutcome outcome = await task.ConfigureAwait(false);
                if (outcome.Redirect is not null)
                    throw new MediaCdnRedirectException(
                        "Telegram switched the file to CDN after the download had started; restart from the checkpoint.",
                        new MediaDownloadCheckpoint(run.WrittenEnd, run.Total));
                if (outcome.Data is null)
                    throw new InvalidDataException("Telegram returned no file bytes.");
                await ProcessPartAsync(run, offset, outcome.Data, cancellationToken).ConfigureAwait(false);
            }
            if (run.Hashes.Enabled)
            {
                await EnsureHashesAsync(run, cancellationToken).ConfigureAwait(false);
                await ExposeAsync(run, cancellationToken).ConfigureAwait(false);
                long required = run.End ?? run.Total ?? run.WrittenEnd;
                if (run.Hashes.VerifiedEnd < required)
                    throw new MediaIntegrityException(run.Hashes.VerifiedEnd,
                        "Telegram did not supply hashes for the requested range.");
            }
            long expected = run.End ?? run.Total ?? run.WrittenEnd;
            if (run.WrittenEnd < expected)
                throw new InvalidDataException(
                    $"The download stopped at offset {run.WrittenEnd}, before the requested end {expected}.");
            return new MediaDownloadResult(run.WrittenEnd - resumeFrom,
                new MediaDownloadCheckpoint(run.WrittenEnd, run.Total));
        }
        catch (OperationCanceledException error) when (cancellationToken.IsCancellationRequested)
        {
            throw new MediaDownloadCanceledException(
                new MediaDownloadCheckpoint(run.WrittenEnd, run.Total), error, cancellationToken);
        }
        finally
        {
            await DrainAsync([.. inFlight.Select(entry => entry.Task)]).ConfigureAwait(false);
            run.Dispose();
        }
    }

    private async Task SendUploadPartAsync(
        UploadRun run,
        byte[] bytes,
        int part,
        SemaphoreSlim gate,
        MediaTransferOptions options,
        CancellationToken cancellationToken,
        Action<MediaTransferProgress>? progress)
    {
        try
        {
            int failures = 0;
            while (true)
            {
                try
                {
                    bool accepted;
                    if (run.Big)
                    {
                        MediaInvokeResult<bool> result = await _raw.InvokeMediaAsync(
                            new UploadSaveBigFilePart
                            {
                                FileId = run.FileId,
                                FilePart = part,
                                FileTotalParts = run.PartCount,
                                Bytes = bytes,
                            }, null, options.Timeout, cancellationToken).ConfigureAwait(false);
                        accepted = result.Result;
                    }
                    else
                    {
                        MediaInvokeResult<bool> result = await _raw.InvokeMediaAsync(
                            new UploadSaveFilePart
                            {
                                FileId = run.FileId,
                                FilePart = part,
                                Bytes = bytes,
                            }, null, options.Timeout, cancellationToken).ConfigureAwait(false);
                        accepted = result.Result;
                    }
                    if (!accepted)
                        throw new InvalidOperationException($"Telegram rejected upload part {part} of file {run.FileId}.");
                    break;
                }
                catch (RpcOutcomeUnknownException) when (failures++ < options.MaxRetries)
                {
                    await Task.Delay(RetryDelay(failures), cancellationToken).ConfigureAwait(false);
                }
            }
            run.Completed[part] = true;
            int completed = Interlocked.Increment(ref run.CompletedCount);
            long confirmed = Interlocked.Add(ref run.Confirmed, bytes.Length);
            progress?.Invoke(new MediaTransferProgress(MediaTransferPhase.Upload, confirmed, run.Length,
                completed, run.PartCount));
        }
        finally
        {
            gate.Release();
        }
    }

    private async Task SendStreamPartAsync(
        long fileId,
        int part,
        int totalParts,
        byte[] buffer,
        int length,
        SemaphoreSlim gate,
        MediaTransferOptions options,
        CancellationToken cancellationToken,
        Action<MediaTransferProgress>? progress,
        StreamUploadState state)
    {
        try
        {
            byte[] bytes = length == buffer.Length ? buffer : buffer.AsSpan(0, length).ToArray();
            int failures = 0;
            while (true)
            {
                try
                {
                    MediaInvokeResult<bool> result = await _raw.InvokeMediaAsync(
                        new UploadSaveBigFilePart
                        {
                            FileId = fileId,
                            FilePart = part,
                            FileTotalParts = totalParts,
                            Bytes = bytes,
                        }, null, options.Timeout, cancellationToken).ConfigureAwait(false);
                    if (!result.Result)
                        throw new InvalidOperationException($"Telegram rejected upload part {part} of file {fileId}.");
                    break;
                }
                catch (RpcOutcomeUnknownException) when (failures++ < options.MaxRetries)
                {
                    await Task.Delay(RetryDelay(failures), cancellationToken).ConfigureAwait(false);
                }
            }
            // An empty final request closes the stream but is not a file part.
            if (bytes.Length == 0)
                return;
            int completed = Interlocked.Increment(ref state.Completed);
            long confirmed = Interlocked.Add(ref state.Confirmed, bytes.Length);
            progress?.Invoke(new MediaTransferProgress(MediaTransferPhase.Upload, confirmed, null, completed, 0));
        }
        finally
        {
            gate.Release();
        }
    }

    private async ValueTask<ChunkOutcome> FetchChunkAsync(
        DownloadRun run,
        long offset,
        int limit,
        CancellationToken cancellationToken)
    {
        MediaTransferLayout.ValidateDownloadRange(offset, limit);
        int failures = 0;
        while (true)
        {
            var (reference, generation) = run.References.GetCurrent();
            try
            {
                if (run.Cdn is null)
                {
                    MediaInvokeResult<UploadFileBase> result = await _raw.InvokeMediaAsync(
                        new UploadGetFile
                        {
                            Location = reference.Location,
                            Offset = offset,
                            Limit = limit,
                            // Encrypted secret chat files are not served by the CDN.
                            CdnSupported = reference.Location is not InputEncryptedFileLocation,
                        }, reference.FileDcId, run.Options.Timeout, cancellationToken).ConfigureAwait(false);
                    run.OriginDcId = result.DcId;
                    return result.Result switch
                    {
                        UploadFile file => new ChunkOutcome(file.Bytes, null),
                        UploadFileCdnRedirect redirect => new ChunkOutcome(null, redirect),
                        _ => throw new InvalidDataException(
                            $"Telegram returned an unexpected upload file constructor {result.Result.GetType().Name}."),
                    };
                }
                CdnState cdn = run.Cdn;
                UploadCdnFileBase cdnResult = await _raw.InvokeCdnAsync(
                    new UploadGetCdnFile { FileToken = cdn.FileToken, Offset = offset, Limit = limit },
                    cdn.DcId, run.Options.Timeout, cancellationToken).ConfigureAwait(false);
                switch (cdnResult)
                {
                    case UploadCdnFile file:
                        if (file.Bytes.Length > limit)
                            throw new InvalidDataException("Telegram returned more CDN bytes than requested.");
                        cdn.Cipher.Transform(offset, file.Bytes, file.Bytes);
                        return new ChunkOutcome(file.Bytes, null);
                    case UploadCdnFileReuploadNeeded reupload:
                        await ReuploadAsync(run, cdn, reupload.RequestToken, cancellationToken).ConfigureAwait(false);
                        if (failures++ >= run.Options.MaxRetries)
                            throw new InvalidDataException("Telegram kept requesting a CDN reupload for the same chunk.");
                        continue;
                    default:
                        throw new InvalidDataException(
                            $"Telegram returned an unexpected CDN file constructor {cdnResult.GetType().Name}.");
                }
            }
            catch (RpcOutcomeUnknownException) when (failures++ < run.Options.MaxRetries)
            {
                await Task.Delay(RetryDelay(failures), cancellationToken).ConfigureAwait(false);
            }
            catch (RpcErrorException error) when (IsFileReferenceError(error) && failures++ < run.Options.MaxRetries)
            {
                await run.References.RefreshAsync(generation, cancellationToken).ConfigureAwait(false);
            }
            catch (RpcErrorException error)
                when (run.Cdn is not null && IsCdnTokenError(error) &&
                      failures++ < run.Options.MaxRetries)
            {
                CdnState? retired = run.Cdn;
                run.Cdn = null;
                if (retired is not null)
                    run.Retire(retired.Cipher);
            }
        }
    }

    private async ValueTask ReuploadAsync(DownloadRun run, CdnState cdn, byte[] requestToken,
        CancellationToken cancellationToken)
    {
        if (requestToken.Length == 0)
            throw new InvalidDataException("Telegram requested a CDN reupload without a request token.");
        MediaInvokeResult<FileHash[]> result = await _raw.InvokeMediaAsync(
            new UploadReuploadCdnFile { FileToken = cdn.FileToken, RequestToken = requestToken },
            run.OriginDcId, run.Options.Timeout, cancellationToken).ConfigureAwait(false);
        run.Hashes.Add(result.Result);
    }

    private async ValueTask FetchHashesAsync(DownloadRun run, long offset, CancellationToken cancellationToken)
    {
        int failures = 0;
        bool masterOnly = false;
        while (true)
        {
            var (reference, generation) = run.References.GetCurrent();
            CdnState? cdn = masterOnly ? null : run.Cdn;
            bool cdnHashes = cdn is not null;
            try
            {
                MediaInvokeResult<FileHash[]> result = cdnHashes
                    ? await _raw.InvokeMediaAsync(
                        new UploadGetCdnFileHashes { FileToken = cdn!.FileToken, Offset = offset },
                        run.OriginDcId, run.Options.Timeout, cancellationToken).ConfigureAwait(false)
                    : await _raw.InvokeMediaAsync(
                        new UploadGetFileHashes { Location = reference.Location, Offset = offset },
                        run.OriginDcId, run.Options.Timeout, cancellationToken).ConfigureAwait(false);
                run.Hashes.Add(result.Result);
                return;
            }
            catch (RpcOutcomeUnknownException) when (failures++ < run.Options.MaxRetries)
            {
                await Task.Delay(RetryDelay(failures), cancellationToken).ConfigureAwait(false);
            }
            catch (RpcErrorException error) when (IsFileReferenceError(error) && failures++ < run.Options.MaxRetries)
            {
                await run.References.RefreshAsync(generation, cancellationToken).ConfigureAwait(false);
            }
            catch (RpcErrorException error)
                when (cdnHashes && IsCdnTokenError(error) &&
                      failures++ < run.Options.MaxRetries)
            {
                masterOnly = true;
            }
        }
    }

    private async ValueTask EnsureHashesAsync(DownloadRun run, CancellationToken cancellationToken)
    {
        while (true)
        {
            long verified = run.Hashes.Advance(run.Window, run.Total ?? -1);
            if (run.Total is { } total && verified >= total)
                return;
            if (run.Window.End <= verified || run.Hashes.HasRangeAt(verified))
                return;
            if (run.LastHashOffset == verified)
                throw new MediaIntegrityException(verified,
                    "Telegram did not supply a hash for the next file range.");
            await FetchHashesAsync(run, verified, cancellationToken).ConfigureAwait(false);
            run.LastHashOffset = verified;
            if (!run.Hashes.HasRangeAt(verified) && run.Hashes.CoveringStart(verified) is null)
                throw new MediaIntegrityException(verified,
                    "Telegram supplied hashes that do not cover the next file range.");
        }
    }

    private async ValueTask ProcessPartAsync(
        DownloadRun run,
        long offset,
        byte[] data,
        CancellationToken cancellationToken)
    {
        if (data.Length == 0)
        {
            if (run.Total is null)
                run.Total = offset;
            run.End = run.End is { } wanted ? Math.Min(wanted, run.Total.Value) : run.Total;
            run.Eof = true;
            await ExposeAsync(run, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (offset != run.Cursor)
            throw new InvalidDataException(
                $"Telegram returned a part at offset {offset} while the download expected {run.Cursor}.");
        if (data.Length > run.ChunkSize)
            throw new InvalidDataException("Telegram returned a part larger than the requested chunk.");
        run.Window.Append(offset, data);
        run.Cursor = offset + data.Length;
        if (run.Total is null)
        {
            if (data.Length < run.ChunkSize)
                run.Total = run.Cursor;
        }
        else if (run.Cursor > run.Total)
        {
            throw new InvalidDataException("Telegram returned more bytes than the file length.");
        }
        else if (run.Cursor < (run.End ?? run.Total) && data.Length < run.ChunkSize)
        {
            throw new InvalidDataException("Telegram returned a short part before the end of the file.");
        }
        if (run.Total is { } discovered)
            run.End = run.End is { } wanted ? Math.Min(wanted, discovered) : discovered;
        if (run.Hashes.Enabled)
            await EnsureHashesAsync(run, cancellationToken).ConfigureAwait(false);
        await ExposeAsync(run, cancellationToken).ConfigureAwait(false);
    }

    private static bool NeedsMore(DownloadRun run) => !run.Eof && (run.End is { } end
        ? run.Cursor < end || (run.Hashes.Enabled && run.Hashes.VerifiedEnd < end)
        : true);

    private async ValueTask ExposeAsync(DownloadRun run, CancellationToken cancellationToken)
    {
        long limit = run.Window.End;
        if (run.Hashes.Enabled)
            limit = Math.Min(limit, run.Hashes.VerifiedEnd);
        if (run.Total is { } total)
            limit = Math.Min(limit, total);
        if (run.End is { } end)
            limit = Math.Min(limit, end);
        if (limit <= run.WrittenEnd)
            return;
        await run.Window.WriteToAsync(run.Destination, run.WrittenEnd, limit, cancellationToken).ConfigureAwait(false);
        run.WrittenEnd = limit;
        int totalSteps = 0;
        int completedSteps = 0;
        if (run.Total is { } known && known > 0)
        {
            totalSteps = (int)Math.Min(int.MaxValue, (known + run.ChunkSize - 1) / run.ChunkSize);
            completedSteps = (int)Math.Min(int.MaxValue, (run.WrittenEnd + run.ChunkSize - 1) / run.ChunkSize);
        }
        run.Options.Progress?.Invoke(new MediaTransferProgress(MediaTransferPhase.Download,
            run.WrittenEnd, run.Total, completedSteps, totalSteps));
        run.Window.DiscardBefore(run.WrittenEnd);
    }

    private static void ActivateCdn(DownloadRun run, UploadFileCdnRedirect redirect)
    {
        if (redirect.DcId <= 0 || redirect.FileToken.Length == 0)
            throw new InvalidDataException("Telegram returned an incomplete CDN redirect.");
        if (redirect.EncryptionKey.Length != 32 || redirect.EncryptionIv.Length != 16)
            throw new InvalidDataException("Telegram returned a CDN redirect with an invalid encryption key or IV.");
        run.Cdn?.Cipher.Dispose();
        run.Cdn = new CdnState
        {
            DcId = redirect.DcId,
            FileToken = redirect.FileToken,
            Cipher = new AesCtrTransform(redirect.EncryptionKey, redirect.EncryptionIv),
        };
        run.Hashes.Add(redirect.FileHashes);
    }

    private static bool IsCdnTokenError(RpcErrorException error) =>
        error.ErrorType is "FILE_TOKEN_INVALID" or "FILE_TOKEN_EXPIRED";

    private static bool IsFileReferenceError(RpcErrorException error) =>
        error.ErrorType is "FILE_REFERENCE_EXPIRED" or "FILE_REFERENCE_INVALID" ||
        error.ErrorType.StartsWith("FILE_REFERENCE_", StringComparison.Ordinal) &&
        error.ErrorType.EndsWith("_EXPIRED", StringComparison.Ordinal);

    private static MediaUploadCheckpoint CreateUploadCheckpoint(UploadRun run)
    {
        int next = 0;
        while (next < run.PartCount && run.Completed[next])
            next++;
        return new MediaUploadCheckpoint(run.FileId, run.PartSize, run.PartCount, run.Big, next, run.Length);
    }

    private static async Task<string> ComputeMd5Async(Stream source, long length, CancellationToken cancellationToken)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        byte[] buffer = new byte[64 * 1024];
        long remaining = length;
        while (remaining > 0)
        {
            int count = (int)Math.Min(buffer.Length, remaining);
            await source.ReadExactlyAsync(buffer.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
            hash.AppendData(buffer, 0, count);
            remaining -= count;
        }
        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
    }

    private static async Task<int> ReadUpToAsync(Stream source, byte[] buffer, CancellationToken cancellationToken)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int read = await source.ReadAsync(buffer.AsMemory(total), cancellationToken).ConfigureAwait(false);
            if (read == 0)
                break;
            total += read;
        }
        return total;
    }

    private static async Task DrainAsync(List<Task> tasks)
    {
        if (tasks.Count == 0)
            return;
        try
        {
            await Task.WhenAll(tasks).ConfigureAwait(false);
        }
        catch
        {
            // The first failure is already propagating; draining only releases buffers and gates.
        }
    }

    private static TimeSpan RetryDelay(int attempt) =>
        TimeSpan.FromMilliseconds(200 * (1 << Math.Min(attempt, 4)));

    private static long CreateFileId()
    {
        Span<byte> random = stackalloc byte[8];
        long value;
        do
        {
            RandomNumberGenerator.Fill(random);
            value = BinaryPrimitives.ReadInt64LittleEndian(random) & long.MaxValue;
        } while (value == 0);
        return value;
    }

    private sealed class UploadRun
    {
        internal long FileId;
        internal int PartSize;
        internal int PartCount;
        internal bool Big;
        internal long Length;
        internal bool[] Completed = [];
        internal long Confirmed;
        internal int CompletedCount;
    }

    private sealed class StreamUploadState
    {
        internal long Confirmed;
        internal int Completed;
    }

    private sealed class CdnState : IDisposable
    {
        internal int DcId { get; init; }
        internal byte[] FileToken { get; init; } = [];
        internal required AesCtrTransform Cipher { get; init; }

        public void Dispose() => Cipher.Dispose();
    }

    private sealed class DownloadRun : IDisposable
    {
        internal required MediaTransferOptions Options { get; init; }
        internal required ReferenceState References { get; init; }
        internal required Stream Destination { get; init; }
        internal required int ChunkSize { get; init; }
        internal required long WrittenEnd { get; set; }
        internal required long? Total { get; set; }
        internal required long? End { get; set; }
        internal MediaHashRegistry Hashes { get; set; } = new(false);
        internal MediaDownloadWindow Window { get; } = new();
        internal CdnState? Cdn { get; set; }
        internal int OriginDcId { get; set; }
        internal long Cursor { get; set; }
        internal bool Eof { get; set; }
        internal long LastHashOffset { get; set; } = -1;

        private readonly List<AesCtrTransform> _retiredCiphers = [];

        internal void Retire(AesCtrTransform cipher)
        {
            lock (_retiredCiphers)
                _retiredCiphers.Add(cipher);
        }

        internal void DisposeRetiredCiphers()
        {
            lock (_retiredCiphers)
            {
                foreach (AesCtrTransform cipher in _retiredCiphers)
                    cipher.Dispose();
                _retiredCiphers.Clear();
            }
        }

        public void Dispose()
        {
            Cdn?.Dispose();
            Cdn = null;
            DisposeRetiredCiphers();
            Window.Dispose();
            References.Dispose();
        }
    }

    private readonly struct ChunkOutcome(byte[]? data, UploadFileCdnRedirect? redirect)
    {
        internal byte[]? Data { get; } = data;
        internal UploadFileCdnRedirect? Redirect { get; } = redirect;
    }

    /// <summary>Single-flight refresh so concurrent chunks trigger one refresh of the same origin reference.</summary>
    private sealed class ReferenceState(MediaFileReference initial) : IDisposable
    {
        private readonly SemaphoreSlim _gate = new(1, 1);
        private readonly object _sync = new();
        private MediaFileReference _current = initial;
        private int _generation;

        internal (MediaFileReference Reference, int Generation) GetCurrent()
        {
            lock (_sync)
                return (_current, _generation);
        }

        public void Dispose() => _gate.Dispose();

        internal async ValueTask<MediaFileReference> RefreshAsync(int usedGeneration,
            CancellationToken cancellationToken)
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                lock (_sync)
                {
                    if (_generation > usedGeneration)
                        return _current;
                }
                var (original, _) = GetCurrent();
                if (!original.CanRefresh)
                    throw new MediaFileReferenceException(
                        "The file reference expired and the download was created without a refresh callback.");
                MediaFileReference refreshed = await original.RefreshAsync(cancellationToken).ConfigureAwait(false);
                ArgumentNullException.ThrowIfNull(refreshed, "The refresh callback returned null.");
                MediaFileReference.EnsureSameFile(original, refreshed);
                if (!refreshed.CanRefresh && original.RefreshCallback is { } callback)
                    refreshed = refreshed.WithRefresh(callback, original.Origin);
                lock (_sync)
                {
                    _current = refreshed;
                    _generation++;
                    return _current;
                }
            }
            finally
            {
                _gate.Release();
            }
        }
    }
}
