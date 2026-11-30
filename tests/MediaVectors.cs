using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using GrapeTD.Api.Schema;
using GrapeTD.Client;
using GrapeTD.Transport;

namespace GrapeTD.Tests;

/// <summary>
/// Boundary and integrity vectors for media transfer: part sizing, 1 MiB download windows, resume
/// offsets, hash-before-plaintext ordering, CDN AES-CTR vectors and file reference identity.
/// </summary>
internal static class MediaVectors
{
    internal static async Task RunAsync()
    {
        CheckPartLayout();
        CheckDownloadLayout();
        await CheckFullChunkFrameAsync();
        CheckCheckpoints();
        CheckHashRegistry();
        CheckDownloadWindow();
        CheckCdnCipher();
        CheckFileReferences();
        CheckOptions();
    }

    private static void CheckPartLayout()
    {
        int[] valid = [1024, 2048, 4096, 8192, 16384, 32768, 65536, 131072, 262144, 524288];
        foreach (int size in valid)
            Require(MediaTransferLayout.IsValidUploadPartSize(size), $"Legal upload part size {size} was rejected.");
        foreach (int size in new[] { 0, 512, 1000, 1536, 3000, 1048576, 524289 })
            Require(!MediaTransferLayout.IsValidUploadPartSize(size), $"Illegal upload part size {size} was accepted.");
        Require(MediaTransferLayout.NormalizeUploadPartSize(131072) == 131072, "Part size normalization changed a legal size.");
        Throws<ArgumentOutOfRangeException>(() => MediaTransferLayout.NormalizeUploadPartSize(1000),
            "Illegal part size was normalized instead of rejected.");

        Require(MediaTransferLayout.UploadPartCount(1, 524288) == 1, "A one-byte file needs one part.");
        Require(MediaTransferLayout.UploadPartCount(524288, 524288) == 1, "An exact part needs one part.");
        Require(MediaTransferLayout.UploadPartCount(524289, 524288) == 2, "A part plus one byte needs two parts.");
        Require(MediaTransferLayout.UploadPartCount(10L * 1024 * 1024, 524288) == 20, "A 10 MiB file needs 20 parts.");
        Throws<ArgumentOutOfRangeException>(() => MediaTransferLayout.UploadPartCount(0, 524288),
            "An empty file was given a part count.");

        Require(10L * 1024 * 1024 <= MediaTransferLayout.BigUploadThreshold, "The big-file threshold excludes exactly 10 MiB.");
        Require(10L * 1024 * 1024 + 1 > MediaTransferLayout.BigUploadThreshold, "A file above 10 MiB must use saveBigFilePart.");
    }

    private static void CheckDownloadLayout()
    {
        foreach (int size in new[] { 4096, 8192, 16384, 65536, 131072, 262144, 524288, 1048576 })
            Require(MediaTransferLayout.IsValidDownloadChunkSize(size), $"Legal download chunk {size} was rejected.");
        foreach (int size in new[] { 0, 1024, 6144, 2 * 1024 * 1024, 1048577 })
            Require(!MediaTransferLayout.IsValidDownloadChunkSize(size), $"Illegal download chunk {size} was accepted.");

        MediaTransferLayout.ValidateDownloadRange(0, 1048576);
        MediaTransferLayout.ValidateDownloadRange(1048576, 1048576);
        MediaTransferLayout.ValidateDownloadRange(0, 524288);
        Throws<ArgumentOutOfRangeException>(() => MediaTransferLayout.ValidateDownloadRange(4096, 1048576),
            "A request crossing the 1 MiB window was accepted.");
        Throws<ArgumentOutOfRangeException>(() => MediaTransferLayout.ValidateDownloadRange(1024, 4096),
            "An unaligned offset was accepted.");
        Throws<ArgumentOutOfRangeException>(() => MediaTransferLayout.ValidateDownloadRange(0, 6144),
            "An unaligned limit was accepted.");
        Throws<ArgumentOutOfRangeException>(() => MediaTransferLayout.ValidateDownloadRange(1048576 + 4096, 1048576),
            "A request crossing the second 1 MiB window was accepted.");

        Require(MediaTransferLayout.AlignDown(1048576 + 1234, 1048576) == 1048576, "Resume alignment did not round down to the window.");
        Require(MediaTransferLayout.AlignDown(4097, 4096) == 4096, "Resume alignment did not round down to a 4 KiB boundary.");
        Require(MediaTransferLayout.AlignDown(4095, 4096) == 0, "Resume alignment rounded a prefix upward.");
    }

    private static async Task CheckFullChunkFrameAsync()
    {
        // upload.file adds 16 TL bytes, rpc_result adds 12, plus the two MTProto headers and padding.
        // The CDN answer has 8 fewer TL bytes and needs 8 more padding bytes at this frame size.
        int frameLength = new MediaTransferOptions().DownloadChunkSize + 16 + 12 + 32 + 24 + 1012;
        byte[] wire = new byte[sizeof(int) + frameLength];
        BinaryPrimitives.WriteInt32LittleEndian(wire, frameLength);
        wire[^1] = 0x7E;

        using var guard = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var route = TransportRoute.Direct((IPEndPoint)listener.LocalEndpoint);
        foreach (DcRole role in new[] { DcRole.Media, DcRole.Cdn })
        {
            var (link, _) = await RawAccountClient.ConnectSessionLinkAsync(route, role, guard.Token);
            using (link)
            using (var peer = await listener.AcceptTcpClientAsync(guard.Token))
            using (var stream = peer.GetStream())
            {
                await stream.ReadExactlyAsync(new byte[4], guard.Token);
                var receive = link.ReceiveAsync(guard.Token).AsTask();
                await stream.WriteAsync(wire, guard.Token);
                using var frame = await receive;
                Require(frame.Memory.Length == frameLength && frame.Memory.Span[^1] == 0x7E,
                    $"The {role} link truncated a full download chunk's frame.");
            }
        }

        var (ordinary, _) = await RawAccountClient.ConnectSessionLinkAsync(route, DcRole.Ordinary, guard.Token);
        using (ordinary)
        using (var peer = await listener.AcceptTcpClientAsync(guard.Token))
        using (var stream = peer.GetStream())
        {
            await stream.ReadExactlyAsync(new byte[4], guard.Token);
            await stream.WriteAsync(wire.AsMemory(0, sizeof(int)), guard.Token);
            peer.Client.Shutdown(SocketShutdown.Send);
            try
            {
                using var frame = await ordinary.ReceiveAsync(guard.Token);
            }
            catch (InvalidDataException)
            {
                return;
            }
        }
        throw new Exception("The ordinary MTProto link accepted a media-sized frame.");
    }

    private static void CheckCheckpoints()
    {
        MediaTransferLayout.ValidateUploadCheckpoint(
            new MediaUploadCheckpoint(11, 524288, 3, false, 1, 3L * 524288 - 7),
            3L * 524288 - 7, 524288, 3, false);
        Throws<ArgumentException>(() => MediaTransferLayout.ValidateUploadCheckpoint(
            new MediaUploadCheckpoint(11, 131072, 3, false, 1, 3L * 524288 - 7),
            3L * 524288 - 7, 524288, 3, false), "A checkpoint with another part size was accepted.");
        Throws<ArgumentException>(() => MediaTransferLayout.ValidateUploadCheckpoint(
            new MediaUploadCheckpoint(11, 524288, 3, false, 4, 3L * 524288 - 7),
            3L * 524288 - 7, 524288, 3, false), "A checkpoint past the last part was accepted.");
        Throws<ArgumentException>(() => MediaTransferLayout.ValidateUploadCheckpoint(
            new MediaUploadCheckpoint(11, 524288, 3, true, 1, 3L * 524288 - 7),
            3L * 524288 - 7, 524288, 3, false), "A checkpoint with the wrong file class was accepted.");
        Throws<ArgumentException>(() => MediaTransferLayout.ValidateUploadCheckpoint(
            new MediaUploadCheckpoint(0, 524288, 3, false, 1, 3L * 524288 - 7),
            3L * 524288 - 7, 524288, 3, false), "A checkpoint without a file ID was accepted.");
        Throws<ArgumentException>(() => MediaTransferLayout.ValidateUploadCheckpoint(
            new MediaUploadCheckpoint(11, 524288, 3, false, 1, 999),
            3L * 524288 - 7, 524288, 3, false), "A checkpoint with another length was accepted.");
    }

    private static void CheckHashRegistry()
    {
        byte[] first = Fill(0, 16);
        byte[] second = Fill(16, 16);
        byte[] third = Fill(32, 16);
        var hashes = new FileHash[]
        {
            new() { Offset = 0, Limit = 16, Hash = SHA256.HashData(first) },
            new() { Offset = 16, Limit = 16, Hash = SHA256.HashData(second) },
        };
        var registry = new MediaHashRegistry(enabled: true);
        var window = new MediaDownloadWindow();
        registry.SetBaseline(0);
        registry.Add(hashes);
        Require(registry.CoveringStart(5) == 0 && registry.CoveringStart(16) == 16, "Hash coverage was not resolved.");
        Require(registry.CoveringStart(32) is null, "A gap was reported as hash coverage.");

        window.Append(0, first);
        Require(registry.Advance(window, -1) == 16, "The first complete range was not verified.");
        Require(registry.Advance(window, -1) == 16, "Verification advanced without new data.");

        window.Append(16, second);
        Require(registry.Advance(window, -1) == 32, "The second complete range was not verified.");
        window.Append(32, third);
        Require(registry.Advance(window, -1) == 32, "Bytes without a hash were exposed as verified.");
        Require(registry.HasRangeAt(32) == false, "An unhashed offset appeared in the registry.");
        Require(registry.Advance(window, 48) == 32, "A missing final hash was skipped.");

        // The final range may extend past the end of the file; it is verified over the available bytes.
        byte[] tail = Fill(32, 4);
        var clamped = new MediaHashRegistry(enabled: true);
        clamped.SetBaseline(0);
        clamped.Add([new FileHash { Offset = 0, Limit = 16, Hash = SHA256.HashData(tail) }]);
        var clampedWindow = new MediaDownloadWindow();
        clampedWindow.Append(0, tail);
        Require(clamped.Advance(clampedWindow, 4) == 4, "The last hash range was not clamped to the file end.");

        // A mismatch must throw before the range is released.
        var corrupt = new MediaHashRegistry(enabled: true);
        corrupt.SetBaseline(0);
        corrupt.Add([new FileHash { Offset = 0, Limit = 16, Hash = SHA256.HashData(second) }]);
        var corruptWindow = new MediaDownloadWindow();
        corruptWindow.Append(0, first);
        Throws<MediaIntegrityException>(() => corrupt.Advance(corruptWindow, -1),
            "Corrupted plaintext was accepted.");

        // Conflicting hashes for the same offset indicate a substituted file.
        var conflict = new MediaHashRegistry(enabled: true);
        conflict.SetBaseline(0);
        conflict.Add(hashes);
        Throws<MediaIntegrityException>(() => conflict.Add([
            new FileHash { Offset = 0, Limit = 16, Hash = SHA256.HashData(second) },
        ]), "Two different hashes for one offset were accepted.");

        // Resume: a baseline inside a range must not re-verify earlier bytes.
        var resumed = new MediaHashRegistry(enabled: true);
        resumed.SetBaseline(16);
        resumed.Add(hashes);
        Require(resumed.Count == 1, "Verified ranges below the baseline were retained.");
        var resumedWindow = new MediaDownloadWindow();
        resumedWindow.Append(16, second);
        Require(resumed.Advance(resumedWindow, -1) == 32, "A resumed verification did not release the range.");

        // Disabled registries expose everything and require no hashes.
        var disabled = new MediaHashRegistry(enabled: false);
        disabled.SetBaseline(0);
        var disabledWindow = new MediaDownloadWindow();
        disabledWindow.Append(0, first);
        Require(disabled.Advance(disabledWindow, -1) == 16, "A disabled registry blocked plaintext.");
    }

    private static void CheckDownloadWindow()
    {
        var window = new MediaDownloadWindow();
        byte[] first = Fill(0, 8);
        byte[] second = Fill(8, 8);
        window.Append(0, first);
        window.Append(8, second);
        Require(window.Contains(0, 16) && window.Contains(4, 8), "Contiguous data was reported as missing.");
        Require(!window.Contains(0, 17) && !window.Contains(15, 2), "The window claimed data past its end.");
        using (IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        {
            window.HashInto(0, 16, hash);
            byte[] expected = SHA256.HashData(first.Concat(second).ToArray());
            Require(hash.GetHashAndReset().AsSpan().SequenceEqual(expected), "Window hashing did not match the concatenated bytes.");
        }
        using (var destination = new MemoryStream())
        {
            window.WriteToAsync(destination, 4, 12, CancellationToken.None).AsTask().GetAwaiter().GetResult();
            Require(destination.ToArray().AsSpan().SequenceEqual(Fill(4, 8)), "Window wrote the wrong slice.");
        }
        window.DiscardBefore(8);
        Require(!window.Contains(0, 8) && window.Contains(8, 8), "Discard released the wrong segments.");
        Throws<InvalidDataException>(() => window.Append(17, Fill(17, 1)),
            "A non-contiguous part was appended to the window.");

        var resumed = new MediaDownloadWindow();
        resumed.Append(64, Fill(64, 8));
        Require(resumed.Contains(64, 8) && !resumed.Contains(0, 8), "A resumed window lost its absolute offset.");
    }

    private static void CheckCdnCipher()
    {
        byte[] key = Enumerable.Range(0, 32).Select(static value => (byte)value).ToArray();
        byte[] iv = Enumerable.Range(16, 16).Select(static value => (byte)value).ToArray();
        byte[] plaintext = Enumerable.Range(0, 48).Select(static value => (byte)value).ToArray();
        (long Block, string Ciphertext)[] vectors =
        [
            (0, "9c12e071e0d2589a9eeb86e12a5e37f7119e4c8e72f3edfb1b9074ffadf5ce2f5ddfba356dec1c94e25c22362354477c"),
            (1, "018e5c9e62e3fdeb0b8064efbde5de3f6def8a055ddc2ca4d26c12061364774cf7716c2d3fe77196cfd0c84c72797af4"),
            (257, "0cb77cc3819354951b6f447430b21ac445567a7c7146cc1420f320010d55268ca6ce0b677138b0bc22b0a715f32c2ea8"),
            (65536, "698b8fa9b0e0e5fd61215082d067a7f4c1ce4bc64a87af96f5e61c78c77a21c515a9c97aa5a6e4d18c531906f04ca74b"),
            (16777216, "4c697acb728b4a3b4a6ace7cd22f5343e72a88a931d00024bc59f202a17226583f685dc242c9f2dcfae09856a6c0da2d"),
        ];
        using var cipher = new AesCtrTransform(key, iv);
        foreach ((long block, string expected) in vectors)
        {
            byte[] encrypted = new byte[plaintext.Length];
            cipher.Transform(block * 16, plaintext, encrypted);
            Require(Convert.ToHexString(encrypted).Equals(expected, StringComparison.OrdinalIgnoreCase),
                $"AES-CTR block {block} did not match the fixed vector.");
            byte[] decrypted = new byte[plaintext.Length];
            cipher.Transform(block * 16, encrypted, decrypted);
            Require(decrypted.AsSpan().SequenceEqual(plaintext), $"AES-CTR block {block} was not reversible.");
        }

        // CDN parts are decrypted in place; the keystream must not be disturbed by aliasing.
        byte[] aliased = (byte[])plaintext.Clone();
        cipher.Transform(0, aliased, aliased);
        Require(Convert.ToHexString(aliased).Equals(vectors[0].Ciphertext, StringComparison.OrdinalIgnoreCase),
            "In-place AES-CTR changed the first vector.");

        // Absolute counters: splitting a part at a block boundary must not change the keystream.
        byte[] whole = new byte[32];
        cipher.Transform(16, plaintext.AsSpan(0, 32), whole);
        byte[] firstHalf = new byte[16];
        byte[] secondHalf = new byte[16];
        cipher.Transform(16, plaintext.AsSpan(0, 16), firstHalf);
        cipher.Transform(32, plaintext.AsSpan(16, 16), secondHalf);
        Require(whole.AsSpan(0, 16).SequenceEqual(firstHalf) && whole.AsSpan(16).SequenceEqual(secondHalf),
            "A split part used a relative instead of an absolute counter.");

        Throws<ArgumentException>(() => new AesCtrTransform(key.AsSpan(0, 16), iv), "A short CDN key was accepted.");
        Throws<ArgumentException>(() => new AesCtrTransform(key, iv.AsSpan(0, 8)), "A short CDN IV was accepted.");
    }

    private static void CheckFileReferences()
    {
        var document = new Document
        {
            Id = 7,
            AccessHash = 9,
            FileReference = [1, 2, 3],
            Size = 12345,
            DcId = 4,
            Thumbs = [new PhotoSize { Type = "m", Size = 999 }],
        };
        MediaFileReference full = MediaFileReference.ForDocument(document);
        var fullLocation = (InputDocumentFileLocation)full.Location;
        Require(fullLocation.Id == 7 && fullLocation.AccessHash == 9 && fullLocation.ThumbSize.Length == 0,
            "The document location was built incorrectly.");
        Require(full.TotalSize == 12345 && full.FileDcId == 4, "The document length or DC was lost.");
        MediaFileReference thumbnail = MediaFileReference.ForDocument(document, "m");
        Require(((InputDocumentFileLocation)thumbnail.Location).ThumbSize == "m" && thumbnail.TotalSize == 999,
            "The document thumbnail location was built incorrectly.");
        Throws<ArgumentException>(() => MediaFileReference.ForDocument(document, "x"),
            "An unknown document thumbnail was accepted.");
        Throws<ArgumentException>(() => MediaFileReference.ForDocument(new DocumentEmpty { Id = 1 }),
            "An empty document produced a file reference.");

        var photo = new Photo
        {
            Id = 5,
            AccessHash = 6,
            FileReference = [3],
            DcId = 2,
            Sizes =
            [
                new PhotoSize { Type = "s", Size = 10 },
                new PhotoSizeProgressive { Type = "p", Sizes = [1, 2, 3] },
                new PhotoCachedSize { Type = "c", Bytes = new byte[7] },
            ],
        };
        MediaFileReference largest = MediaFileReference.ForPhoto(photo);
        Require(((InputPhotoFileLocation)largest.Location).ThumbSize == "s" && largest.TotalSize == 10,
            "The largest server-side photo size was not selected.");
        MediaFileReference progressive = MediaFileReference.ForPhoto(photo, "p");
        Require(((InputPhotoFileLocation)progressive.Location).ThumbSize == "p" && progressive.TotalSize == 3,
            "A progressive photo size was not selected.");
        Throws<ArgumentException>(() => MediaFileReference.ForPhoto(photo, "c"),
            "A client-side cached photo size was treated as a downloadable file.");
        Throws<ArgumentException>(() => MediaFileReference.ForPhoto(photo, "z"), "An unknown photo size was accepted.");

        var peerPhoto = MediaFileReference.ForPeerPhoto(new InputPeerUser { UserId = 1, AccessHash = 2 }, 77, big: true);
        Require(((InputPeerPhotoFileLocation)peerPhoto.Location).PhotoId == 77 && peerPhoto.TotalSize is null,
            "The peer photo location was built incorrectly.");

        MediaFileReference refreshed = MediaFileReference.ForDocument(document);
        MediaFileReference.EnsureSameFile(full, refreshed);
        Throws<MediaFileReferenceException>(() => MediaFileReference.EnsureSameFile(full,
            MediaFileReference.ForDocument(new Document { Id = 8, AccessHash = 9, Size = 1, DcId = 4 })),
            "A refresh pointing at another document was accepted.");
        Throws<MediaFileReferenceException>(() => MediaFileReference.EnsureSameFile(full,
            MediaFileReference.ForDocument(document, "m")),
            "A refresh pointing at another thumbnail was accepted.");

        MediaFileReference withRefresh = full.WithRefresh(static _ => ValueTask.FromResult<MediaFileReference>(null!));
        Require(withRefresh.CanRefresh && ReferenceEquals(withRefresh.Origin, full),
            "The refresh callback was not tied to the original reference.");
    }

    private static void CheckOptions()
    {
        MediaTransferOptions.Default.Validate();
        Throws<ArgumentOutOfRangeException>(() => new MediaTransferOptions { UploadPartSize = 1000 }.Validate(),
            "An invalid upload part size passed validation.");
        Throws<ArgumentOutOfRangeException>(() => new MediaTransferOptions { DownloadChunkSize = 6144 }.Validate(),
            "An invalid download chunk passed validation.");
        Throws<ArgumentOutOfRangeException>(() => new MediaTransferOptions { MaxInFlight = 0 }.Validate(),
            "Zero in-flight requests passed validation.");
        Throws<ArgumentOutOfRangeException>(() => new MediaTransferOptions { Timeout = TimeSpan.Zero }.Validate(),
            "A zero RPC timeout passed validation.");
    }

    private static byte[] Fill(int start, int length)
    {
        byte[] result = new byte[length];
        for (int index = 0; index < length; index++)
            result[index] = (byte)(start + index);
        return result;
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
