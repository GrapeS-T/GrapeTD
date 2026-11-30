using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading.Channels;

namespace GrapeTD.Calls.NTgCalls;

/// <summary>One decoded incoming frame. Data contains tightly packed I420 planes in Y, U, V order.</summary>
public readonly record struct NTgCallsVideoFrame(long CallId, uint Ssrc, bool Presentation,
    ushort Width, ushort Height, int RotationDegrees, ReadOnlyMemory<byte> Data);

public sealed partial class NTgCallsEngine
{
    private const int MaxVideoFrameBytes = 16 * 1024 * 1024;
    private Channel<NTgCallsVideoFrame>? _videoFrames;

    /// <summary>Reads the next decoded frame. Slow consumers may miss frames; use one reader to demultiplex calls.</summary>
    public ValueTask<NTgCallsVideoFrame> ReadVideoFrameAsync(CancellationToken cancellationToken = default)
    {
        EnsureActive();
        var frames = _videoFrames ?? throw new InvalidOperationException("Enable NTgCallsMediaOptions.ReceiveVideo first.");
        return frames.Reader.ReadAsync(cancellationToken);
    }

    private unsafe void EnableVideoReception(IntPtr userData)
    {
        _videoFrames = Channel.CreateBounded<NTgCallsVideoFrame>(new BoundedChannelOptions(4)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
        });
        var callback = (IntPtr)(delegate* unmanaged[Cdecl]<IntPtr, long, int, int, NTgCallsNative.NtgFrame*, nuint,
            IntPtr, void>)&OnFrames;
        NTgCallsNative.ThrowIfFailed(NTgCallsNative.OnFramesCallback(_instance, callback, userData),
            "ntg_on_frames_callback");
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnFrames(IntPtr handle, long key, int mode, int device,
        NTgCallsNative.NtgFrame* frames, nuint count, IntPtr userData)
    {
        // Ignore capture callbacks and audio. Do not call application code on the native media thread.
        var engine = FromHandle(userData);
        if (engine?._videoFrames is not { } queue || Volatile.Read(ref engine._disposed) ||
            mode != 1 || device is not (2 or 3) || frames is null ||
            !engine.TryFind(key, out var session) || session is null)
            return;

        // The queue can only retain four items. Skip older frames in an oversized batch before copying.
        for (nuint i = count > 4 ? count - 4 : 0; i < count; i++)
        {
            ref readonly var frame = ref frames[i];
            int width = frame.Metadata.Width;
            int height = frame.Metadata.Height;
            long bytes = (long)width * height + 2L * ((width + 1) / 2) * ((height + 1) / 2);
            if (frame.Data is null || width == 0 || height == 0 || bytes > MaxVideoFrameBytes ||
                frame.Length != (nuint)bytes || (uint)frame.Metadata.Rotation > 3 || (ulong)frame.Ssrc > uint.MaxValue)
                continue;

            // The native memory is valid only until this callback returns.
            queue.Writer.TryWrite(new NTgCallsVideoFrame(session.CallId, (uint)frame.Ssrc, device == 3,
                (ushort)width, (ushort)height, frame.Metadata.Rotation * 90,
                new ReadOnlySpan<byte>(frame.Data, (int)bytes).ToArray()));
        }
    }
}
