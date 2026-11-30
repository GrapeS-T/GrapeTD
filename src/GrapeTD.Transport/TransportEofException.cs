namespace GrapeTD.Transport;

/// <summary>
/// The peer closed the TCP Intermediate connection before a complete frame arrived.
/// </summary>
public sealed class TransportEofException : EndOfStreamException
{
    internal TransportEofException(bool partialFrame)
        : base(partialFrame
            ? "The peer closed the connection inside a TCP Intermediate frame."
            : "The peer closed the connection between TCP Intermediate frames.")
    {
        PartialFrame = partialFrame;
    }

    /// <summary>
    /// True when at least one byte of the current frame (its header or body) had been received;
    /// false for a clean end of stream at a frame boundary.
    /// </summary>
    public bool PartialFrame { get; }
}
