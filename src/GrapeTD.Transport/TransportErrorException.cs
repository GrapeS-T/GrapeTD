namespace GrapeTD.Transport;

/// <summary>An error reported by the peer in a four-byte MTProto transport payload.</summary>
public sealed class TransportErrorException(int wireCode) : IOException($"MTProto transport error {wireCode}.")
{
    /// <summary>The negative signed value received from the peer.</summary>
    public int WireCode { get; } = wireCode;
}
