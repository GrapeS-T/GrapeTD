namespace GrapeTD.Crypto;

/// <summary>
/// Client proof for <c>auth.checkPassword</c>, represented as
/// <c>inputCheckPasswordSRP#d27ff082</c>.
/// </summary>
/// <remarks>
/// The proof contains only public values; the password and its derived secrets never leave
/// <see cref="Srp.ComputeProof"/>. The arrays are owned by the caller and are not reused.
/// </remarks>
public sealed class SrpProof
{
    internal SrpProof(long srpId, byte[] a, byte[] m1)
    {
        SrpId = srpId;
        A = a;
        M1 = m1;
    }

    /// <summary>Value for <c>inputCheckPasswordSRP.srp_id</c>.</summary>
    public long SrpId { get; }

    /// <summary>Client public value <c>A</c>, 256 bytes big-endian, for <c>inputCheckPasswordSRP.A</c>.</summary>
    public byte[] A { get; }

    /// <summary>Client proof <c>M1</c>, 32 bytes, for <c>inputCheckPasswordSRP.M1</c>.</summary>
    public byte[] M1 { get; }
}
