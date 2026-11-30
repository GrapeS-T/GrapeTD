using GrapeTD.Transport;

namespace GrapeTD.MtProto;

/// <summary>One received frame body whose lifetime the session controls.</summary>
internal interface ISessionFrame : IDisposable
{
    ReadOnlyMemory<byte> Memory { get; }
}

/// <summary>The single-link seam the actor uses; production wraps <see cref="TransportLink"/>.</summary>
internal interface ISessionLink : IDisposable
{
    ValueTask SendAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken);

    ValueTask<ISessionFrame> ReceiveAsync(CancellationToken cancellationToken);
}

/// <summary>Adapts the public transport to the internal seam without changing ownership.</summary>
internal sealed class TransportSessionLink : ISessionLink
{
    private readonly TransportLink _link;
    private int _disposed;

    internal TransportSessionLink(TransportLink link)
    {
        ArgumentNullException.ThrowIfNull(link);
        _link = link;
    }

    public ValueTask SendAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken) =>
        _link.SendAsync(payload, cancellationToken);

    public async ValueTask<ISessionFrame> ReceiveAsync(CancellationToken cancellationToken) =>
        new LeaseFrame(await _link.ReceiveAsync(cancellationToken).ConfigureAwait(false));

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
            _link.Dispose();
    }

    private sealed class LeaseFrame : ISessionFrame
    {
        private readonly FrameLease _lease;

        internal LeaseFrame(FrameLease lease) => _lease = lease;

        public ReadOnlyMemory<byte> Memory => _lease.Memory;

        public void Dispose() => _lease.Dispose();
    }
}
