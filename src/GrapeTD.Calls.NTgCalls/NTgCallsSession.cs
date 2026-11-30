namespace GrapeTD.Calls.NTgCalls;

/// <summary>Routes native callbacks to the managed session that owns one native call key.</summary>
internal interface INTgCallsSession
{
    long Key { get; }
    long CallId { get; }

    void OnConnection(int state, int kind);

    void OnSignaling(byte[] data);

    void OnStreamEnd(int type, int device);

    void OnEmojis(string emojis);

    ValueTask StopAsync();
}
