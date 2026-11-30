namespace GrapeTD.Storage;

/// <summary>
/// Consumer-confirmed global update cursor. These values describe the last point the application
/// accepted, not the last packet the engine received.
/// </summary>
public readonly record struct GlobalCheckpoint(int Pts, int Qts, int Seq, int Date, bool HasGap = false)
{
    /// <summary>A cursor that has not been confirmed yet.</summary>
    public static GlobalCheckpoint Empty => default;
}
