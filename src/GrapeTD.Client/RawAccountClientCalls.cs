using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

public sealed partial class RawAccountClient
{
    /// <summary>Clock shared with call signaling; call managers created without an explicit clock use it.</summary>
    internal TimeProvider CallTimeProvider => _options.TimeProvider;

    /// <summary>Merges entities returned by phone.* results into the account peer store.</summary>
    internal void MergeCallPeers(UserBase[] users, ChatBase[] chats) => MergePeers(users, chats);
}
