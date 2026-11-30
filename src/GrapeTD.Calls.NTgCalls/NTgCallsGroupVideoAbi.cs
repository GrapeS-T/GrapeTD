using System.Runtime.InteropServices;
using GrapeTD.Client.Calls;

namespace GrapeTD.Calls.NTgCalls;

internal static unsafe partial class NTgCallsNative
{
    /// <summary>Mirror of <c>ntg_ssrc_group</c>; the arrays and the string stay owned by the caller.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct NtgSsrcGroup
    {
        internal IntPtr Semantics;
        internal IntPtr Ssrcs;
        internal nuint SsrcsLength;
    }

    [LibraryImport(LibraryName, EntryPoint = "ntg_add_incoming_video")]
    internal static partial int AddIncomingVideo(IntPtr handle, long chatId, long userId, IntPtr endpoint,
        NtgSsrcGroup* ssrcGroups, nuint ssrcGroupsLength, uint* result);

    [LibraryImport(LibraryName, EntryPoint = "ntg_remove_incoming_video")]
    internal static partial int RemoveIncomingVideo(IntPtr handle, long chatId, IntPtr endpoint, byte* result);
}

/// <summary>
/// Owns the unmanaged <c>ntg_ssrc_group</c> array, its SSRC arrays, and the semantics strings for
/// one <c>ntg_add_incoming_video</c> call.
/// </summary>
internal sealed unsafe class NTgCallsSsrcGroupBuffer : IDisposable
{
    private readonly List<IntPtr> _allocations = [];
    private IntPtr _block;
    private readonly int _count;

    internal NTgCallsSsrcGroupBuffer(IReadOnlyList<GroupCallVideoSourceGroup> groups)
    {
        ArgumentNullException.ThrowIfNull(groups);
        _count = groups.Count;
        _block = Marshal.AllocCoTaskMem(sizeof(NTgCallsNative.NtgSsrcGroup) * Math.Max(1, groups.Count));
        var native = (NTgCallsNative.NtgSsrcGroup*)_block;
        for (int i = 0; i < groups.Count; ++i)
        {
            GroupCallVideoSourceGroup group = groups[i];
            IntPtr semantics = Marshal.StringToCoTaskMemUTF8(group.Semantics);
            _allocations.Add(semantics);
            IReadOnlyList<uint> sources = group.Sources;
            IntPtr ssrcs = Marshal.AllocCoTaskMem(sizeof(uint) * Math.Max(1, sources.Count));
            _allocations.Add(ssrcs);
            Span<uint> destination = new((void*)ssrcs, sources.Count);
            for (int j = 0; j < destination.Length; ++j)
                destination[j] = sources[j];
            native[i] = new NTgCallsNative.NtgSsrcGroup
            {
                Semantics = semantics,
                Ssrcs = ssrcs,
                SsrcsLength = (nuint)sources.Count,
            };
        }
    }

    internal NTgCallsNative.NtgSsrcGroup* Pointer => (NTgCallsNative.NtgSsrcGroup*)_block;

    internal int Count => _count;

    public void Dispose()
    {
        foreach (IntPtr allocation in _allocations)
            Marshal.FreeCoTaskMem(allocation);
        _allocations.Clear();
        if (_block != IntPtr.Zero)
        {
            Marshal.FreeCoTaskMem(_block);
            _block = IntPtr.Zero;
        }
    }
}
