using System.Runtime.InteropServices;
using System.Text;
using Reloaded.Hooks.Definitions;
using Reloaded.Hooks.Definitions.Enums;

namespace p3rpc.rtssfix;

/// <summary>
/// Installs a pure-native x64 hook on GetModuleHandleA so RTSS's InjectionIgnoreTriggers
/// check does not abort hooking when Reloaded-II mods map PresentationFramework.dll.
/// Pure native ASM avoids CLR/GC transitions under the Windows OS loader lock (DllMain).
/// </summary>
public sealed class RtssOverlayFix : IDisposable
{
    private const string DummyModuleName = "__p3r_rtss_bypass__.dll";

    // Matches RTSS ProfileTemplates\Global [Hooking] InjectionIgnoreTriggers (lowercase ASCII).
    private static readonly string[] IgnoredTriggerModules =
    [
        "presentationframework.dll",
        "presentationframework.ni.dll",
        "microsoft.winui.dll",
    ];

    private readonly IAsmHook _hook;
    private IntPtr _nativeStrings;
    private bool _disposed;

    public string TargetModule { get; }
    public nint TargetAddress { get; }

    public RtssOverlayFix(IReloadedHooks hooks)
    {
        ArgumentNullException.ThrowIfNull(hooks);

        (TargetModule, TargetAddress) = ResolveGetModuleHandleA();
        if (TargetAddress == 0)
            throw new InvalidOperationException("Failed to resolve kernelbase.dll!GetModuleHandleA.");

        ValidatePrologueIsNotRipThunk(TargetAddress);

        var (buffer, dummyAddr, tableAddr) = AllocateNativeStrings();
        _nativeStrings = buffer;

        try
        {
            // Pure-native x64 filter executed before GetModuleHandleA's prologue.
            // Uses only Windows x64 ABI volatile registers (rax, rdx, r8, r9, r10).
            var asm = new List<string>
            {
                "use64",
                "test rcx, rcx",
                "jz done",
                // Fast-path: reject unless first ASCII char matches any configured trigger prefix.
                "mov al, byte [rcx]",
                "or al, 0x20",
            };

            byte[] fastPathPrefixes = IgnoredTriggerModules
                .Select(m => (byte)char.ToLowerInvariant(m[0]))
                .Distinct()
                .ToArray();

            for (int i = 0; i < fastPathPrefixes.Length; i++)
            {
                asm.Add($"cmp al, 0x{fastPathPrefixes[i]:X2}");
                asm.Add(i < fastPathPrefixes.Length - 1 ? "je scan_start" : "jne done");
            }

            asm.AddRange(
            [
                "scan_start:",
                $"mov r8, 0x{tableAddr:X}",

                "next_candidate:",
                "cmp byte [r8], 0",
                "je done",
                "mov r9, rcx",
                "mov r10, r8",

                "cmp_loop:",
                "mov al, byte [r9]",
                "mov dl, byte [r10]",
                "cmp al, 0x41",
                "jb no_lower",
                "cmp al, 0x5A",
                "ja no_lower",
                "add al, 0x20",

                "no_lower:",
                "cmp al, dl",
                "jne mismatch",
                "test dl, dl",
                "jz matched",
                "inc r9",
                "inc r10",
                "jmp cmp_loop",

                "mismatch:",
                "mov r8, r10",
                "skip_null:",
                "cmp byte [r8], 0",
                "je advance_past_null",
                "inc r8",
                "jmp skip_null",
                "advance_past_null:",
                "inc r8",
                "jmp next_candidate",

                "matched:",
                $"mov rcx, 0x{dummyAddr:X}",

                "done:",
            ]);

            _hook = hooks.CreateAsmHook(asm.ToArray(), (long)TargetAddress, AsmHookBehaviour.ExecuteFirst).Activate();
        }
        catch
        {
            Marshal.FreeHGlobal(_nativeStrings);
            _nativeStrings = IntPtr.Zero;
            throw;
        }
    }

    public void Enable()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _hook.Enable();
    }

    public void Disable()
    {
        if (_disposed) return;
        _hook.Disable();
    }

    public static bool IsRtssAlreadyLoaded() => GetModuleHandleW("RTSSHooks64.dll") != 0;

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _hook.Disable();
        // shortcut: keep unmanaged string buffer allocated after Disable() rather than synchronizing in-flight native callers; safe because Reloaded-II mods do not unload.
    }

    private static (string Module, nint Address) ResolveGetModuleHandleA()
    {
        // Hook kernelbase.dll directly: kernel32!GetModuleHandleA is a 7-byte RIP-relative JMP thunk
        // into kernelbase that cannot be safely copied verbatim by CreateAsmHook.
        nint kernelBase = GetModuleHandleW("kernelbase.dll");
        if (kernelBase != 0)
        {
            nint addr = GetProcAddress(kernelBase, "GetModuleHandleA");
            if (addr != 0) return ("kernelbase.dll", addr);
        }

        return (string.Empty, 0);
    }

    private static void ValidatePrologueIsNotRipThunk(nint address)
    {
        byte b0 = Marshal.ReadByte(address, 0);
        byte b1 = Marshal.ReadByte(address, 1);
        byte b2 = Marshal.ReadByte(address, 2);

        if ((b0 == 0xFF && b1 == 0x25) || (b0 == 0x48 && b1 == 0xFF && b2 == 0x25))
            throw new InvalidOperationException($"Refusing to hook RIP-relative jump thunk at 0x{address:X}.");
    }

    private static (IntPtr Buffer, ulong DummyAddr, ulong TableAddr) AllocateNativeStrings()
    {
        var dummyBytes = Encoding.ASCII.GetBytes(DummyModuleName + "\0");
        var tableBuilder = new List<byte>();
        foreach (var name in IgnoredTriggerModules)
        {
            tableBuilder.AddRange(Encoding.ASCII.GetBytes(name));
            tableBuilder.Add(0);
        }
        tableBuilder.Add(0); // double-null terminator for table end
        var tableBytes = tableBuilder.ToArray();

        int tableOffset = (dummyBytes.Length + 7) & ~7;
        IntPtr buffer = Marshal.AllocHGlobal(tableOffset + tableBytes.Length);
        Marshal.Copy(dummyBytes, 0, buffer, dummyBytes.Length);
        Marshal.Copy(tableBytes, 0, buffer + tableOffset, tableBytes.Length);

        return (buffer, (ulong)buffer, (ulong)(buffer + tableOffset));
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint GetModuleHandleW(string lpModuleName);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true, SetLastError = true)]
    private static extern nint GetProcAddress(nint hModule, string procName);
}
