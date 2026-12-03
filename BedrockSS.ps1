<#
    BEDROCK SS - Screenshare Inspection Tool (terminal edition)
    Publisher: Malasca

    Read-only inspection. This tool never modifies, deletes, uploads or executes anything
    belonging to the inspected player. It writes only its own settings
    (%LOCALAPPDATA%\BedrockSS) and the evidence reports you choose to save.
    It does not collect passwords, cookies, browser data or personal documents.
#>

param(
    [string]$Task = '',
    [string]$ResultFile = '',
    [string]$AuthFile = '',
    [switch]$Auto,
    [switch]$OwnerSetup,
    [switch]$OwnerRestore
)

Set-StrictMode -Version 1.0
$ErrorActionPreference = 'Stop'

$script:Version   = '2.5.0'
$script:DbVersion = '2026.11.10'
$script:Publisher = 'Malasca'
$script:SelfPath  = ''
if ($PSCommandPath) { $script:SelfPath = $PSCommandPath }

$script:DataDir    = Join-Path $env:LOCALAPPDATA 'BedrockSS'
$script:ConfigPath = Join-Path $script:DataDir 'config.json'

# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------
$script:Cfg          = $null
$script:Findings     = New-Object System.Collections.ArrayList
$script:Observations = New-Object System.Collections.ArrayList
$script:Errors       = New-Object System.Collections.ArrayList
$script:Log          = New-Object System.Collections.ArrayList
$script:ModResults   = New-Object System.Collections.ArrayList
$script:SigCache     = @{}
$script:HashCache    = @{}
$script:SeenFiles    = New-Object 'System.Collections.Generic.Dictionary[string,bool]'
$script:SeenModules  = New-Object 'System.Collections.Generic.Dictionary[string,bool]'
$script:Mod          = $null
$script:Busy         = $false
$script:CancelAll    = $false
$script:NextId       = 1
$script:LastScan     = $null
$script:RunStart     = 0
$script:RunErrStart  = 0
$script:RunId          = 1
$script:MemoryDenied   = $false
$script:LastReportBase = ''
$script:Coverage = New-Object System.Collections.ArrayList
$script:Events = New-Object System.Collections.ArrayList
$script:AllowedClientLoaded = $false
$script:LastRows     = @()
$script:LastCols     = @()
$script:McVer        = ''
$script:NativeOk     = $false
$script:UseAnsi      = $false
$script:W            = 100
$script:G            = @{}
$script:HistRecs     = @()
$script:ProcSnap     = $null
$script:ModSet       = $null
$script:ExitCache    = $null
$script:McSess       = $null
$script:PfTimes      = @{}
$script:PfNative     = $false
$script:ScanTitle      = ''
$script:ScanStatus     = ''

$script:UserDirs    = @('\Downloads\', '\Temp\', '\Desktop\', '\AppData\', '\Documents\', '\Users\Public\', '\ProgramData\', '\OneDrive\')
$script:GameDirs    = @('\WindowsApps\Microsoft.Minecraft', '\WindowsApps\Microsoft.GamingServices', '\XboxGames\Minecraft')
$script:SuspectDirs = @('\Downloads\', '\Desktop\', '\Temp\', '\Users\Public\')

# Indicator weights. Class rules (see Update-Finding):
#   HIGH       = known-bad hash, OR score >= 70 with at least two independent indicator kinds
#   SUSPICIOUS = score >= 30
#   CLEAN      = below threshold (kept as an observation)
# "Unsigned" or "unfamiliar" alone can never reach SUSPICIOUS.
$script:Weights = @{
    KnownHash = 100; KnownName = 40; MappedPE = 60; MissingOnDisk = 50; BadSignature = 35
    Unsigned = 15; UserFolder = 15; UnknownPublisher = 5; ScriptInGameData = 30; DllInGameData = 30
    InjectorTrace = 40; TraceCleared = 30; Impostor = 60; OddLocation = 15
    StringCluster = 30; ObfuscatedString = 20; ClientString = 40
}
$script:KindMap = @{
    LoadedInProcess = @('Association', 'strong'); InGameDirectory = @('Association', 'moderate'); McReferences = @('Association', 'moderate')
    McProcessReference = @('Association', 'moderate'); ModMetadata = @('Association', 'strong')
    DllInGameData = @('Association', 'moderate'); ScriptInGameData = @('Association', 'moderate')
    KnownHash = @('Identity', 'strong'); KnownName = @('Identity', 'weak'); ClientString = @('Identity', 'moderate')
    StringCluster = @('Capability', 'moderate'); CheatClassCluster = @('Capability', 'moderate'); HooksMcInternals = @('Capability', 'moderate')
    InjectsIntoMinecraft = @('Capability', 'moderate'); MappedPE = @('Capability', 'moderate'); InjectionImports = @('Capability', 'weak')
    JavaAgentFromTemp = @('Capability', 'moderate'); IdentityMismatch = @('Capability', 'moderate')
    InjectorTrace = @('Trace', 'weak')
    Unsigned = @('Anomaly', 'weak'); UserFolder = @('Anomaly', 'weak'); OddLocation = @('Anomaly', 'weak'); UnknownPublisher = @('Anomaly', 'weak')
    BadSignature = @('Anomaly', 'moderate'); MissingOnDisk = @('Anomaly', 'moderate'); ObfuscatedString = @('Anomaly', 'weak'); Packed = @('Anomaly', 'weak')
    HiddenFile = @('Anomaly', 'weak'); DuplicateRenamed = @('Anomaly', 'weak'); JavaAutomation = @('Capability', 'weak')
    Impostor = @('Anomaly', 'strong'); DisguisedExtension = @('Anomaly', 'moderate'); HashMismatchReference = @('Anomaly', 'strong'); TraceCleared = @('Anomaly', 'moderate')
    ScannerContext = @('Context', 'strong'); TrustedReference = @('Legit', 'strong')
}
$script:VerdictLabel = @{ CONFIRMED = 'Confirmed Detection'; HIGH = 'High Confidence'; SUSPICIOUS = 'Suspicious'; REVIEW = 'Needs Manual Review'; LEGIT = 'Verified Legitimate'; UNRELATED = 'Unrelated to Minecraft'; UNKNOWN = 'Unknown' }
$script:VerdictShort = @{ CONFIRMED = 'CONFIRMED'; HIGH = 'HIGH'; SUSPICIOUS = 'SUSPICIOUS'; REVIEW = 'REVIEW'; LEGIT = 'LEGIT'; UNRELATED = 'UNRELATED'; UNKNOWN = 'UNKNOWN' }
$script:KindTitle = @{
    KnownHash        = 'Known-bad file hash'
    KnownName        = 'Known client/injector name'
    MappedPE         = 'Manually mapped PE image in memory'
    MissingOnDisk    = 'Loaded module missing from disk'
    BadSignature     = 'Invalid digital signature'
    Unsigned         = 'Unsigned file'
    UserFolder       = 'Loaded from user-writable folder'
    UnknownPublisher = 'Unrecognized publisher'
    ScriptInGameData = 'Lua script in Bedrock data folder'
    DllInGameData    = 'DLL in Bedrock data folder'
    InjectorTrace    = 'Injector/client execution trace'
    TraceCleared     = 'Execution traces missing'
    Impostor         = 'Name matches allowed client but not verified'
    OddLocation      = 'Loaded from outside standard install locations'
    StringCluster    = 'Cluster of cheat-related strings'
    ObfuscatedString = 'Cheat-related strings hidden by encoding'
    ClientString     = 'Known client name found in memory/file contents'
}
$script:KindSteps = @{
    KnownHash        = 'Confirm the hash independently (Get-FileHash) and check the entry label under Settings > Known indicator database.'
    KnownName        = 'Check where the file came from (creation time, download location) and whether it belongs to an allowed client.'
    MappedPE         = 'Keep Minecraft open. Look for an injector or client run just before the game started (Injection Investigation, Recent File Activity). Header-based detection can rarely misfire on legitimate software.'
    MissingOnDisk    = 'Check the Recycle Bin and recently deleted files on screen. A module deleted after loading is unusual.'
    BadSignature     = 'Open the file properties > Digital Signatures on screen and review why validation failed.'
    Unsigned         = 'Unsigned alone is not malicious. Check the product details and where the file came from.'
    UserFolder       = 'Check why a game-loaded DLL lives in a user-writable folder and compare with installed overlays.'
    UnknownPublisher = 'Look up the publisher. If it is legitimate, add it to the allowlist.'
    ScriptInGameData = 'Open the script on screen and read it. Check whether an installed client or launcher places scripts here.'
    DllInGameData    = 'Check the DLL origin and whether it belongs to an allowed client.'
    InjectorTrace    = 'Compare the execution time with when the player launched Minecraft and ask what the tool was.'
    TraceCleared     = 'Check whether the SysMain service was stopped or disabled, and when. Ask the player.'
    Impostor         = 'Compare the DLL hash against the official client release hash.'
    OddLocation      = 'Check why a game-loaded DLL sits outside Windows, Program Files and the game folder.'
    StringCluster    = 'Open the matched file or note the address; several unrelated cheat feature names in one place is a strong lead. Verify the context of the strings.'
    ObfuscatedString = 'Strings stored reversed, Base64 or XOR-encoded are meant to avoid simple scans; check which component contains them.'
    ClientString     = 'Confirm the client name against the allowlist and where it was found.'
}

$script:NewTitles = @{
    LoadedInProcess = 'Loaded in the Minecraft process'; InGameDirectory = 'In the Minecraft directory'; McReferences = 'References Minecraft'
    McProcessReference = 'References the Minecraft process'; ModMetadata = 'Minecraft mod metadata'; HooksMcInternals = 'Hooks Minecraft internals'
    InjectsIntoMinecraft = 'Injects into Minecraft'; InjectionImports = 'Generic injection APIs'; JavaAgentFromTemp = 'Java agent from a user folder'
    IdentityMismatch = 'Mod identity does not match its code'; CheatClassCluster = 'Cheat module classes'; DisguisedExtension = 'Disguised file extension'
    HashMismatchReference = 'Hash differs from the trusted reference'; HiddenFile = 'Hidden file'; DuplicateRenamed = 'Renamed duplicate'; JavaAutomation = 'Java input automation'; ScannerContext = 'Detector/scanner tool'; TrustedReference = 'Trusted reference'; Packed = 'Writable+executable section'
}
foreach ($k in $script:NewTitles.Keys) { $script:KindTitle[$k] = $script:NewTitles[$k] }
$script:NewSteps = @{
    InjectsIntoMinecraft = 'Open the file on screen; injection APIs that also name the Minecraft process are the key evidence.'
    HooksMcInternals = 'Check which Minecraft internal class names the file references and whether the file belongs to an allowed client.'
    McProcessReference = 'The file names the Minecraft process. Combined with capability evidence this links it to the game.'
    DisguisedExtension = 'Open the archive/script contents; a real mod or script should not need a different extension.'
    IdentityMismatch = 'Compare the mod id/name in its metadata with the packages it actually contains and with the official mod.'
    CheatClassCluster = 'Review the module class names; several combat/movement modules in one mod is a cheat-client structure.'
    JavaAgentFromTemp = 'Find out what the agent is for: open the agent JAR and check who put it in that folder.'
}
foreach ($k in $script:NewSteps.Keys) { $script:KindSteps[$k] = $script:NewSteps[$k] }

# v2.3 kinds: auto clickers, click pattern, run history
$script:NewKinds = @{
    AutoClickerTool = @('Identity', 'weak', 30, 'Known auto clicker program', 'Check where the program came from and ask what it was used for. Most servers forbid auto clickers; check your rules.')
    ClickerBehavior = @('Capability', 'moderate', 40, 'Auto-clicker behavior', 'Open the program on screen. One that sends mouse input on a hotkey is an auto clicker or macro, even if its name is harmless.')
    ClickPattern = @('Capability', 'moderate', 35, 'Unnatural click pattern', 'Repeat the click test once or twice and compare with what is visible on screen (CPS counter, running programs). Mouse-software macros can look the same.')
    InGameClicks = @('Association', 'moderate', 10, 'Clicks made in the Minecraft window', 'The clicks were timed while a Minecraft window was in front.')
    DeletedAfterRun = @('Anomaly', 'moderate', 25, 'Ran, then no longer on disk', 'Ask the player what the program was and why it is gone. Compare its last run time with when Minecraft was started and check the Recycle Bin.')
}
foreach ($k in $script:NewKinds.Keys) {
    $nk = $script:NewKinds[$k]
    $script:KindMap[$k] = @($nk[0], $nk[1])
    $script:Weights[$k] = [int]$nk[2]
    $script:KindTitle[$k] = [string]$nk[3]
    $script:KindSteps[$k] = [string]$nk[4]
}

# ---------------------------------------------------------------------------
# Native helpers (memory inspection + terminal VT mode). Read-only APIs only.
# ---------------------------------------------------------------------------
$script:NativeSource = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Runtime.InteropServices;

public static class BssNative {
    [DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int n);
    [DllImport("kernel32.dll")] static extern bool GetConsoleMode(IntPtr h, out uint m);
    [DllImport("kernel32.dll")] static extern bool SetConsoleMode(IntPtr h, uint m);
    public static bool EnableVt() {
        try {
            IntPtr h = GetStdHandle(-11);
            uint m;
            if (!GetConsoleMode(h, out m)) return false;
            if ((m & 4u) != 0) return true;
            return SetConsoleMode(h, m | 4u);
        } catch { return false; }
    }
}

public class StrHit {
    public long Count;
    public long[] Offsets = new long[3];
    public int OffN;
    public int Key = -1;
}

// Multi-pattern string search that also finds reversed, UTF-16, Base64 and
// single-byte-XOR encoded copies of each pattern (read-only, no decoding of the target).
// Pattern code = id*8 + form  (0 plain, 1 utf16, 2 reversed, 3 base64, 4 xor)
public class StrEngine {
    class Auto {
        public int[] go; public int[] fail; public int[] outCode; public int[] outLen;
        public int[] outLast; public int[] outLink; public int states;
    }
    Auto fwd = null;
    Auto dif = null;
    int sf = 0, sd = 0, prev = 0;
    bool hasPrev = false;
    long pos = 0;
    Dictionary<int, StrHit> hits = new Dictionary<int, StrHit>();

    static byte[] Ascii(string s) { return Encoding.ASCII.GetBytes(s); }
    static byte[] Wide(string s) { return Encoding.Unicode.GetBytes(s); }
    static byte[] Lower(byte[] b) {
        byte[] r = new byte[b.Length];
        for (int i = 0; i < b.Length; i++) { int c = b[i]; if (c >= 65 && c <= 90) c += 32; r[i] = (byte)c; }
        return r;
    }
    static byte[] Rev(byte[] b) { byte[] r = (byte[])b.Clone(); Array.Reverse(r); return r; }
    static byte[] Diff(byte[] b) {
        byte[] r = new byte[b.Length - 1];
        for (int i = 0; i < r.Length; i++) r[i] = (byte)((b[i] ^ b[i + 1]) & 0xDF);
        return r;
    }
    static bool Same(byte[] a, byte[] b) {
        if (a.Length != b.Length) return false;
        for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
        return true;
    }

    static Auto BuildAuto(List<byte[]> pats, List<int> codes, List<int> ns, List<int> lasts) {
        int total = 1;
        foreach (byte[] p in pats) total += p.Length;
        Auto a = new Auto();
        a.go = new int[total * 256];
        for (int i = 0; i < a.go.Length; i++) a.go[i] = -1;
        a.fail = new int[total]; a.outCode = new int[total]; a.outLen = new int[total];
        a.outLast = new int[total]; a.outLink = new int[total];
        for (int i = 0; i < total; i++) { a.outCode[i] = -1; a.outLink[i] = -1; }
        int states = 1;
        for (int pi = 0; pi < pats.Count; pi++) {
            byte[] p = pats[pi];
            int st = 0;
            for (int j = 0; j < p.Length; j++) {
                int idx = st * 256 + p[j];
                if (a.go[idx] == -1) { a.go[idx] = states; states++; }
                st = a.go[idx];
            }
            if (a.outCode[st] == -1) {
                a.outCode[st] = codes[pi];
                a.outLen[st] = (ns == null) ? p.Length : ns[pi];
                a.outLast[st] = (lasts == null) ? 0 : lasts[pi];
            }
        }
        int[] queue = new int[states + 1];
        int qh = 0, qt = 0;
        for (int c = 0; c < 256; c++) {
            int t = a.go[c];
            if (t == -1) a.go[c] = 0; else { a.fail[t] = 0; queue[qt++] = t; }
        }
        while (qh < qt) {
            int cur = queue[qh++];
            int f = a.fail[cur];
            a.outLink[cur] = (a.outCode[f] >= 0) ? f : a.outLink[f];
            for (int c2 = 0; c2 < 256; c2++) {
                int t2 = a.go[cur * 256 + c2];
                if (t2 == -1) a.go[cur * 256 + c2] = a.go[f * 256 + c2];
                else { a.fail[t2] = a.go[f * 256 + c2]; queue[qt++] = t2; }
            }
        }
        a.states = states;
        return a;
    }

    void AddD(List<byte[]> dp, List<int> dcode, List<int> dn, List<int> dlast, byte[] orig, int code) {
        dp.Add(Diff(orig)); dcode.Add(code); dn.Add(orig.Length); dlast.Add((int)orig[orig.Length - 1]);
    }

    public int Build(string[] texts) {
        List<byte[]> fp = new List<byte[]>(); List<int> fcode = new List<int>();
        List<byte[]> dp = new List<byte[]>(); List<int> dcode = new List<int>();
        List<int> dn = new List<int>(); List<int> dlast = new List<int>();
        for (int i = 0; i < texts.Length; i++) {
            string t = texts[i];
            if (t == null || t.Length < 4) continue;
            bool ok = true;
            foreach (char ch in t) { if (ch > 126 || ch < 32) { ok = false; break; } }
            if (!ok) continue;
            byte[] a = Ascii(t);
            byte[] al = Lower(a);
            fp.Add(al); fcode.Add(i * 8 + 0);
            fp.Add(Lower(Wide(t))); fcode.Add(i * 8 + 1);
            if (t.Length >= 5) { fp.Add(Rev(al)); fcode.Add(i * 8 + 2); }
            if (t.Length >= 5) {
                for (int k = 0; k < 3; k++) {
                    byte[] padded = new byte[k + a.Length];
                    Array.Copy(a, 0, padded, k, a.Length);
                    string b64 = Convert.ToBase64String(padded);
                    int start = (k * 8 + 5) / 6;
                    int end = ((k + a.Length) * 8) / 6;
                    if (end - start >= 6 && end <= b64.Length) {
                        fp.Add(Lower(Ascii(b64.Substring(start, end - start)))); fcode.Add(i * 8 + 3);
                    }
                }
            }
            if (t.Length >= 7) {
                // XOR forms are matched case-insensitively: the 0x20 case bit is masked out of the byte-difference stream
                AddD(dp, dcode, dn, dlast, al, i * 8 + 4);
                AddD(dp, dcode, dn, dlast, Lower(Wide(t)), i * 8 + 4);
            }
        }
        fwd = BuildAuto(fp, fcode, null, null);
        dif = BuildAuto(dp, dcode, dn, dlast);
        return fp.Count + dp.Count;
    }

    public void BeginSegment(long baseOffset) {
        sf = 0; sd = 0; hasPrev = false; prev = 0; pos = baseOffset - 1;
    }

    void Hit(int code, long start, int key) {
        StrHit h;
        if (!hits.TryGetValue(code, out h)) { h = new StrHit(); h.Key = key; hits[code] = h; }
        h.Count++;
        if (h.OffN < 3) { h.Offsets[h.OffN] = start; h.OffN++; }
    }

    public void Feed(byte[] buf, int len) {
        if (fwd == null || dif == null) return;
        int[] gf = fwd.go;
        int[] gd = dif.go;
        for (int i = 0; i < len; i++) {
            int b = buf[i];
            pos++;
            int c = (b >= 65 && b <= 90) ? b + 32 : b;
            sf = gf[sf * 256 + c];
            int o = (fwd.outCode[sf] >= 0) ? sf : fwd.outLink[sf];
            while (o >= 0) {
                Hit(fwd.outCode[o], pos - fwd.outLen[o] + 1, -1);
                o = fwd.outLink[o];
            }
            if (hasPrev) {
                int d = (prev ^ b) & 0xDF;
                sd = gd[sd * 256 + d];
                int o2 = (dif.outCode[sd] >= 0) ? sd : dif.outLink[sd];
                while (o2 >= 0) {
                    int key = b ^ dif.outLast[o2];
                    if (key != 0 && key != 0x20) Hit(dif.outCode[o2], pos - dif.outLen[o2] + 1, key);
                    o2 = dif.outLink[o2];
                }
            }
            prev = b; hasPrev = true;
        }
    }

    public void Clear() { hits.Clear(); }

    public string[] Results() {
        List<string> r = new List<string>();
        foreach (KeyValuePair<int, StrHit> kv in hits) {
            StrHit h = kv.Value;
            StringBuilder sb = new StringBuilder();
            sb.Append(kv.Key).Append('|').Append(h.Count).Append('|');
            for (int i = 0; i < h.OffN; i++) { if (i > 0) sb.Append(';'); sb.Append(h.Offsets[i].ToString("X")); }
            sb.Append('|').Append(h.Key);
            r.Add(sb.ToString());
        }
        return r.ToArray();
    }

    public long ScanFile(string path, long maxBytes) {
        long total = 0;
        try {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
                byte[] buf = new byte[1 << 20];
                BeginSegment(0);
                int n;
                while (total < maxBytes && (n = fs.Read(buf, 0, buf.Length)) > 0) { Feed(buf, n); total += n; }
            }
        } catch { }
        return total;
    }

    public void ScanBytes(byte[] data) { BeginSegment(0); Feed(data, data.Length); }
}

public class MemProbe {
    [StructLayout(LayoutKind.Sequential)]
    struct MBI {
        public IntPtr BaseAddress; public IntPtr AllocationBase; public uint AllocationProtect;
        public ushort PartitionId; public UIntPtr RegionSize; public uint State; public uint Protect; public uint Type;
    }
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint a, bool i, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] static extern UIntPtr VirtualQueryEx(IntPtr h, IntPtr a, out MBI m, UIntPtr l);
    [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(IntPtr h, IntPtr a, byte[] b, UIntPtr s, out UIntPtr r);

    IntPtr h = IntPtr.Zero;
    List<long[]> cand = new List<long[]>();
    List<long[]> allocs = new List<long[]>();
    public int RwxCount = 0;
    public int RegionCount = 0;

    static bool IsExec(uint p) { return (p & 0xF0u) != 0; }

    public int Open(int pid) {
        h = OpenProcess(0x0410u, false, pid);
        if (h == IntPtr.Zero) return Marshal.GetLastWin32Error();
        return 0;
    }

    public int Collect() {
        cand.Clear(); allocs.Clear(); RwxCount = 0; RegionCount = 0;
        if (h == IntPtr.Zero) return 0;
        List<long[]> regs = new List<long[]>();
        Dictionary<long, long[]> amap = new Dictionary<long, long[]>();
        List<long> order = new List<long>();
        long addr = 0;
        UIntPtr len = (UIntPtr)(uint)Marshal.SizeOf(typeof(MBI));
        while (addr >= 0 && addr < 0x7FFFFFFF0000L) {
            MBI m;
            if (VirtualQueryEx(h, (IntPtr)addr, out m, len) == UIntPtr.Zero) break;
            long size = (long)(ulong)m.RegionSize;
            long rb = m.BaseAddress.ToInt64();
            RegionCount++;
            if (m.State == 0x1000u && m.Type != 0x1000000u) {
                long ab = m.AllocationBase.ToInt64();
                regs.Add(new long[] { rb, ab, size, (long)m.Protect, (long)m.Type });
                if (m.Protect == 0x40u && m.Type == 0x20000u && size >= 0x10000) RwxCount++;
                long[] am;
                if (!amap.TryGetValue(ab, out am)) { am = new long[] { ab, 0, 0, 0 }; amap[ab] = am; order.Add(ab); }
                long span = (rb + size) - ab;
                if (span > am[1]) am[1] = span;
                if (IsExec(m.Protect)) am[2] = 1;
                if (m.Type == 0x20000u) am[3] = 1;
            }
            long next = rb + size;
            if (next <= addr) break;
            addr = next;
        }
        Dictionary<long, bool> exec = new Dictionary<long, bool>();
        foreach (long[] r in regs) { if (IsExec((uint)r[3])) exec[r[1]] = true; }
        foreach (long[] r in regs) { if (r[0] == r[1] && exec.ContainsKey(r[1])) cand.Add(r); }
        foreach (long k in order) allocs.Add(amap[k]);
        return cand.Count;
    }

    public int AllocCount() { return allocs.Count; }
    public long[] GetAlloc(int i) { return allocs[i]; }

    public string Check(int i) {
        if (h == IntPtr.Zero || i < 0 || i >= cand.Count) return null;
        long[] r = cand[i];
        byte[] buf = new byte[0x400];
        int want = (int)Math.Min(r[2], (long)buf.Length);
        UIntPtr got;
        if (want < 0x40) return null;
        if (!ReadProcessMemory(h, (IntPtr)r[0], buf, (UIntPtr)(uint)want, out got)) return null;
        ulong g = (ulong)got;
        if (g < 0x40 || buf[0] != (byte)'M' || buf[1] != (byte)'Z') return null;
        int pe = BitConverter.ToInt32(buf, 0x3C);
        if (pe <= 0 || (ulong)(pe + 4) > g) return null;
        if (buf[pe] == (byte)'P' && buf[pe + 1] == (byte)'E' && buf[pe + 2] == 0 && buf[pe + 3] == 0)
            return "PE|" + r[0].ToString("X") + "|" + r[2].ToString() + "|" + r[3].ToString("X");
        return null;
    }

    // Read-only walk of [start, start+length) feeding every readable committed page to the engine.
    public long ScanRange(StrEngine e, long start, long length) {
        if (h == IntPtr.Zero) return 0;
        long done = 0;
        long addr = start;
        long end = start + length;
        UIntPtr len = (UIntPtr)(uint)Marshal.SizeOf(typeof(MBI));
        byte[] buf = new byte[1 << 20];
        while (addr < end) {
            MBI m;
            if (VirtualQueryEx(h, (IntPtr)addr, out m, len) == UIntPtr.Zero) break;
            long rb = m.BaseAddress.ToInt64();
            long rEnd = rb + (long)(ulong)m.RegionSize;
            long s = Math.Max(addr, rb);
            long t = Math.Min(rEnd, end);
            bool readable = (m.State == 0x1000u) && ((m.Protect & 0x101u) == 0) && (m.Protect != 0);
            if (readable && t > s) {
                e.BeginSegment(s);
                long p = s;
                while (p < t) {
                    int want = (int)Math.Min((long)buf.Length, t - p);
                    UIntPtr got;
                    if (!ReadProcessMemory(h, (IntPtr)p, buf, (UIntPtr)(uint)want, out got)) break;
                    int g = (int)(ulong)got;
                    if (g <= 0) break;
                    e.Feed(buf, g);
                    p += g; done += g;
                }
            }
            if (rEnd <= addr) break;
            addr = rEnd;
        }
        return done;
    }

    public void Close() { if (h != IntPtr.Zero) { CloseHandle(h); h = IntPtr.Zero; } }
}
'@

function Initialize-Native {
    try {
        if (-not ('MemProbe' -as [type])) {
            Add-Type -TypeDefinition $script:NativeSource -Language CSharp -ErrorAction Stop
        }
        $script:NativeOk = $true
    } catch {
        $script:NativeOk = $false
        Write-Log 'ERROR' "Native helper failed to compile: $($_.Exception.Message)"
    }
}

# ---------------------------------------------------------------------------
# Logging / errors / observations
# ---------------------------------------------------------------------------
function Write-Log {
    param([string]$Level, [string]$Message)
    [void]$script:Log.Add([pscustomobject]@{ Time = (Get-Date).ToString('HH:mm:ss'); Level = $Level; Message = $Message })
}

function Add-ScanError {
    param([string]$Module, [string]$Target, [string]$Message)
    $access = ($Message -match 'denied|unauthorized|not have permission')
    $kind = 'Error'
    if ($access) { $kind = 'AccessDenied' }
    [void]$script:Errors.Add([pscustomobject]@{ Time = (Get-Date).ToString('HH:mm:ss'); Module = $Module; Target = $Target; Kind = $kind; Message = $Message })
    Write-Log 'WARN' "$Module / $Target : $Message"
}

function Add-Coverage {
    # What could NOT be checked. An unchecked area is never reported as clean.
    param([string]$Name, [string]$Status, [string]$Reason)
    foreach ($c in $script:Coverage) { if ($c.Name -eq $Name) { $c.Status = $Status; $c.Reason = $Reason; return } }
    [void]$script:Coverage.Add([pscustomobject]@{ Name = $Name; Status = $Status; Reason = $Reason })
}
function Clear-Coverage {
    param([string]$Name)
    $keep = @($script:Coverage | Where-Object { $_.Name -ne $Name })
    $script:Coverage.Clear()
    foreach ($k in $keep) { [void]$script:Coverage.Add($k) }
}

function Add-Observation {
    param([string]$Module, [string]$Text, [string]$Path = '', [string]$When = '')
    if ($script:Observations.Count -ge 1000) { return }
    [void]$script:Observations.Add([pscustomobject]@{ Module = $Module; Text = $Text; Path = $Path; When = $When })
}

function Register-Inspected {
    param([string]$Path, [string]$Kind)
    $k = $Path.ToLower()
    if ($Kind -eq 'Module') { $script:SeenModules[$k] = $true } else { $script:SeenFiles[$k] = $true }
}

# ---------------------------------------------------------------------------
# Access control: OWNER / STAFF roles, signed staff keys, protected owner storage
#
#  * The owner's PUBLIC verification key (ECDSA P-256) is embedded below. The matching PRIVATE key is
#    created by -OwnerSetup, stays on the owner's PC and is protected with Windows DPAPI (current user)
#    plus a restrictive folder ACL. It is never part of this script.
#  * OWNER = this PC holds the private key that matches the embedded public key. Nothing else grants it.
#  * STAFF = holds an access key signed by the owner's private key (verified here with the public key).
#  * Every owner-only action calls Assert-Permission itself. Hiding a menu entry is never the only check.
# ---------------------------------------------------------------------------
$script:OwnerPublicKeyB64 = 'RUNTMSAAAACrO+o32pUe/KWo2WeAXCZoadCqIpIKGydX9S6+tX5+2zzXuWTxaEjCvr9sL0hM66Zr1L6BqPNuvD2B7Zl9ctAr'
# Optional HTTPS locations (same host as this script) for the owner's signed revocation list and signed policy.
$script:RevocationUrl = ''
$script:PolicyUrl     = ''

try { Add-Type -AssemblyName System.Security -ErrorAction Stop } catch { }

$script:OwnerDir      = Join-Path $script:DataDir 'owner'
$script:AuditDir      = Join-Path $script:DataDir 'audit'
$script:StaffRepDir   = Join-Path $script:DataDir 'reports'
$script:Auth          = [pscustomobject]@{ Role = 'NONE'; Id = ''; Name = ''; Exp = 0; Raw = '' }
$script:OwnerKey      = $null
$script:RevList       = $null
$script:RevAt         = 0
$script:SessionReports = New-Object System.Collections.ArrayList
$script:DpapiEntropy  = [Text.Encoding]::UTF8.GetBytes('BedrockSS.v1.owner-store')
$script:SelfHash      = ''
if ($script:SelfPath -and (Test-Path -LiteralPath $script:SelfPath)) {
    try { $script:SelfHash = (Get-FileHash -LiteralPath $script:SelfPath -Algorithm SHA256).Hash.ToLower() } catch { }
}

# ---- encoding / hashing helpers --------------------------------------------
function ConvertTo-B64Url {
    param([byte[]]$Bytes)
    return ([Convert]::ToBase64String($Bytes)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function ConvertFrom-B64Url {
    param([string]$Text)
    $s = $Text.Replace('-', '+').Replace('_', '/')
    $m = $s.Length % 4
    if ($m -eq 1) { throw 'bad base64' }
    if ($m -eq 2) { $s += '==' }
    if ($m -eq 3) { $s += '=' }
    return , ([Convert]::FromBase64String($s))
}

function Get-UnixNow { return [int64][DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }

function Get-BytesSha256 {
    param([byte[]]$Bytes)
    $h = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($h.ComputeHash($Bytes)) -replace '-', '').ToLower() } finally { $h.Dispose() }
}

function Get-TextSha256 {
    param([string]$Text)
    return (Get-BytesSha256 ([Text.Encoding]::UTF8.GetBytes($Text)))
}

function Test-BytesEqual {
    param([byte[]]$A, [byte[]]$B)
    if ($A.Length -ne $B.Length) { return $false }
    $d = 0
    for ($i = 0; $i -lt $A.Length; $i++) { $d = $d -bor ($A[$i] -bxor $B[$i]) }
    return ($d -eq 0)
}

# ---- DPAPI + file permissions ----------------------------------------------
function Protect-Bytes {
    param([byte[]]$Bytes)
    return , ([System.Security.Cryptography.ProtectedData]::Protect($Bytes, $script:DpapiEntropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser))
}

function Unprotect-Bytes {
    param([byte[]]$Bytes)
    return , ([System.Security.Cryptography.ProtectedData]::Unprotect($Bytes, $script:DpapiEntropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser))
}

function Protect-Path {
    # Folder readable only by the current Windows user and SYSTEM (inheritance from the parent is removed).
    param([string]$Path)
    try {
        if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
        $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $sys = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
        $acl = Get-Acl -LiteralPath $Path
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($r in @($acl.Access)) { [void]$acl.RemoveAccessRule($r) }
        foreach ($sid in @($me, $sys)) {
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
            $acl.AddAccessRule($rule)
        }
        Set-Acl -LiteralPath $Path -AclObject $acl
        return $true
    } catch {
        Write-Log 'WARN' ('Could not restrict folder permissions on ' + $Path + ': ' + $_.Exception.Message)
        return $false
    }
}

function Initialize-PrivateDir {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { [void](Protect-Path $Path) }
}

# ---- signatures (ECDSA P-256, public key embedded, private key owner-only) --
function Test-SignatureValid {
    param([byte[]]$Data, [byte[]]$Sig)
    try {
        $blob = [Convert]::FromBase64String($script:OwnerPublicKeyB64)
        $k = [System.Security.Cryptography.CngKey]::Import($blob, [System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
        $v = New-Object System.Security.Cryptography.ECDsaCng($k)
        $v.HashAlgorithm = [System.Security.Cryptography.CngAlgorithm]::Sha256
        $ok = $v.VerifyData($Data, $Sig)
        $v.Dispose(); $k.Dispose()
        return [bool]$ok
    } catch { return $false }
}

function New-Signature {
    param([byte[]]$Data)
    if (-not $script:OwnerKey) { throw 'The owner key is not available.' }
    $s = New-Object System.Security.Cryptography.ECDsaCng($script:OwnerKey)
    $s.HashAlgorithm = [System.Security.Cryptography.CngAlgorithm]::Sha256
    $sig = $s.SignData($Data)
    return , $sig
}

function New-SignedText {
    param([string]$Prefix, $Payload)
    $json = $Payload | ConvertTo-Json -Compress -Depth 8
    $p64 = ConvertTo-B64Url ([Text.Encoding]::UTF8.GetBytes($json))
    $head = $Prefix + '.' + $p64
    $sig = New-Signature ([Text.Encoding]::ASCII.GetBytes($head))
    return ($head + '.' + (ConvertTo-B64Url $sig))
}

function Open-SignedText {
    param([string]$Text, [string]$Prefix)
    $r = [pscustomobject]@{ Valid = $false; Payload = $null; Why = '' }
    try {
        $parts = $Text.Trim().Split('.')
        if ($parts.Count -ne 3 -or $parts[0] -ne $Prefix) { $r.Why = 'format'; return $r }
        $head = $parts[0] + '.' + $parts[1]
        $sig = ConvertFrom-B64Url $parts[2]
        if ($sig.Length -ne 64) { $r.Why = 'signature'; return $r }
        if (-not (Test-SignatureValid ([Text.Encoding]::ASCII.GetBytes($head)) $sig)) { $r.Why = 'signature'; return $r }
        $json = [Text.Encoding]::UTF8.GetString((ConvertFrom-B64Url $parts[1]))
        $r.Payload = ($json | ConvertFrom-Json)
        $r.Valid = $true
    } catch { $r.Why = 'unreadable' }
    return $r
}

# ---- audit log (tamper-evident hash chain, owner-only folder) ---------------
function Write-Audit {
    param([string]$Event, [string]$Detail = '')
    try {
        Initialize-PrivateDir $script:AuditDir
        $file = Join-Path $script:AuditDir 'audit.log'
        $prev = ''
        if (Test-Path -LiteralPath $file) {
            $last = @(Get-Content -LiteralPath $file -Tail 1 -Encoding UTF8)
            if ($last.Count -gt 0) { $f = ([string]$last[0]).Split('|'); if ($f.Count -eq 8) { $prev = $f[7] } }
        }
        $d = ($Detail -replace '[|\r\n]', ' ')
        if ($d.Length -gt 300) { $d = $d.Substring(0, 300) }
        $rec = ((Get-Date).ToString('yyyy-MM-dd HH:mm:ss') + '|' + $env:COMPUTERNAME + '|' + $script:Auth.Role + '|' + $script:Auth.Id + '|' + $Event + '|' + $d + '|' + $prev)
        Add-Content -LiteralPath $file -Value ($rec + '|' + (Get-TextSha256 $rec)) -Encoding UTF8
    } catch { }
}

# ---- owner key handling -----------------------------------------------------
function Get-OwnerKeyPath { return (Join-Path $script:OwnerDir 'owner.key') }

function Unlock-OwnerKey {
    # Only succeeds for the Windows user (on the PC) that ran -OwnerSetup / -OwnerRestore, and only when the
    # stored key is the one whose public half is embedded in this script.
    $p = Get-OwnerKeyPath
    if (-not $script:OwnerPublicKeyB64) { return $null }
    if (-not (Test-Path -LiteralPath $p)) { return $null }
    $blob = $null
    try {
        $blob = Unprotect-Bytes ([IO.File]::ReadAllBytes($p))
        $key = [System.Security.Cryptography.CngKey]::Import($blob, [System.Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
        $pub = [Convert]::ToBase64String($key.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob))
        if ($pub -ne $script:OwnerPublicKeyB64) { $key.Dispose(); return $null }
        return $key
    } catch { return $null }
    finally { if ($blob) { [Array]::Clear($blob, 0, $blob.Length) } }
}

function Test-OwnerProof {
    # Fresh challenge: the private key must sign a random nonce that the EMBEDDED public key accepts.
    if ($script:Auth.Role -ne 'OWNER' -or -not $script:OwnerKey) { return $false }
    try {
        $nonce = New-Object byte[] 32
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($nonce); $rng.Dispose()
        $sig = New-Signature $nonce
        return (Test-SignatureValid $nonce $sig)
    } catch { return $false }
}

function Save-OwnerKeyBlob {
    param([byte[]]$PrivateBlob)
    Initialize-PrivateDir $script:OwnerDir
    [IO.File]::WriteAllBytes((Get-OwnerKeyPath), (Protect-Bytes $PrivateBlob))
}

# ---- staff keys -------------------------------------------------------------
function Test-StaffToken {
    param([string]$Token)
    $res = [pscustomobject]@{ Ok = $false; Why = ''; Id = ''; Name = ''; Exp = 0 }
    $o = Open-SignedText $Token 'BSS1'
    if (-not $o.Valid) { $res.Why = 'This access key is not valid (it was not signed by the owner, or it is damaged).'; return $res }
    try {
        $p = $o.Payload
        if ([string]$p.role -ne 'STAFF' -or [int]$p.v -ne 1) { $res.Why = 'This access key type is not supported.'; return $res }
        $now = Get-UnixNow
        if ([int64]$p.exp -le $now) { $res.Why = 'This access key has expired. Ask the owner for a new one.'; return $res }
        if ([int64]$p.iat -gt ($now + 900)) { $res.Why = 'This PC clock is wrong (the key is dated in the future). Fix the date and time and try again.'; return $res }
        $res.Id = [string]$p.id; $res.Name = [string]$p.name; $res.Exp = [int64]$p.exp; $res.Ok = $true
    } catch { $res.Why = 'This access key is damaged.' }
    return $res
}

function Update-RevocationList {
    # Revocation list = owner-signed. Fetched when a URL is configured, otherwise / on failure the cached copy is used.
    # A list with a LOWER serial than the cached one is ignored (rollback protection).
    $now = Get-UnixNow
    if ($script:RevAt -gt 0 -and ($now - $script:RevAt) -lt 60) { return [pscustomobject]@{ Have = [bool]($script:RevList -or -not $script:RevocationUrl); Online = $false } }
    $script:RevAt = $now
    $cache = Join-Path $script:DataDir 'revocations.sig'
    $cached = $null
    if (Test-Path -LiteralPath $cache) {
        try { $c = Open-SignedText ([IO.File]::ReadAllText($cache)) 'REV1'; if ($c.Valid) { $cached = $c.Payload } } catch { }
    }
    $fresh = $null; $text = ''
    if ($script:RevocationUrl) {
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $text = [string](Invoke-WebRequest -UseBasicParsing -Uri $script:RevocationUrl -TimeoutSec 8 -Headers @{ 'Cache-Control' = 'no-cache' }).Content
            $f = Open-SignedText $text 'REV1'
            if ($f.Valid) { $fresh = $f.Payload }
        } catch { $fresh = $null }
    }
    $use = $cached
    if ($fresh -and ((-not $cached) -or ([int64]$fresh.serial -ge [int64]$cached.serial))) {
        $use = $fresh
        try { if (-not (Test-Path -LiteralPath $script:DataDir)) { New-Item -ItemType Directory -Path $script:DataDir -Force | Out-Null }; [IO.File]::WriteAllText($cache, $text.Trim()) } catch { }
    }
    if ($use) { $script:RevList = $use }
    $have = [bool]$use
    if (-not $script:RevocationUrl) { $have = $true }
    return [pscustomobject]@{ Have = $have; Online = [bool]$fresh }
}

function Test-StaffLive {
    # Re-checked on every privileged action, so revocation / expiry take effect on the next action.
    if ($script:Auth.Role -ne 'STAFF') { return $false }
    $t = Test-StaffToken $script:Auth.Raw
    if (-not $t.Ok -or $t.Id -ne $script:Auth.Id) { return $false }
    if ($script:Auth.Id -eq 'child') { return $true }
    $r = Update-RevocationList
    if (-not $r.Have) { return $false }
    if ($script:RevList -and (@($script:RevList.revoked) -contains $script:Auth.Id)) { return $false }
    return $true
}

# ---- permission checks ------------------------------------------------------
# STAFF may only: Scan.Run, Report.Current. Everything else is OWNER only:
#   Advanced.Open  Allowlist.Manage  Settings.Change  Db.Manage  Reports.History  Logs.View
#   Staff.Manage  Policy.Manage  Release.Manage  Recovery.Manage  Config.Write
function Test-Permission {
    param([string]$Name)
    switch ($script:Auth.Role) {
        'OWNER' { return (Test-OwnerProof) }
        'STAFF' {
            if (@('Scan.Run', 'Report.Current') -notcontains $Name) { return $false }
            return (Test-StaffLive)
        }
        default { return $false }
    }
}

function Stop-Access {
    param([string]$Why)
    Write-Audit 'ACCESS_ENDED' $Why
    Write-Host ''
    Write-Status bad $Why
    Start-Sleep -Seconds 3
    exit 3
}

function Assert-Permission {
    param([string]$Name)
    if (Test-Permission $Name) { return $true }
    if ($script:Auth.Role -eq 'STAFF' -and @('Scan.Run', 'Report.Current') -contains $Name) {
        Stop-Access 'Your access key is no longer valid (revoked, expired, or it cannot be verified). Ask the owner for help.'
    }
    if ($script:Auth.Role -eq 'OWNER') { Stop-Access 'The owner key is no longer available on this PC.' }
    Write-Audit 'DENIED' $Name
    Write-Status warn 'This action is restricted to the owner.'
    Start-Sleep -Milliseconds 1300
    return $false
}

# ---- sign in ----------------------------------------------------------------
function Initialize-Access {
    param([string]$AuthFile = '')
    if (-not $script:OwnerPublicKeyB64) {
        Show-Header 'Access control'
        Write-Status bad 'Access control is not set up in this copy of BEDROCK SS, so it will not run.'
        Write-Seg '  The owner must run the one-time setup:  BedrockSS.ps1 -OwnerSetup' 'Gray'
        return 'unconfigured'
    }
    try {
        $k = [System.Security.Cryptography.CngKey]::Import([Convert]::FromBase64String($script:OwnerPublicKeyB64), [System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
        $k.Dispose()
    } catch {
        Show-Header 'Access control'
        Write-Status bad 'The owner public key embedded in this script is damaged. Do not use this copy.'
        return 'badkey'
    }

    # 1) OWNER: this Windows account holds the matching private key.
    $key = Unlock-OwnerKey
    if ($key) {
        $script:OwnerKey = $key
        $script:Auth = [pscustomobject]@{ Role = 'OWNER'; Id = 'owner'; Name = $env:USERNAME; Exp = 0; Raw = '' }
        if (Test-OwnerProof) { Write-Audit 'LOGIN' 'owner'; return 'ok' }
        $script:OwnerKey = $null
        $script:Auth = [pscustomobject]@{ Role = 'NONE'; Id = ''; Name = ''; Exp = 0; Raw = '' }
    }

    # 2) STAFF: an access key signed by the owner.
    $token = ''
    if ($AuthFile) {
        try { if (Test-Path -LiteralPath $AuthFile) { $token = ([IO.File]::ReadAllText($AuthFile)).Trim() } } catch { }
        try { Remove-Item -LiteralPath $AuthFile -Force -ErrorAction SilentlyContinue } catch { }
        $t = Test-StaffToken $token
        if (-not $t.Ok) { Write-Audit 'LOGIN_FAILED' 'child ticket'; return 'denied' }
        $script:Auth = [pscustomobject]@{ Role = 'STAFF'; Id = $t.Id; Name = $t.Name; Exp = $t.Exp; Raw = $token }
        return 'ok'
    }

    Show-Header 'Staff sign in'
    Write-Seg '  Enter the staff access key the owner gave you. It is not saved on this PC.' 'Gray'
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        Write-Host ''
        $token = Read-Choice 'Access key'
        if (-not $token) { continue }
        $t = Test-StaffToken $token
        if (-not $t.Ok) { Write-Status warn $t.Why; Write-Audit 'LOGIN_FAILED' ('attempt ' + $attempt); continue }
        $script:Auth = [pscustomobject]@{ Role = 'STAFF'; Id = $t.Id; Name = $t.Name; Exp = $t.Exp; Raw = $token }
        if (-not (Test-StaffLive)) {
            $script:Auth = [pscustomobject]@{ Role = 'NONE'; Id = ''; Name = ''; Exp = 0; Raw = '' }
            $msg = 'This access key was revoked by the owner.'
            if ($script:RevocationUrl -and -not $script:RevList) { $msg = 'Could not check whether this key is still valid (no internet and no saved revocation list). Connect to the internet and try again.' }
            Write-Status bad $msg
            Write-Audit 'LOGIN_FAILED' ('key ' + $t.Id + ' rejected')
            return 'denied'
        }
        Write-Audit 'LOGIN' ('staff ' + $t.Name)
        return 'ok'
    }
    Write-Status bad 'No valid access key was entered.'
    return 'denied'
}

function Get-ChildTicket {
    # Short-lived key for the elevated child window (it must also be authorized).
    if ($script:Auth.Role -eq 'OWNER') {
        $now = Get-UnixNow
        return (New-SignedText 'BSS1' ([ordered]@{ v = 1; id = 'child'; name = 'elevated-check'; role = 'STAFF'; iat = $now; exp = ($now + 900) }))
    }
    return $script:Auth.Raw
}

# ---- policy (owner-signed allowlist / databases that reach staff) ------------
function Read-OwnerConfig {
    $p = Join-Path $script:OwnerDir 'config.dat'
    try {
        if (Test-Path -LiteralPath $p) {
            $json = [Text.Encoding]::UTF8.GetString((Unprotect-Bytes ([IO.File]::ReadAllBytes($p))))
            return ($json | ConvertFrom-Json)
        }
        if (Test-Path -LiteralPath $script:ConfigPath) {   # legacy plain-text file: migrated to the protected store on the next save
            return (Get-Content -LiteralPath $script:ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json)
        }
    } catch { Write-Log 'WARN' ('Owner settings could not be read, defaults loaded: ' + $_.Exception.Message) }
    return $null
}

function Read-PolicyConfig {
    # STAFF never read a local config file. They only accept a policy that is signed by the owner.
    $cache = Join-Path $script:DataDir 'policy.sig'
    $cached = $null; $fresh = $null; $text = ''
    if (Test-Path -LiteralPath $cache) {
        try { $c = Open-SignedText ([IO.File]::ReadAllText($cache)) 'POL1'; if ($c.Valid) { $cached = $c.Payload } else { Write-Audit 'TAMPER' 'cached policy failed signature check' } } catch { }
    }
    if ($script:PolicyUrl) {
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $text = [string](Invoke-WebRequest -UseBasicParsing -Uri $script:PolicyUrl -TimeoutSec 10 -Headers @{ 'Cache-Control' = 'no-cache' }).Content
            $f = Open-SignedText $text 'POL1'
            if ($f.Valid) { $fresh = $f.Payload }
        } catch { $fresh = $null }
    }
    $use = $cached
    if ($fresh -and ((-not $cached) -or ([int64]$fresh.serial -ge [int64]$cached.serial))) {
        $use = $fresh
        try { if (-not (Test-Path -LiteralPath $script:DataDir)) { New-Item -ItemType Directory -Path $script:DataDir -Force | Out-Null }; [IO.File]::WriteAllText($cache, $text.Trim()) } catch { }
    }
    return $use
}

function Get-ReportDir {
    if ($script:Auth.Role -eq 'OWNER') {
        $d = [string]$script:Cfg.Settings.ReportDir
        $legacy = Join-Path ([Environment]::GetFolderPath('Desktop')) 'BedrockSS_Reports'
        if (-not $d -or $d -eq $legacy) { $d = Join-Path $script:OwnerDir 'reports' }
        return $d
    }
    $id = $script:Auth.Id; if (-not $id) { $id = 'unknown' }
    return (Join-Path (Join-Path $script:StaffRepDir 'staff') $id)
}

# ---- passphrase-encrypted recovery backup -----------------------------------
function Read-SecretText {
    param([string]$Prompt)
    Write-Seg ('  ' + $Prompt + ' ' + $script:G.Info + ' ') 'Cyan' -NoNewline
    $ss = Read-Host -AsSecureString
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}

function New-KdfBytes {
    param([string]$Password, [byte[]]$Salt, [int]$Iter, [string]$Kdf, [int]$Count)
    if ($Kdf -eq 'S256') { $d = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($Password, $Salt, $Iter, [System.Security.Cryptography.HashAlgorithmName]::SHA256) }
    else { $d = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($Password, $Salt, $Iter) }
    try { return , ($d.GetBytes($Count)) } finally { $d.Dispose() }
}

function Protect-WithPassphrase {
    param([byte[]]$Plain, [string]$Password)
    $salt = New-Object byte[] 16; $iv = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($salt); $rng.GetBytes($iv); $rng.Dispose()
    $kdf = 'S256'; $iter = 600000
    try { $km = New-KdfBytes $Password $salt $iter $kdf 64 }
    catch { $kdf = 'S1'; $iter = 1300000; $km = New-KdfBytes $Password $salt $iter $kdf 64 }
    $encKey = [byte[]]($km[0..31]); $macKey = [byte[]]($km[32..63])
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.KeySize = 256; $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC; $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $aes.Key = $encKey; $aes.IV = $iv
    $ct = $aes.CreateEncryptor().TransformFinalBlock($Plain, 0, $Plain.Length)
    $aes.Dispose()
    $head = 'BSSBAK1.' + $kdf + '.' + $iter + '.' + (ConvertTo-B64Url $salt) + '.' + (ConvertTo-B64Url $iv) + '.' + (ConvertTo-B64Url $ct)
    $hm = [System.Security.Cryptography.HMACSHA256]::new($macKey)
    $mac = $hm.ComputeHash([Text.Encoding]::ASCII.GetBytes($head))
    $hm.Dispose()
    return ($head + '.' + (ConvertTo-B64Url $mac))
}

function Unprotect-WithPassphrase {
    param([string]$Text, [string]$Password)
    try {
        $p = $Text.Trim().Split('.')
        if ($p.Count -ne 7 -or $p[0] -ne 'BSSBAK1') { return $null }
        $kdf = $p[1]; $iter = [int]$p[2]
        if (($kdf -ne 'S256' -and $kdf -ne 'S1') -or $iter -lt 100000 -or $iter -gt 5000000) { return $null }
        $salt = ConvertFrom-B64Url $p[3]; $iv = ConvertFrom-B64Url $p[4]; $ct = ConvertFrom-B64Url $p[5]; $mac = ConvertFrom-B64Url $p[6]
        $km = New-KdfBytes $Password $salt $iter $kdf 64
        $encKey = [byte[]]($km[0..31]); $macKey = [byte[]]($km[32..63])
        $hm = [System.Security.Cryptography.HMACSHA256]::new($macKey)
        $calc = $hm.ComputeHash([Text.Encoding]::ASCII.GetBytes(($p[0..5] -join '.')))
        $hm.Dispose()
        if (-not (Test-BytesEqual $calc $mac)) { return $null }
        $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.KeySize = 256; $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC; $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $encKey; $aes.IV = $iv
        $pt = $aes.CreateDecryptor().TransformFinalBlock($ct, 0, $ct.Length)
        $aes.Dispose()
        return , $pt
    } catch { return $null }
}

function Read-NewPassphrase {
    Write-Seg '  Choose a recovery passphrase (14+ characters). Without it AND the recovery file, a lost owner key cannot be restored.' 'Gray'
    $a = Read-SecretText 'Recovery passphrase'
    if ($a.Length -lt 14) { Write-Status warn 'Too short (minimum 14 characters).'; return $null }
    $b = Read-SecretText 'Repeat passphrase'
    if ($a -ne $b) { Write-Status warn 'The two entries do not match.'; return $null }
    return $a
}

function Save-RecoveryFile {
    param([byte[]]$PrivateBlob)
    $pw = Read-NewPassphrase
    if (-not $pw) { return '' }
    $def = [Environment]::GetFolderPath('MyDocuments')
    $dir = Read-Choice ('Folder for the recovery file (Enter = ' + $def + ')')
    if (-not $dir) { $dir = $def }
    try {
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $file = Join-Path $dir ('BedrockSS-owner-recovery-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.bssbak')
        [IO.File]::WriteAllText($file, (Protect-WithPassphrase $PrivateBlob $pw))
        return $file
    } catch { Write-Status bad ('Could not write the recovery file: ' + $_.Exception.Message); return '' }
}

# ---- launch command / release helper ----------------------------------------
function New-LaunchCommand {
    param([string]$Url, [string]$Hash)
    $tpl = @'
powershell -NoProfile -ExecutionPolicy Bypass -Command "$u='@@URL@@';$h='@@HASH@@';$f=Join-Path $env:TEMP ('BedrockSS_'+[guid]::NewGuid().ToString('N')+'.ps1');try{[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12;$r=Invoke-WebRequest -UseBasicParsing -Uri $u -TimeoutSec 30 -Headers @{'Cache-Control'='no-cache'};$b=$r.RawContentStream.ToArray();$a=([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)) -replace '-','').ToLower();if($a -ne $h){Write-Host ('ERROR: hash mismatch - refusing to run. Expected '+$h+' but received '+$a) -ForegroundColor Red;return};[IO.File]::WriteAllBytes($f,$b);powershell -NoProfile -ExecutionPolicy Bypass -File $f}catch{Write-Host ('ERROR: download failed - '+$_.Exception.Message) -ForegroundColor Red}finally{if(Test-Path $f){Remove-Item $f -Force -ErrorAction SilentlyContinue}}"
'@
    return $tpl.Trim().Replace('@@URL@@', $Url).Replace('@@HASH@@', $Hash)
}

function Write-ReleaseInfo {
    if (-not $script:SelfPath -or -not (Test-Path -LiteralPath $script:SelfPath)) {
        Write-Status warn 'Run BEDROCK SS from a saved copy of BedrockSS.ps1 (not the temporary downloaded copy) to use the release helper.'
        return
    }
    $hash = (Get-FileHash -LiteralPath $script:SelfPath -Algorithm SHA256).Hash.ToLower()
    $urlFile = Join-Path $script:OwnerDir 'release-url.txt'
    $url = ''
    try { if (Test-Path -LiteralPath $urlFile) { $url = ([IO.File]::ReadAllText($urlFile)).Trim() } } catch { }
    $hint = ''; if ($url) { $hint = ' (Enter keeps ' + $url + ')' }
    $in = Read-Choice ('Published HTTPS URL of BedrockSS.ps1' + $hint)
    if ($in) { $url = $in.Trim() }
    Write-Host ''
    Write-Seg ('  SHA-256 of ' + $script:SelfPath) 'Gray'
    Write-Seg ('  ' + $hash) 'White'
    if (-not $url) { Write-Status info 'Enter the published URL to get the staff launch command.'; return }
    if ($url -notmatch '^https://[^\s"''`^&|<>%]+$') { Write-Status warn 'That does not look like a safe HTTPS URL.'; return }
    try { Initialize-PrivateDir $script:OwnerDir; [IO.File]::WriteAllText($urlFile, $url) } catch { }
    Write-Status info 'Checking the published copy ...'
    $match = $false
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $r = Invoke-WebRequest -UseBasicParsing -Uri $url -TimeoutSec 30 -Headers @{ 'Cache-Control' = 'no-cache' }
        $ph = Get-BytesSha256 ($r.RawContentStream.ToArray())
        if ($ph -eq $hash) { $match = $true; Write-Status ok 'The published file matches this file.' }
        else { Write-Status bad ('The published file is DIFFERENT (SHA-256 ' + $ph + '). Upload this file before giving staff the command, or staff will be refused.') }
    } catch { Write-Status warn ('Could not download the published file to compare: ' + $_.Exception.Message) }
    $cmd = New-LaunchCommand $url $hash
    Write-Host ''
    Write-Seg '  Staff launch command (paste into CMD):' 'Cyan'
    Write-Host ''
    Write-Host $cmd
    Write-Host ''
    try { Set-Clipboard -Value $cmd; Write-Status ok 'Copied to the clipboard.' } catch { }
    if (-not $match) { Write-Status warn 'Do not hand this command out until the published file matches.' }
    Write-Audit 'RELEASE_INFO' ('hash ' + $hash.Substring(0, 12))
}

# ---- one-time owner setup / restore -----------------------------------------
function Set-EmbeddedOwnerKey {
    param([string]$PubB64)
    if (-not $script:SelfPath -or -not (Test-Path -LiteralPath $script:SelfPath)) { return $false }
    try {
        $raw = [IO.File]::ReadAllText($script:SelfPath)
        $pat = '(?m)^\$script:OwnerPublicKeyB64 = ''[^'']*'''
        if (-not [regex]::IsMatch($raw, $pat)) { return $false }
        $new = '$script:OwnerPublicKeyB64 = ''' + $PubB64 + ''''
        $mm = ([regex]$pat).Match($raw)
        $out = $raw.Substring(0, $mm.Index) + $new + $raw.Substring($mm.Index + $mm.Length)
        [IO.File]::WriteAllText($script:SelfPath, $out, (New-Object System.Text.UTF8Encoding($false)))
        try { $script:SelfHash = (Get-FileHash -LiteralPath $script:SelfPath -Algorithm SHA256).Hash.ToLower() } catch { }
        return $true
    } catch { return $false }
}

function Invoke-OwnerSetup {
    param([switch]$Rotate)
    if (-not $script:Cfg) { $script:Cfg = New-DefaultConfig }
    Initialize-Console
    Show-Header 'Owner setup'
    $keyPath = Get-OwnerKeyPath
    if ((Test-Path -LiteralPath $keyPath) -and -not $Rotate) {
        Write-Status bad 'An owner key already exists for this Windows account.'
        Write-Seg '  Use the Owner Console to rotate it, or -OwnerRestore to restore from a backup.' 'Gray'
        return
    }
    if ($script:OwnerPublicKeyB64 -and -not $Rotate) {
        Write-Status bad 'This copy of BEDROCK SS already belongs to an owner, so first-time setup is closed.'
        Write-Seg '  Owner: restore with -OwnerRestore and your recovery file, or rotate from the Owner Console.' 'Gray'
        Write-Seg '  Last resort if both are lost: clear the quoted key on the $script:OwnerPublicKeyB64 line in YOUR copy, then run -OwnerSetup again.' 'Gray'
        Write-Audit 'SETUP_REFUSED' 'script already has an owner key'
        return
    }
    Write-Seg '  Run this ONLY on your own PC, signed in to your own Windows account.' 'Yellow'
    Write-Seg '  It creates your owner key. The private key is protected by Windows (DPAPI) for this account only.' 'Gray'
    Write-Seg '  Staff cannot become owner by running this: they would get a key that does not match the public key in the script.' 'Gray'
    if ($Rotate) { Write-Status warn 'ROTATING the owner key invalidates ALL staff keys until you publish a script with the new public key.' }
    Write-Host ''
    $phrase = 'I AM THE OWNER'; if ($Rotate) { $phrase = 'ROTATE' }
    $c = Read-Choice ('Type ' + $phrase + ' to continue')
    if ($c -cne $phrase) { Write-Status info 'Cancelled. Nothing was created.'; return }

    $kp = New-Object System.Security.Cryptography.CngKeyCreationParameters
    $kp.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
    $key = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP256, [NullString]::Value, $kp)
    $priv = $key.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
    $pub = [Convert]::ToBase64String($key.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob))
    $key.Dispose()
    try {
        Write-Host ''
        $rec = ''
        while (-not $rec) {
            $rec = Save-RecoveryFile $priv
            if (-not $rec) {
                $again = Read-Choice 'Try again? (Y = yes, N = abort setup; a key without a recovery file is risky)'
                if ($again -notmatch '^[Yy]') { Write-Status warn 'Setup aborted. Nothing was saved.'; return }
            }
        }
        Initialize-PrivateDir $script:OwnerDir
        if ($Rotate -and (Test-Path -LiteralPath $keyPath)) { Copy-Item -LiteralPath $keyPath -Destination ($keyPath + '.prev') -Force }
        Save-OwnerKeyBlob $priv
        Write-Audit 'OWNER_KEY_CREATED' ($(if ($Rotate) { 'rotated' } else { 'initial' }))
    } finally { [Array]::Clear($priv, 0, $priv.Length) }

    Write-Host ''
    Write-Status ok 'Owner key created and protected.'
    Write-Seg ('  Recovery file: ' + $rec) 'White'
    Write-Seg '  Store it OFFLINE (USB stick / password manager). Keep the passphrase somewhere different.' 'Yellow'
    Write-Host ''
    $line = '$script:OwnerPublicKeyB64 = ''' + $pub + ''''
    $done = $false
    $a = Read-Choice 'Embed the public key into this script file now? (Y/N)'
    if ($a -match '^[Yy]') {
        $done = Set-EmbeddedOwnerKey $pub
        if ($done) { Write-Status ok 'Embedded. The script file changed, so its SHA-256 changed too.' }
        else { Write-Status warn 'Could not edit this file automatically (run from a saved copy, not a temporary one).' }
    }
    if (-not $done) {
        Write-Seg '  Replace the line that starts with $script:OwnerPublicKeyB64 in BedrockSS.ps1 by:' 'Cyan'
        Write-Host $line
    }
    Write-Host ''
    Write-Seg '  Next: publish the edited script, then use  Owner Console > Release helper  (or run the line below again)' 'Gray'
    Write-Seg '  to get the new SHA-256 and the staff launch command. Then issue staff keys in the Owner Console.' 'Gray'
    if ($done) { Write-Host ''; Write-ReleaseInfo }
    Wait-Enter 'Press Enter to close'
}

function Invoke-OwnerRestore {
    if (-not $script:Cfg) { $script:Cfg = New-DefaultConfig }
    Initialize-Console
    Show-Header 'Owner restore'
    $keyPath = Get-OwnerKeyPath
    if (Test-Path -LiteralPath $keyPath) {
        $c = Read-Choice 'An owner key already exists here. Type OVERWRITE to replace it'
        if ($c -cne 'OVERWRITE') { Write-Status info 'Cancelled.'; return }
    }
    $file = (Read-Choice 'Path of your recovery file (.bssbak)').Trim('"')
    if (-not $file -or -not (Test-Path -LiteralPath $file)) { Write-Status bad 'File not found.'; return }
    $pw = Read-SecretText 'Recovery passphrase'
    $priv = Unprotect-WithPassphrase ([IO.File]::ReadAllText($file)) $pw
    if (-not $priv) { Write-Status bad 'Wrong passphrase, or the file is damaged.'; Write-Audit 'RESTORE_FAILED' ''; return }
    try {
        $key = [System.Security.Cryptography.CngKey]::Import($priv, [System.Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
        $pub = [Convert]::ToBase64String($key.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob))
        $key.Dispose()
        if ($script:OwnerPublicKeyB64 -and $pub -ne $script:OwnerPublicKeyB64) {
            Write-Status bad 'This recovery key does not match the public key embedded in this script copy. Nothing was restored.'
            Write-Seg '  Use the script version that contains the matching key, or rotate the key (-OwnerSetup).' 'Gray'
            return
        }
        Save-OwnerKeyBlob $priv
        Write-Audit 'OWNER_KEY_RESTORED' ''
        Write-Status ok 'Owner key restored for this Windows account. Start BEDROCK SS normally to sign in as owner.'
        if (-not $script:OwnerPublicKeyB64) { Write-Seg ('  Public key line:  $script:OwnerPublicKeyB64 = ''' + $pub + '''') 'Gray' }
    } catch { Write-Status bad ('Restore failed: ' + $_.Exception.Message) }
    finally { [Array]::Clear($priv, 0, $priv.Length) }
    Wait-Enter 'Press Enter to close'
}

# ---- owner console ----------------------------------------------------------
function Read-StaffStore {
    $s = [pscustomobject]@{ Serial = 0; Staff = @() }
    $p = Join-Path $script:OwnerDir 'staff.dat'
    if (Test-Path -LiteralPath $p) {
        try {
            $j = [Text.Encoding]::UTF8.GetString((Unprotect-Bytes ([IO.File]::ReadAllBytes($p)))) | ConvertFrom-Json
            $s.Serial = [int64]$j.Serial; $s.Staff = @($j.Staff)
        } catch { Write-Log 'WARN' 'Staff records could not be read.' }
    }
    return $s
}

function Save-StaffStore {
    param($Store)
    Initialize-PrivateDir $script:OwnerDir
    $json = ([pscustomobject]@{ Serial = $Store.Serial; Staff = @($Store.Staff) }) | ConvertTo-Json -Depth 5
    [IO.File]::WriteAllBytes((Join-Path $script:OwnerDir 'staff.dat'), (Protect-Bytes ([Text.Encoding]::UTF8.GetBytes($json))))
}

function Save-RevocationList {
    $st = Read-StaffStore
    $ids = @($st.Staff | Where-Object { $_.Revoked } | ForEach-Object { [string]$_.Id })
    $text = New-SignedText 'REV1' ([ordered]@{ v = 1; serial = $st.Serial; issued = (Get-UnixNow); revoked = $ids })
    Initialize-PrivateDir $script:OwnerDir
    $path = Join-Path $script:OwnerDir 'revocations.sig'
    [IO.File]::WriteAllText($path, $text)
    try { [IO.File]::WriteAllText((Join-Path $script:DataDir 'revocations.sig'), $text) } catch { }
    return $path
}

function Show-StaffKeys {
    param($St)
    $rows = @(); $i = 0
    $now = Get-UnixNow
    foreach ($s in @($St.Staff)) {
        $i++
        $state = 'Active'
        if ($s.Revoked) { $state = 'REVOKED' } elseif ([int64]$s.Exp -le $now) { $state = 'Expired' }
        $exp = [DateTimeOffset]::FromUnixTimeSeconds([int64]$s.Exp).LocalDateTime.ToString('yyyy-MM-dd')
        $rows += [pscustomobject]@{ N = [string]$i; Name = [string]$s.Name; Id = [string]$s.Id; Expires = $exp; State = $state }
    }
    if ($rows.Count -eq 0) { Write-Seg '  No staff keys issued yet.' 'DarkGray'; return }
    Write-Table $rows @(
        @{ Key = 'N'; Title = '#'; Width = 3 }, @{ Key = 'Name'; Title = 'Staff'; Width = 24 }, @{ Key = 'Id'; Title = 'Key id'; Width = 12 },
        @{ Key = 'Expires'; Title = 'Expires'; Width = 12 }, @{ Key = 'State'; Title = 'State'; Width = 10 }
    )
}

function Invoke-IssueStaffKey {
    if (-not (Assert-Permission 'Staff.Manage')) { return }
    Show-Header 'Issue a staff access key'
    $name = Read-Choice 'Staff name (letters, numbers, space . _ -)'
    if ($name -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,31}$') { Write-Status warn 'Invalid name.'; Wait-Enter; return }
    $days = 30
    $d = Read-Choice 'Valid for how many days? (1-365, Enter = 30)'
    if ($d) { $n = 0; if ([int]::TryParse($d, [ref]$n) -and $n -ge 1 -and $n -le 365) { $days = $n } else { Write-Status warn 'Invalid number of days.'; Wait-Enter; return } }
    $now = Get-UnixNow
    $id = ([guid]::NewGuid().ToString('N')).Substring(0, 10)
    $exp = $now + ([int64]$days * 86400)
    $token = New-SignedText 'BSS1' ([ordered]@{ v = 1; id = $id; name = $name; role = 'STAFF'; iat = $now; exp = $exp })
    $st = Read-StaffStore
    $st.Staff = @($st.Staff) + [pscustomobject]@{ Id = $id; Name = $name; Issued = $now; Exp = $exp; Revoked = $false; RevokedAt = 0 }
    Save-StaffStore $st
    Write-Audit 'KEY_ISSUED' ($id + ' ' + $name + ' ' + $days + 'd')
    Write-Host ''
    Write-Status ok ('Key created for ' + $name + ' (valid ' + $days + ' days).')
    Write-Seg '  Give it to them privately. It is shown ONLY now and is not stored; only its id is kept.' 'Yellow'
    Write-Host ''
    Write-Host $token
    Write-Host ''
    try { Set-Clipboard -Value $token; Write-Status ok 'Copied to the clipboard.' } catch { }
    Wait-Enter
}

function Invoke-RevokeStaffKey {
    if (-not (Assert-Permission 'Staff.Manage')) { return }
    Show-Header 'Revoke a staff access key'
    $st = Read-StaffStore
    Show-StaffKeys $st
    if (@($st.Staff).Count -eq 0) { Wait-Enter; return }
    $n = Read-Choice 'Number to revoke (Enter to cancel)'
    $idx = 0
    if (-not [int]::TryParse($n, [ref]$idx) -or $idx -lt 1 -or $idx -gt @($st.Staff).Count) { return }
    $s = @($st.Staff)[$idx - 1]
    $s.Revoked = $true; $s.RevokedAt = (Get-UnixNow)
    $st.Serial = [int64]$st.Serial + 1
    Save-StaffStore $st
    $path = Save-RevocationList
    Write-Audit 'KEY_REVOKED' ([string]$s.Id + ' ' + [string]$s.Name)
    Write-Host ''
    Write-Status ok ('Key ' + [string]$s.Id + ' (' + [string]$s.Name + ') is revoked.')
    Write-Seg ('  Signed revocation list: ' + $path) 'White'
    if ($script:RevocationUrl) { Write-Seg ('  Upload it to ' + $script:RevocationUrl + ' - staff are refused at their next action once they can see it.') 'Gray' }
    else { Write-Seg '  No revocation URL is configured in this script, so staff PCs cannot see revocations yet.' 'Yellow'
           Write-Seg '  Set $script:RevocationUrl, republish the script, and upload revocations.sig there. Until then the key only stops working when it expires.' 'Yellow' }
    Wait-Enter
}

function Show-AuditLog {
    if (-not (Assert-Permission 'Logs.View')) { return }
    $filter = 'A'
    while ($true) {
        Show-Header 'Audit log'
        $file = Join-Path $script:AuditDir 'audit.log'
        if (-not (Test-Path -LiteralPath $file)) { Write-Status info 'No audit entries on this PC yet.'; Wait-Enter; return }
        $lines = @(Get-Content -LiteralPath $file -Encoding UTF8)
        $prev = ''; $bad = 0; $n = 0
        foreach ($l in $lines) {
            $n++
            $f = ([string]$l).Split('|')
            if ($f.Count -ne 8 -or $f[6] -ne $prev -or (Get-TextSha256 ($f[0..6] -join '|')) -ne $f[7]) { $bad = $n; break }
            $prev = $f[7]
        }
        if ($bad -eq 0) { Write-Status ok ('Hash chain intact (' + $lines.Count + ' entries).') }
        else { Write-Status bad ('Hash chain BROKEN at entry ' + $bad + ': the log was edited or damaged.') }
        Write-Host ''
        $rows = @()
        foreach ($l in @($lines | Select-Object -Last 200)) {
            $f = ([string]$l).Split('|')
            if ($f.Count -ne 8) { continue }
            if ($filter -eq 'S' -and $f[2] -ne 'STAFF') { continue }
            $rows += [pscustomobject]@{ When = $f[0]; Machine = $f[1]; Role = $f[2]; Id = $f[3]; Event = $f[4]; Detail = $f[5] }
        }
        $rows = @($rows | Select-Object -Last 25)
        Write-Table $rows @(
            @{ Key = 'When'; Title = 'When'; Width = 19 }, @{ Key = 'Machine'; Title = 'PC'; Width = 12 }, @{ Key = 'Role'; Title = 'Role'; Width = 6 },
            @{ Key = 'Id'; Title = 'Key id'; Width = 10 }, @{ Key = 'Event'; Title = 'Event'; Width = 16 },
            @{ Key = 'Detail'; Title = 'Detail'; Width = [Math]::Max(10, $script:W - 4 - 19 - 12 - 6 - 10 - 16 - 8) }
        )
        Write-Host ''
        Write-Seg '  [A] all entries   [S] staff activity only   [B] back   (this PC only; log: ' 'DarkGray' -NoNewline
        Write-Seg $file 'DarkGray'
        $c = (Read-Choice 'Select').ToUpper()
        if ($c -eq 'A' -or $c -eq 'S') { $filter = $c } else { return }
        if (-not (Assert-Permission 'Logs.View')) { return }
    }
}

function Export-SignedPolicy {
    if (-not (Assert-Permission 'Policy.Manage')) { return }
    Show-Header 'Signed policy for staff'
    $c = $script:Cfg
    $set = [ordered]@{}
    foreach ($p in @($c.Settings.PSObject.Properties)) { if (@('ReportDir', 'JavaDirs') -notcontains $p.Name) { $set[$p.Name] = $p.Value } }
    $now = Get-UnixNow
    $payload = [ordered]@{
        v = 1; serial = $now; issued = $now; Settings = $set
        Tokens = @($c.Tokens); Strings = @($c.Strings); Hashes = @($c.Hashes); HashDb = @($c.HashDb)
        JavaRefs = @($c.JavaRefs); JavaSigs = @($c.JavaSigs); Allow = @($c.Allow)
    }
    $text = New-SignedText 'POL1' $payload
    Initialize-PrivateDir $script:OwnerDir
    $path = Join-Path $script:OwnerDir 'policy.sig'
    [IO.File]::WriteAllText($path, $text)
    Write-Audit 'POLICY_EXPORTED' ('serial ' + $now)
    Write-Status ok ('Signed policy written: ' + $path)
    Write-Seg '  It carries your allowlist, indicator databases, signatures and scan settings.' 'Gray'
    if ($script:PolicyUrl) { Write-Seg ('  Upload it to ' + $script:PolicyUrl + '. Staff PCs verify the signature and reject anything not signed by you.') 'Gray' }
    else { Write-Seg '  No policy URL is configured, so staff use the built-in defaults unless you set $script:PolicyUrl and republish.' 'Yellow' }
    Wait-Enter
}

function Invoke-RecoveryBackup {
    if (-not (Assert-Permission 'Recovery.Manage')) { return }
    Show-Header 'Create a recovery backup'
    $blob = $null
    try {
        $blob = Unprotect-Bytes ([IO.File]::ReadAllBytes((Get-OwnerKeyPath)))
        $f = Save-RecoveryFile $blob
        if ($f) { Write-Audit 'RECOVERY_BACKUP' ''; Write-Status ok ('Recovery file saved: ' + $f); Write-Seg '  Store it offline, apart from the passphrase.' 'Yellow' }
    } catch { Write-Status bad ('Could not create the backup: ' + $_.Exception.Message) }
    finally { if ($blob) { [Array]::Clear($blob, 0, $blob.Length) } }
    Wait-Enter
}

function Show-OwnerConsole {
    while ($true) {
        if (-not (Assert-Permission 'Staff.Manage')) { return }
        Show-Header 'Owner console'
        Write-Seg '  [1] Issue a staff access key' 'White'
        Write-Seg '  [2] List staff keys' 'White'
        Write-Seg '  [3] Revoke a staff key' 'White'
        Write-Seg '  [4] Audit log / staff activity' 'White'
        Write-Seg '  [5] Export signed policy (allowlist + databases) for staff' 'White'
        Write-Seg '  [6] Release helper (SHA-256 + staff launch command)' 'White'
        Write-Seg '  [7] Create a recovery backup of the owner key' 'White'
        Write-Seg '  [8] Rotate the owner key (invalidates ALL staff keys)' 'White'
        Write-Seg '  [9] Back' 'White'
        Write-Host ''
        $c = Read-Choice 'Select (1-9)'
        switch ($c) {
            '1' { Invoke-IssueStaffKey }
            '2' { if (Assert-Permission 'Staff.Manage') { Show-Header 'Staff keys'; Show-StaffKeys (Read-StaffStore); Wait-Enter } }
            '3' { Invoke-RevokeStaffKey }
            '4' { Show-AuditLog }
            '5' { Export-SignedPolicy }
            '6' { if (Assert-Permission 'Release.Manage') { Show-Header 'Release helper'; Write-ReleaseInfo; Wait-Enter } }
            '7' { Invoke-RecoveryBackup }
            '8' { if (Assert-Permission 'Recovery.Manage') { Invoke-OwnerSetup -Rotate } }
            '9' { return }
            default { Write-Status warn 'Please enter a number from 1 to 9.'; Start-Sleep -Milliseconds 900 }
        }
    }
}

# ---------------------------------------------------------------------------
# Configuration (settings, allowlist, indicator database)
# ---------------------------------------------------------------------------
function New-DefaultStrings {
    # Best-effort generic list of cheat feature names. Several DIFFERENT ones in one place are required
    # before anything is reported, so a single common word never triggers a finding.
    $feature = @('killaura', 'triggerbot', 'aimbot', 'aimassist', 'autoclicker', 'antiknockback', 'bhop', 'airjump',
        'nofall', 'noslow', 'highjump', 'longjump', 'scaffold', 'nuker', 'autominer', 'freecam', 'xray', 'tracers',
        'chams', 'jetpack', 'antibot', 'speedhack', 'flyhack', 'cheststealer', 'autoarmor', 'fastbreak', 'fastplace')
    $utility = @('fullbright', 'clickgui', 'hudeditor', 'nohurtcam', 'modulemanager')
    $out = New-Object System.Collections.ArrayList
    foreach ($t in $feature) { [void]$out.Add([pscustomobject]@{ Text = $t; Group = 'Feature'; Note = 'Cheat feature name' }) }
    foreach ($t in $utility) { [void]$out.Add([pscustomobject]@{ Text = $t; Group = 'Utility'; Note = 'Client utility name (ignored when an allowed client is loaded)' }) }
    [void]$out.Add([pscustomobject]@{ Text = 'horion'; Group = 'Client'; Note = 'Horion client name' })
    return @($out)
}

function New-DefaultJavaSigs {
    # Java-specific signatures (kept apart from Bedrock). source = author knowledge of public open-source clients, verified = $false:
    # confirm each against a real sample before relying on it. Every entry carries an explanation, source, confidence and verification status.
    $e = @(
        @('meteor', 'meteordevelopment/meteorclient', 'Meteor Client', 'Java package of the open-source Meteor Client'),
        @('wurst', 'net/wurstclient', 'Wurst', 'Java package of the open-source Wurst client'),
        @('liquidbounce', 'net/ccbluex/liquidbounce', 'LiquidBounce', 'Java/Kotlin package of the open-source LiquidBounce client'),
        @('kamiblue', 'org/kamiblue', 'KAMI Blue', 'Java/Kotlin package of the open-source KAMI Blue client')
    )
    $out = New-Object System.Collections.ArrayList
    foreach ($x in $e) { [void]$out.Add([pscustomobject]@{ Id = $x[0]; Pkg = $x[1]; Name = $x[2]; Explanation = $x[3]; Source = 'author knowledge (public open-source client)'; Confidence = 'medium'; Verified = $false }) }
    return @($out)
}

function New-DefaultConfig {
    $desktop = [Environment]::GetFolderPath('Desktop')
    $allow = New-Object System.Collections.ArrayList
    $signers = @('Microsoft', 'NVIDIA', 'Advanced Micro Devices', 'AMD', 'Intel', 'Discord', 'OBS Project', 'Valve',
        'Overwolf', 'Realtek', 'Razer', 'Logitech', 'Corsair', 'SteelSeries', 'Guru3D', 'MSI', 'ASUS', 'Google',
        'Mozilla', 'Epic Games', 'Xbox', 'Streamlabs', 'Medal', 'Wallpaper Engine', 'Dolby', 'Waves Audio')
    foreach ($s in $signers) {
        [void]$allow.Add([pscustomobject]@{ Type = 'Signer'; Value = $s; Hash = ''; Note = 'Common overlay/driver publisher (valid signature required)' })
    }
    [void]$allow.Add([pscustomobject]@{ Type = 'Name'; Value = 'rtsshooks'; Hash = ''; Note = 'RivaTuner Statistics Server hook DLL (file name only)' })
    [void]$allow.Add([pscustomobject]@{ Type = 'Client'; Value = 'flarial'; Hash = ''; Note = 'Flarial main client DLL' })
    [void]$allow.Add([pscustomobject]@{ Type = 'Client'; Value = 'oderso'; Hash = ''; Note = 'Oderso main client DLL' })

    $tokens = @(
        [pscustomobject]@{ Token = 'onix';     Desc = 'Onix client' },
        [pscustomobject]@{ Token = 'horion';   Desc = 'Horion client' },
        [pscustomobject]@{ Token = 'nuvola';   Desc = 'Nuvola client' },
        [pscustomobject]@{ Token = 'zephyr';   Desc = 'Zephyr client' },
        [pscustomobject]@{ Token = 'fate';     Desc = 'Fate injector' },
        [pscustomobject]@{ Token = 'injector'; Desc = 'Generic injector name' }
    )

    [pscustomobject]@{
        Settings = [pscustomobject]@{
            ReportDir  = (Join-Path $desktop 'BedrockSS_Reports')
            RecentDays = 7
            FileDepth  = 3
            Ansi       = 'auto'
            Unicode    = $true
            Animations = $true
            LogLevel   = 'Normal'
            ScanMemory = $true
            ScanFiles  = $true
            ScanTraces = $true
            StringScope = 'Standard'
            JavaDirs   = ''
            HistoryDays = 30
        }
        Tokens   = @($tokens)
        Strings  = @(New-DefaultStrings)
        Hashes   = @()
        HashDb   = @()
        JavaRefs = @()
        JavaSigs = @(New-DefaultJavaSigs)
        Allow    = @($allow)
        Reviewed = @()
    }
}

function Import-Config {
    $def = New-DefaultConfig
    $script:Cfg = $def
    $j = $null
    if ($script:Auth.Role -eq 'OWNER') { $j = Read-OwnerConfig } else { $j = Read-PolicyConfig }
    if (-not $j) { return }
    try {
        foreach ($p in @($def.Settings.PSObject.Properties)) {
            if ($j.Settings -and $j.Settings.PSObject.Properties[$p.Name]) {
                $def.Settings.($p.Name) = $j.Settings.($p.Name)
            }
        }
        foreach ($k in @('Tokens', 'Strings', 'Hashes', 'HashDb', 'JavaRefs', 'JavaSigs', 'Allow', 'Reviewed')) {
            if ($j.PSObject.Properties[$k]) { $def.$k = @($j.$k) }
        }
    } catch {
        Write-Log 'WARN' "Settings file could not be read, defaults loaded: $($_.Exception.Message)"
    }
}

function Export-Config {
    # Single choke point for ALL configuration writes (allowlist, databases, settings). Only a verified owner
    # session writes. Staff sessions keep changes in memory only, so no menu or internal call can persist them.
    if ($script:Auth.Role -ne 'OWNER') { return $true }
    if (-not (Test-OwnerProof)) { Write-Audit 'DENIED' 'Config.Write'; return $false }
    try {
        Initialize-PrivateDir $script:OwnerDir
        $json = $script:Cfg | ConvertTo-Json -Depth 6
        [IO.File]::WriteAllBytes((Join-Path $script:OwnerDir 'config.dat'), (Protect-Bytes ([Text.Encoding]::UTF8.GetBytes($json))))
        if (Test-Path -LiteralPath $script:ConfigPath) { Remove-Item -LiteralPath $script:ConfigPath -Force -ErrorAction SilentlyContinue }
        Write-Audit 'CONFIG_SAVED' ''
        return $true
    } catch {
        Write-Log 'ERROR' "Settings could not be saved: $($_.Exception.Message)"
        return $false
    }
}

# ---------------------------------------------------------------------------
# UI layer (no detection logic in here)
# ---------------------------------------------------------------------------
$script:AnsiMap = @{
    Cyan = '96'; DarkCyan = '36'; Blue = '94'; Green = '92'; Yellow = '93'; Red = '91'
    Gray = '37'; DarkGray = '90'; White = '97'; Magenta = '95'
}

function Set-Glyphs {
    if ($script:Cfg.Settings.Unicode) {
        $script:G = @{
            H = [string][char]0x2500; V = [string][char]0x2502
            TL = [string][char]0x250C; TR = [string][char]0x2510; BL = [string][char]0x2514; BR = [string][char]0x2518
            LT = [string][char]0x251C; RT = [string][char]0x2524
            Full = [string][char]0x2588; Light = [string][char]0x2591
            Ok = [string][char]0x25CF; Warn = [string][char]0x25B2; Bad = [string][char]0x25A0; Info = [string][char]0x203A
            Ell = '..'
        }
    } else {
        $script:G = @{
            H = '-'; V = '|'; TL = '+'; TR = '+'; BL = '+'; BR = '+'; LT = '+'; RT = '+'
            Full = '#'; Light = '.'; Ok = '+'; Warn = '!'; Bad = 'x'; Info = '>'; Ell = '..'
        }
    }
}

function Initialize-Console {
    try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { }
    $script:UseAnsi = $false
    $mode = $script:Cfg.Settings.Ansi
    if ($mode -ne 'off') {
        $vt = $false
        if ($script:NativeOk) { try { $vt = [BssNative]::EnableVt() } catch { } }
        if ($env:WT_SESSION) { $vt = $true }
        if ($mode -eq 'on') { $vt = $true }
        $script:UseAnsi = $vt
    }
    Set-Glyphs
}

function Get-Width {
    try { return [Math]::Max(78, [Math]::Min([Console]::WindowWidth - 2, 132)) } catch { return 100 }
}

function Write-Seg {
    param([string]$Text, [string]$Color = 'Gray', [switch]$NoNewline)
    if ($script:UseAnsi) {
        $e = [string][char]27
        $t = $e + '[' + $script:AnsiMap[$Color] + 'm' + $Text + $e + '[0m'
        if ($NoNewline) { Write-Host $t -NoNewline } else { Write-Host $t }
    } else {
        if ($NoNewline) { Write-Host $Text -ForegroundColor $Color -NoNewline } else { Write-Host $Text -ForegroundColor $Color }
    }
}

function Format-Cut {
    param([string]$Text, [int]$Width)
    if ($null -eq $Text) { $Text = '' }
    if ($Width -lt 1) { return '' }
    if ($Text.Length -le $Width) { return $Text }
    if ($Width -le 2) { return $Text.Substring(0, $Width) }
    return $Text.Substring(0, $Width - 2) + $script:G.Ell
}

function Format-PathCut {
    param([string]$Text, [int]$Width)
    if ($null -eq $Text) { $Text = '' }
    if ($Width -lt 1) { return '' }
    if ($Text.Length -le $Width) { return $Text }
    if ($Width -le 3) { return $Text.Substring($Text.Length - $Width) }
    return $script:G.Ell + $Text.Substring($Text.Length - ($Width - 2))
}

function Format-ShaShort {
    param([string]$Sha)
    if (-not $Sha) { return '-' }
    return $Sha.Substring(0, 12) + $script:G.Ell
}

function Write-Rule {
    param([string]$Kind = 'mid')
    $g = $script:G
    $l = $g.LT; $r = $g.RT
    if ($Kind -eq 'top') { $l = $g.TL; $r = $g.TR }
    if ($Kind -eq 'bot') { $l = $g.BL; $r = $g.BR }
    Write-Seg ($l + ($g.H * ($script:W - 2)) + $r) 'DarkCyan'
}

function Write-Row {
    param([object[]]$Parts)   # each part: @('text','Color')
    $g = $script:G
    $used = 0
    foreach ($p in $Parts) { $used += $p[0].Length }
    $inner = $script:W - 4
    Write-Seg ($g.V + ' ') 'DarkCyan' -NoNewline
    foreach ($p in $Parts) { Write-Seg $p[0] $p[1] -NoNewline }
    $pad = $inner - $used
    if ($pad -lt 0) { $pad = 0 }
    Write-Seg ((' ' * $pad) + ' ' + $g.V) 'DarkCyan'
}

function Write-Status {
    param([string]$Level, [string]$Text)
    $c = 'Cyan'; $i = $script:G.Info
    switch ($Level) {
        'ok'   { $c = 'Green';  $i = $script:G.Ok }
        'warn' { $c = 'Yellow'; $i = $script:G.Warn }
        'bad'  { $c = 'Red';    $i = $script:G.Bad }
    }
    Write-Seg ('  ' + $i + ' ') $c -NoNewline
    Write-Seg $Text 'White'
}

function Get-Bar {
    param([int]$Percent, [int]$Width)
    if ($Percent -lt 0) { $Percent = 0 }
    if ($Percent -gt 100) { $Percent = 100 }
    $filled = [int][Math]::Floor($Width * $Percent / 100)
    return ($script:G.Full * $filled) + ($script:G.Light * ($Width - $filled))
}

function Get-ClassColor {
    param([string]$Class)
    switch ($Class) { 'HIGH' { return 'Red' } 'SUSPICIOUS' { return 'Yellow' } default { return 'Green' } }
}

function Get-ClassLabel {
    param([string]$Class, [bool]$Short = $false)
    switch ($Class) {
        'HIGH'       { if ($Short) { return 'HIGH CONF' } else { return 'HIGH CONFIDENCE' } }
        'SUSPICIOUS' { return 'SUSPICIOUS' }
        default      { return 'CLEAN' }
    }
}

$script:BannerText = @'
 ____  _____ ____  ____   ___   ____ _  __   ____  ____
| __ )| ____|  _ \|  _ \ / _ \ / ___| |/ /  / ___|/ ___|
|  _ \|  _| | | | | |_) | | | | |   | ' /   \___ \\___ \
| |_) | |___| |_| |  _ <| |_| | |___| . \    ___) |___) |
|____/|_____|____/|_| \_\\___/ \____|_|\_\  |____/|____/
'@

function Show-Header {
    param([string]$Title = '', [switch]$Full)
    Clear-Host
    $script:W = Get-Width
    if ($Full) {
        foreach ($line in ($script:BannerText -split "`r?`n")) {
            Write-Seg ('  ' + $line) 'Cyan'
            if ($script:Cfg.Settings.Animations) { Start-Sleep -Milliseconds 25 }
        }
        Write-Seg ('  Screenshare Inspection Tool  ' + $script:G.H + '  v' + $script:Version + '  ' + $script:G.H + '  Made by ' + $script:Publisher) 'DarkCyan'
        Write-Host ''
    } else {
        Write-Rule 'top'
        $right = 'v' + $script:Version + '  by ' + $script:Publisher
        $left = 'BEDROCK SS  ' + $script:G.Info + '  ' + $Title
        $space = ($script:W - 4) - $left.Length - $right.Length
        if ($space -lt 1) { $space = 1 }
        Write-Seg ($script:G.V + ' ') 'DarkCyan' -NoNewline
        Write-Seg 'BEDROCK SS' 'Cyan' -NoNewline
        Write-Seg ('  ' + $script:G.Info + '  ' + $Title) 'White' -NoNewline
        Write-Seg ((' ' * $space) + $right) 'DarkGray' -NoNewline
        Write-Seg (' ' + $script:G.V) 'DarkCyan'
        Write-Rule 'bot'
        Write-Host ''
    }
}

function Write-Section {
    param([string]$Text)
    Write-Host ''
    Write-Seg ('  ' + $script:G.Info + ' ' + $Text.ToUpper()) 'Cyan'
    Write-Seg ('  ' + ($script:G.H * ($script:W - 4))) 'DarkCyan'
}

function Write-Table {
    param([object[]]$Rows, [object[]]$Cols, [string]$SubKey = '')
    $rowsArr = @($Rows)
    Write-Seg '  ' 'Gray' -NoNewline
    foreach ($c in $Cols) { Write-Seg ((Format-Cut $c.Title $c.Width).PadRight($c.Width) + '  ') 'DarkGray' -NoNewline }
    Write-Host ''
    Write-Seg '  ' 'Gray' -NoNewline
    foreach ($c in $Cols) { Write-Seg (($script:G.H * $c.Width) + '  ') 'DarkCyan' -NoNewline }
    Write-Host ''
    foreach ($r in $rowsArr) {
        Write-Seg '  ' 'Gray' -NoNewline
        foreach ($c in $Cols) {
            $val = ''
            if ($r.PSObject.Properties[$c.Key]) { $val = [string]$r.($c.Key) }
            $color = 'Gray'
            if ($r.PSObject.Properties['RowColor'] -and $r.RowColor) { $color = [string]$r.RowColor }
            if ($c.Color) { $color = & $c.Color $val }
            $txt = $val
            if ($c.PathStyle) { $txt = Format-PathCut $val $c.Width } else { $txt = Format-Cut $val $c.Width }
            Write-Seg ($txt.PadRight($c.Width) + '  ') $color -NoNewline
        }
        Write-Host ''
        if ($SubKey -and $r.PSObject.Properties[$SubKey]) {
            $sub = [string]$r.($SubKey)
            if ($sub) {
                $subColor = 'Gray'
                if ($r.PSObject.Properties['SubColor'] -and $r.SubColor) { $subColor = [string]$r.SubColor }
                Write-Seg ('      ' + $script:G.Info + ' ' + (Format-Cut $sub ($script:W - 12))) $subColor
            }
        }
    }
}

function Wait-Enter {
    param([string]$Text = 'Press Enter to continue')
    Write-Host ''
    Write-Seg ('  ' + $Text + ' ... ') 'DarkGray' -NoNewline
    [void](Read-Host)
}

function Read-Choice {
    param([string]$Prompt)
    Write-Seg ('  ' + $Prompt + ' ' + $script:G.Info + ' ') 'Cyan' -NoNewline
    $v = Read-Host
    if ($null -eq $v) { return '' }
    return $v.Trim()
}

# ---- live module progress panel -------------------------------------------
function Start-ScanModule {
    param([string]$Name, [int]$Total)
    $script:Mod = [pscustomobject]@{
        Name = $Name; Total = [Math]::Max($Total, 0); Done = 0; Allowed = 0; Target = 'preparing'
        Sw = [Diagnostics.Stopwatch]::StartNew(); Cancelled = $false; Top = -1; LastDraw = [long]-1000
        ErrStart = $script:Errors.Count; LastPct = -10
    }
    Write-Log 'INFO' "Module started: $Name"
    try {
        for ($i = 0; $i -lt 6; $i++) { Write-Host '' }
        $t = [Console]::CursorTop - 6
        if ($t -lt 0) { $t = 0 }
        $script:Mod.Top = $t
    } catch { $script:Mod.Top = -1 }
    Write-ModulePanel -Force
}

function Write-ModulePanel {
    param([switch]$Force, [switch]$Final)
    $m = $script:Mod
    if (-not $m) { return }
    $now = $m.Sw.ElapsedMilliseconds
    if (-not $Force -and -not $Final -and ($now - $m.LastDraw) -lt 80) { return }
    $m.LastDraw = $now
    $w = $script:W
    $pct = 0
    if ($m.Total -gt 0) { $pct = [int][Math]::Floor(($m.Done * 100.0) / $m.Total) }
    if ($Final -and -not $m.Cancelled) { $pct = 100 }
    if ($pct -gt 100) { $pct = 100 }
    $el = [TimeSpan]::FromMilliseconds($now).ToString('mm\:ss')
    $found = @($script:Findings | Where-Object { $_.Class -ne 'CLEAN' -and $_.Modules -contains $m.Name }).Count
    $errs = $script:Errors.Count - $m.ErrStart

    if ($m.Top -lt 0) {
        if ($pct -ge ($m.LastPct + 10) -or $Final) {
            $m.LastPct = $pct
            Write-Host ("  {0}: {1}% ({2}/{3})" -f $m.Name, $pct, $m.Done, $m.Total)
        }
        return
    }

    $barW = [Math]::Max(10, $w - 30)
    $bar = Get-Bar $pct $barW
    $status = 'Inspecting'
    if ($Final) { $status = 'Completed'; if ($m.Cancelled) { $status = 'Cancelled' } }
    $target = Format-PathCut $m.Target ($w - 16)
    try {
        [Console]::SetCursorPosition(0, $m.Top)
        Write-Seg (('  MODULE    ' + $m.Name + '  (' + $status + ')').PadRight($w)) 'Cyan'
        Write-Seg '  ' 'Gray' -NoNewline
        Write-Seg $bar 'Cyan' -NoNewline
        Write-Seg (('  {0,3}%  {1}/{2}' -f $pct, $m.Done, $m.Total).PadRight($w - 2 - $barW)) 'White'
        $fc = 'Green'; if ($found -gt 0) { $fc = 'Yellow' }
        $ec = 'Gray'; if ($errs -gt 0) { $ec = 'Yellow' }
        Write-Seg '  Findings ' 'DarkGray' -NoNewline
        Write-Seg ([string]$found).PadRight(6) $fc -NoNewline
        Write-Seg 'Errors ' 'DarkGray' -NoNewline
        Write-Seg ([string]$errs).PadRight(6) $ec -NoNewline
        Write-Seg 'Elapsed ' 'DarkGray' -NoNewline
        Write-Seg $el.PadRight([Math]::Max(1, $w - 40)) 'White'
        Write-Seg ('  Target    ' + $target).PadRight($w) 'Gray'
        $hint = '  Press Q to cancel this scan'
        if ($Final) { $hint = '' }
        Write-Seg $hint.PadRight($w) 'DarkGray'
    } catch { $m.Top = -1 }
}

function Step-ScanModule {
    param([string]$Target)
    $m = $script:Mod
    $m.Done++
    $m.Target = $Target
    if ($script:Cfg.Settings.LogLevel -eq 'Verbose') { Write-Log 'DEBUG' "Inspecting: $Target" }
    try {
        while ([Console]::KeyAvailable) {
            $k = [Console]::ReadKey($true)
            if ($k.Key -eq 'Q' -or $k.Key -eq 'Escape') { $m.Cancelled = $true; $script:CancelAll = $true }
        }
    } catch { }
    Write-ModulePanel
    return $m.Cancelled
}

function Stop-ScanModule {
    $m = $script:Mod
    if (-not $m) { return }
    $m.Sw.Stop()
    $m.Target = ''
    Write-ModulePanel -Final
    $found = @($script:Findings | Where-Object { $_.Class -ne 'CLEAN' -and $_.Modules -contains $m.Name }).Count
    $status = 'Completed'
    if ($m.Cancelled) { $status = 'Cancelled' }
    [void]$script:ModResults.Add([pscustomobject]@{
        Name = $m.Name; Items = $m.Done; Findings = $found; Allowlisted = $m.Allowed
        Errors = ($script:Errors.Count - $m.ErrStart); Seconds = [Math]::Round($m.Sw.Elapsed.TotalSeconds, 1); Status = $status
    })
    Write-Log 'INFO' "Module finished: $($m.Name) ($status, $($m.Done) items, $found findings)"
    $script:Mod = $null
}

# ---------------------------------------------------------------------------
# Detection support (no UI here)
# ---------------------------------------------------------------------------
function Test-PathLike {
    param([string]$Path, [string[]]$Patterns)
    foreach ($p in $Patterns) { if ($Path -like "*$p*") { return $true } }
    return $false
}

function Get-Sig {
    param([string]$Path)
    $k = $Path.ToLower()
    if ($script:SigCache.ContainsKey($k)) { return $script:SigCache[$k] }
    $res = [pscustomobject]@{ Status = 'Unknown'; Signer = '' }
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $res.Status = $s.Status.ToString()
        if ($s.SignerCertificate -and $s.SignerCertificate.Subject -match 'CN=([^,]+)') { $res.Signer = $Matches[1].Trim('"') }
    } catch { }
    $script:SigCache[$k] = $res
    return $res
}

function Get-Sha {
    param([string]$Path)
    $k = $Path.ToLower()
    if ($script:HashCache.ContainsKey($k)) { return $script:HashCache[$k] }
    $h = ''
    try { $h = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch { }
    $script:HashCache[$k] = $h
    return $h
}

function Get-FileFacts {
    param([string]$Path)
    $o = New-Object System.Collections.ArrayList
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        [void]$o.Add("Size: $($item.Length) bytes")
        [void]$o.Add("Created: $($item.CreationTime.ToString('yyyy-MM-dd HH:mm:ss'))")
        [void]$o.Add("Modified: $($item.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))")
        $vi = $item.VersionInfo
        if ($vi) {
            if ($vi.CompanyName)      { [void]$o.Add("Company: $($vi.CompanyName)") }
            if ($vi.FileDescription)  { [void]$o.Add("Description: $($vi.FileDescription)") }
            if ($vi.OriginalFilename) { [void]$o.Add("Original file name: $($vi.OriginalFilename)") }
        }
    } catch { }
    return @($o)
}

function Get-ScanTokens {
    $clients = @($script:Cfg.Allow | Where-Object { $_.Type -eq 'Client' } | ForEach-Object { $_.Value.ToLower() })
    return @($script:Cfg.Tokens | Where-Object { $clients -notcontains $_.Token.ToLower() })
}

function Find-Token {
    param([string]$Text)
    $l = $Text.ToLower()
    foreach ($t in @(Get-ScanTokens)) {
        if ($t.Token -and $l.Contains($t.Token.ToLower())) { return $t }
    }
    return $null
}

function Find-KnownHash {
    param([string]$Sha)
    if (-not $Sha) { return $null }
    foreach ($h in @($script:Cfg.Hashes)) { if ($h.Sha256 -and $h.Sha256.ToLower() -eq $Sha) { return $h } }
    return $null
}

function New-Indicator {
    param([string]$Kind, [string]$Text, [int]$Weight = -1, [string]$Edition = 'Any', [string]$EKey = '', $Verified = $null)
    $m = $script:KindMap[$Kind]
    if (-not $m) { $m = @('Anomaly', 'weak') }
    $ek = $Kind
    if ($EKey) { $ek = $EKey }
    $w = [int]$script:Weights[$Kind]
    if ($Weight -ge 0) { $w = $Weight }
    [pscustomobject]@{ Kind = $Kind; Text = $Text; Weight = $w; Cls = $m[0]; Str = $m[1]; Ed = $Edition; EKey = $ek; Verified = $Verified }
}

function New-IndicatorOLD {
    param([string]$Kind, [string]$Text, [int]$Weight = -1)
    $w = [int]$script:Weights[$Kind]
    if ($Weight -ge 0) { $w = $Weight }
    [pscustomobject]@{ Kind = $Kind; Text = $Text; Weight = $w }
}

function Test-Allowlist {
    param([string]$Name, [string]$Path, [string]$Sha, [string]$Signer, [string]$SigStatus)
    $res = [pscustomobject]@{ State = 'none'; Note = ''; Type = '' }
    $entries = @($script:Cfg.Allow)
    $lname = $Name.ToLower()
    $lpath = $Path.ToLower()

    foreach ($e in $entries) {
        if ($e.Hash -and $Sha -and ($e.Hash.ToLower() -eq $Sha)) {
            $res.State = 'allowed'; $res.Type = $e.Type; $res.Note = "SHA-256 is allowlisted ($($e.Note))"; return $res
        }
    }
    foreach ($e in $entries) {
        if ($e.Type -eq 'Client' -and $e.Value -and $lname.Contains($e.Value.ToLower())) {
            $v = $e.Value.ToLower()
            $res.Type = 'Client'
            $hashed = @($entries | Where-Object { $_.Type -eq 'Client' -and $_.Value.ToLower() -eq $v -and $_.Hash }).Count -gt 0
            if ($hashed) {
                $res.State = 'impostor'
                $res.Note = "Named like $($e.Value) but its SHA-256 does not match any registered official hash."
                return $res
            }
            if (Test-PathLike $Path $script:SuspectDirs) {
                $res.State = 'impostor'
                $res.Note = "Named like $($e.Value) but located in Downloads/Desktop/Temp instead of an installed location."
                return $res
            }
            $res.State = 'allowed'
            $res.Note = "$($e.Note) (matched by file name only; register its SHA-256 to verify)"
            return $res
        }
    }
    if ($SigStatus -eq 'Valid' -and $Signer) {
        foreach ($e in $entries) {
            if ($e.Type -eq 'Signer' -and $e.Value -and ($Signer.IndexOf($e.Value, [StringComparison]::OrdinalIgnoreCase) -ge 0)) {
                $res.State = 'allowed'; $res.Note = "Valid signature from allowlisted publisher '$($e.Value)'"; return $res
            }
        }
    }
    foreach ($e in $entries) {
        if ($e.Type -eq 'Name' -and $e.Value -and $lname.Contains($e.Value.ToLower())) {
            $res.State = 'allowed'; $res.Note = "$($e.Note)"; return $res
        }
        if ($e.Type -eq 'Path' -and $e.Value -and $lpath.StartsWith($e.Value.ToLower())) {
            $res.State = 'allowed'; $res.Note = "Path is allowlisted ($($e.Note))"; return $res
        }
    }
    return $res
}

function Get-ReviewKey {
    param($F)
    return ($F.Key + '|' + $F.Sha256)
}

function Get-Verdict {
    # Mirror of classify() in ref/bss_core.py (tested). Names, generic strings/imports, obfuscation and "unsigned" never reach SUSPICIOUS alone:
    # a cheat verdict needs a Minecraft ASSOCIATION plus independent CAPABILITY/IDENTITY evidence. The same fact counts once.
    param($Evidence, [string]$Edition)
    $seen = @{}
    $items = New-Object System.Collections.ArrayList
    foreach ($e in @($Evidence)) {
        if ($e.Ed -ne 'Any' -and $e.Ed -ne $Edition) { continue }
        $k = $e.Kind + '|' + $e.EKey
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        [void]$items.Add($e)
    }
    $kinds = @($items | ForEach-Object { $_.Kind })
    if (($kinds -contains 'TrustedReference') -and ($kinds -notcontains 'HashMismatchReference')) {
        return [pscustomobject]@{ Verdict = 'LEGIT'; Reasons = @('hash or signature matches a trusted reference') }
    }
    foreach ($e in $items) {
        if ($e.Kind -eq 'KnownHash' -and $e.Verified -eq $true) { return [pscustomobject]@{ Verdict = 'CONFIRMED'; Reasons = @($e.Text) } }
    }
    $scanner = ($kinds -contains 'ScannerContext')
    if ($scanner) { $items = @($items | Where-Object { @('StringCluster', 'ClientString', 'CheatClassCluster', 'ObfuscatedString') -notcontains $_.Kind }) }
    $assoc = @($items | Where-Object { $_.Cls -eq 'Association' -or $_.Kind -eq 'MappedPE' })
    $ident = @($items | Where-Object { $_.Cls -eq 'Identity' })
    $cap = @($items | Where-Object { $_.Cls -eq 'Capability' })
    $trace = @($items | Where-Object { $_.Cls -eq 'Trace' })
    $anom = @($items | Where-Object { $_.Cls -eq 'Anomaly' })
    $claims = @(($ident + $cap) | Where-Object { $_.Str -ne 'weak' -and $_.Kind -ne 'InjectionImports' })
    if ($assoc.Count -eq 0) {
        if (@($ident | Where-Object { @('KnownHash', 'KnownName', 'ClientString') -contains $_.Kind }).Count -gt 0) {
            return [pscustomobject]@{ Verdict = 'REVIEW'; Reasons = @('matches a known cheat/injector identifier, but no Minecraft association was established') }
        }
        $lead = @($items | Where-Object { @('AutoClickerTool', 'ClickerBehavior', 'ClickPattern', 'DeletedAfterRun', 'TraceCleared') -contains $_.Kind })
        if ($lead.Count -gt 0) {
            return [pscustomobject]@{ Verdict = 'REVIEW'; Reasons = @($lead | ForEach-Object { if ($_.Text) { $_.Text } else { $_.Kind } }) }
        }
        if ($items.Count -gt 0 -or $scanner) { return [pscustomobject]@{ Verdict = 'UNRELATED'; Reasons = @('no Minecraft association was established') } }
        return [pscustomobject]@{ Verdict = 'UNKNOWN'; Reasons = @() }
    }
    $classes = @(($ident + $cap + $trace) | ForEach-Object { $_.Cls } | Select-Object -Unique)
    $reasons = @($claims | ForEach-Object { if ($_.Text) { $_.Text } else { $_.Kind } })
    if (@($items | Where-Object { $_.Kind -eq 'KnownHash' }).Count -gt 0) {
        return [pscustomobject]@{ Verdict = 'HIGH'; Reasons = @('SHA-256 matches an UNVERIFIED known-cheat entry') + $reasons }
    }
    if ($claims.Count -ge 2 -or ($claims.Count -ge 1 -and $classes.Count -ge 3)) { return [pscustomobject]@{ Verdict = 'HIGH'; Reasons = $reasons } }
    if ($claims.Count -ge 1) { return [pscustomobject]@{ Verdict = 'SUSPICIOUS'; Reasons = $reasons } }
    $modAnom = @($anom | Where-Object { $_.Str -ne 'weak' })
    if ($modAnom.Count -gt 0 -or $anom.Count -ge 2 -or ($ident.Count -gt 0 -and $anom.Count -gt 0) -or (($ident + $cap + $trace).Count -ge 2)) {
        return [pscustomobject]@{ Verdict = 'REVIEW'; Reasons = @(($anom + $ident + $cap + $trace) | ForEach-Object { if ($_.Text) { $_.Text } else { $_.Kind } }) }
    }
    return [pscustomobject]@{ Verdict = 'UNKNOWN'; Reasons = @() }
}

function Get-VerdictLabel {
    param([string]$V, [bool]$Short = $false)
    if ($Short) { return [string]$script:VerdictShort[$V] }
    return [string]$script:VerdictLabel[$V]
}

function Get-VerdictColor {
    param([string]$V)
    switch ($V) { 'CONFIRMED' { return 'Red' } 'HIGH' { return 'Red' } 'SUSPICIOUS' { return 'Yellow' } 'REVIEW' { return 'Cyan' } 'LEGIT' { return 'Green' } default { return 'Gray' } }
}

function Update-FindingOLD {
    param($F)
    $score = 0
    foreach ($i in $F.Indicators) { $score += [int]$i.Weight }
    $kinds = @($F.Indicators | ForEach-Object { $_.Kind } | Select-Object -Unique)
    $F.Score = $score
    if ($kinds -contains 'KnownHash') { $F.Class = 'HIGH' }
    elseif ($score -ge 70 -and $kinds.Count -ge 2) { $F.Class = 'HIGH' }
    elseif ($score -ge 30) { $F.Class = 'SUSPICIOUS' }
    else { $F.Class = 'CLEAN' }

    $top = @($F.Indicators | Sort-Object Weight -Descending | Select-Object -First 1)[0]
    $F.Detection = $script:KindTitle[$top.Kind]
    if ($kinds.Count -gt 1) { $F.Detection = $F.Detection + ' (+' + ($kinds.Count - 1) + ' more)' }

    $lead = 'Below the reporting threshold; recorded as an observation only.'
    if ($F.Class -eq 'HIGH') { $lead = 'HIGH CONFIDENCE: multiple independently supported indicators (or a known-bad hash) are associated with unauthorized modification.' }
    if ($F.Class -eq 'SUSPICIOUS') { $lead = 'SUSPICIOUS: an anomaly that needs manual investigation. On its own this does not prove cheating.' }
    $titles = @($kinds | ForEach-Object { $script:KindTitle[$_] })
    $F.Explanation = $lead + ' Indicators: ' + ($titles -join '; ') + '. This is an automated interpretation of the observed facts, not proof.'

    $steps = New-Object System.Collections.ArrayList
    foreach ($k in $kinds) { if ($script:KindSteps.ContainsKey($k)) { [void]$steps.Add($script:KindSteps[$k]) } }
    [void]$steps.Add('Weigh this against the player''s explanation and what is visible on their screen before deciding.')
    $F.Steps = @($steps)
    $F.Reviewed = (@($script:Cfg.Reviewed) -contains (Get-ReviewKey $F))
    # Evidence that was not re-confirmed can never stay at HIGH CONFIDENCE.
    if ($F.Confirmation -and $F.Class -eq 'HIGH' -and $F.Confirmation -notlike 'Confirmed*' -and $F.Confirmation -notlike 'Recorded*') {
        $F.Class = 'SUSPICIOUS'
        $F.Explanation = $F.Explanation + ' Confidence was capped at SUSPICIOUS because the evidence was: ' + $F.Confirmation + '.'
    }
}

function Update-Finding {
    param($F)
    $edition = 'Bedrock'
    if ($F.PSObject.Properties['Edition'] -and $F.Edition) { $edition = [string]$F.Edition }
    $res = Get-Verdict @($F.Indicators) $edition
    $F.Verdict = $res.Verdict
    $F.Class = 'CLEAN'
    if ($res.Verdict -eq 'CONFIRMED' -or $res.Verdict -eq 'HIGH') { $F.Class = 'HIGH' }
    elseif ($res.Verdict -eq 'SUSPICIOUS' -or $res.Verdict -eq 'REVIEW') { $F.Class = 'SUSPICIOUS' }
    $F.Score = @($F.Indicators | ForEach-Object { [int]$_.Weight } | Measure-Object -Sum).Sum
    $kinds = @($F.Indicators | ForEach-Object { $_.Kind } | Select-Object -Unique)
    $top = @($F.Indicators | Where-Object { $_.Cls -ne 'Association' -and $_.Cls -ne 'Legit' } | Sort-Object @{ Expression = { switch ($_.Str) { 'strong' { 3 } 'moderate' { 2 } default { 1 } } }; Descending = $true } | Select-Object -First 1)
    if ($top.Count -eq 0) { $top = @($F.Indicators | Select-Object -First 1) }
    $F.Detection = [string]$script:KindTitle[$top[0].Kind]
    if (-not $F.Detection) { $F.Detection = [string]$top[0].Kind }
    if ($kinds.Count -gt 1) { $F.Detection = $F.Detection + ' (+' + ($kinds.Count - 1) + ' more)' }
    $lead = @{
        CONFIRMED = 'CONFIRMED DETECTION: a verified known-cheat file.'
        HIGH = 'HIGH CONFIDENCE: Minecraft is involved AND several independent kinds of evidence support a cheat.'
        SUSPICIOUS = 'SUSPICIOUS: Minecraft is involved and there is cheat-related evidence, but not enough to confirm.'
        REVIEW = 'NEEDS MANUAL REVIEW: unusual, but the evidence does not show cheating by itself.'
        LEGIT = 'VERIFIED LEGITIMATE: matches a trusted reference.'
        UNRELATED = 'UNRELATED TO MINECRAFT: no Minecraft association was established, so generic findings are not treated as a cheat.'
        UNKNOWN = 'UNKNOWN: not enough information to classify.'
    }[$res.Verdict]
    $titles = @($kinds | ForEach-Object { [string]$script:KindTitle[$_] })
    $why = ''
    if (@($res.Reasons).Count -gt 0) { $why = 'Why: ' + ((@($res.Reasons) | Select-Object -First 4) -join ' | ') + '. ' }
    $F.Explanation = $lead + ' Evidence: ' + ($titles -join '; ') + '. ' + $why + 'Automated interpretation, not proof.'
    $steps = New-Object System.Collections.ArrayList
    foreach ($k in $kinds) { if ($script:KindSteps.ContainsKey($k)) { [void]$steps.Add($script:KindSteps[$k]) } }
    [void]$steps.Add('Weigh this against the player''s explanation and what is visible on their screen before deciding.')
    $F.Steps = @($steps)
    $F.Reviewed = (@($script:Cfg.Reviewed) -contains (Get-ReviewKey $F))
    if ($F.Confirmation -and ($F.Class -eq 'HIGH') -and $F.Confirmation -notlike 'Confirmed*' -and $F.Confirmation -notlike 'Recorded*') {
        $F.Class = 'SUSPICIOUS'; $F.Verdict = 'SUSPICIOUS'
        $F.Explanation = $F.Explanation + ' Confidence was capped at SUSPICIOUS because the evidence was: ' + $F.Confirmation + '.'
    }
}

function Add-Finding {
    param(
        [string]$Name, [string]$Path = '', [string]$Sha = '', [string]$Sig = '', [string]$Signer = '',
        $Indicators, [string[]]$Observed = @(), [string]$Key = '', [string]$Module = '', [string]$Edition = 'Bedrock'
    )
    if (-not $Module -and $script:Mod) { $Module = $script:Mod.Name }
    if (-not $Key) {
        if ($Path) { $Key = $Path.ToLower() } else { $Key = ("$Module|$Name").ToLower() }
    }
    $f = $null
    foreach ($x in $script:Findings) { if ($x.Key -eq $Key) { $f = $x; break } }
    if (-not $f) {
        if (Test-MicrosoftNoise $Path $Sig $Signer $Indicators) {
            Add-Observation $Module ('Skipped (valid Microsoft signature, no Minecraft evidence): ' + $Name) $Path
            return
        }
        $f = [pscustomobject]@{
            Id = $script:NextId; Key = $Key; Class = 'CLEAN'; Score = 0; Detection = ''; Name = $Name; Path = $Path
            Sha256 = $Sha; Signature = $Sig; Signer = $Signer; Detected = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
            Modules = (New-Object System.Collections.ArrayList); Indicators = (New-Object System.Collections.ArrayList)
            Observed = (New-Object System.Collections.ArrayList); Explanation = ''; Steps = @(); Reviewed = $false
            Runs = (New-Object System.Collections.ArrayList); Confirmation = ''; Verdict = 'UNKNOWN'; Edition = $Edition
        }
        $script:NextId++
        [void]$script:Findings.Add($f)
    }
    if ($Module -and ($f.Modules -notcontains $Module)) { [void]$f.Modules.Add($Module) }
    if ($Sha -and -not $f.Sha256) { $f.Sha256 = $Sha }
    if ($Sig -and (-not $f.Signature -or $f.Signature -eq 'Unknown')) { $f.Signature = $Sig; $f.Signer = $Signer }
    foreach ($i in @($Indicators)) {
        if (@($f.Indicators | Where-Object { $_.Kind -eq $i.Kind }).Count -eq 0) { [void]$f.Indicators.Add($i) }
    }
    foreach ($o in $Observed) { if ($f.Observed -notcontains $o) { [void]$f.Observed.Add($o) } }
    if ($f.Runs -notcontains $script:RunId) { [void]$f.Runs.Add($script:RunId) }
    Update-Finding $f
}

# ---------------------------------------------------------------------------
# Environment helpers
# ---------------------------------------------------------------------------
function Test-IsAdmin {
    try {
        return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-BedrockProc {
    return @(Get-Process -Name 'Minecraft.Windows' -ErrorAction SilentlyContinue)
}

function Get-McVersion {
    if ($script:McVer) { return $script:McVer }
    try {
        $pkg = Get-AppxPackage -Name 'Microsoft.MinecraftUWP' -ErrorAction Stop | Select-Object -First 1
        if ($pkg) { $script:McVer = [string]$pkg.Version }
    } catch { }
    return $script:McVer
}

function Get-BedrockDataRoots {
    $pkg = Join-Path $env:LOCALAPPDATA 'Packages\Microsoft.MinecraftUWP_8wekyb3d8bbwe'
    $roots = New-Object System.Collections.ArrayList
    foreach ($s in @('RoamingState', 'LocalState')) {
        $p = Join-Path $pkg $s
        if (Test-Path -LiteralPath $p) { [void]$roots.Add($p) }
    }
    return @($roots)
}

function Get-BedrockDataFiles {
    param([string[]]$Extensions)
    $out = New-Object System.Collections.ArrayList
    $depth = [int]$script:Cfg.Settings.FileDepth + 1
    foreach ($root in @(Get-BedrockDataRoots)) {
        foreach ($ext in $Extensions) {
            try {
                $files = @(Get-ChildItem -LiteralPath $root -Recurse -Depth $depth -File -Force -Filter ('*' + $ext) -ErrorAction SilentlyContinue)
                foreach ($f in $files) { if ($f.Extension.ToLower() -eq $ext) { [void]$out.Add($f) } }
            } catch { Add-ScanError 'File Scanner' $root $_.Exception.Message }
        }
    }
    return @($out)
}

function Get-BamEntries {
    $out = New-Object System.Collections.ArrayList
    $root = 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings'
    if (-not (Test-Path $root)) { $root = 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\UserSettings' }
    if (-not (Test-Path $root)) { return @() }
    foreach ($sid in @(Get-ChildItem $root -ErrorAction SilentlyContinue)) {
        $key = Get-Item -LiteralPath $sid.PSPath
        foreach ($vn in $key.GetValueNames()) {
            $v = $key.GetValue($vn)
            if ($v -is [byte[]] -and $v.Length -ge 8) {
                $ft = [BitConverter]::ToInt64($v, 0)
                if ($ft -gt 0) { [void]$out.Add([pscustomobject]@{ Time = [DateTime]::FromFileTimeUtc($ft).ToLocalTime(); Path = $vn }) }
            }
        }
    }
    return @($out)
}

function Read-ScriptHead {
    param([string]$Path)
    $res = [pscustomobject]@{ Lines = @(); Text = '' }
    try {
        $fs = New-Object System.IO.FileStream($Path, 'Open', 'Read', 'ReadWrite')
        try {
            $buf = New-Object byte[] 65536
            $n = $fs.Read($buf, 0, $buf.Length)
            $txt = [System.Text.Encoding]::UTF8.GetString($buf, 0, $n)
            $res.Text = $txt
            $lines = @($txt -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -First 3)
            $res.Lines = @($lines | ForEach-Object { Format-Cut $_ 100 })
        } finally { $fs.Dispose() }
    } catch { }
    return $res
}

# ---------------------------------------------------------------------------
# Game folders (derived from the RUNNING game, so third-party launchers/versions are recognised), hash database,
# real PE analysis and content-based file evidence.
# ---------------------------------------------------------------------------
$script:GameRootsCache = $null
$script:GameRootsAt = [datetime]::MinValue
function Get-GameRoots {
    if ($script:GameRootsCache -ne $null -and ((Get-Date) - $script:GameRootsAt).TotalSeconds -lt 30) { return @($script:GameRootsCache) }
    $roots = New-Object System.Collections.ArrayList
    foreach ($p in @(Get-BedrockProc)) {
        $exe = ''
        try { $exe = [string]$p.MainModule.FileName } catch { }
        if (-not $exe) { try { $exe = [string](Get-CimInstance Win32_Process -Filter ('ProcessId=' + $p.Id) -ErrorAction Stop).ExecutablePath } catch { } }
        if ($exe) { $d = (Split-Path -Parent $exe).ToLower(); if ($roots -notcontains $d) { [void]$roots.Add($d) } }
    }
    $script:GameRootsCache = @($roots)
    $script:GameRootsAt = Get-Date
    return @($roots)
}

function Test-InGameRoot {
    param([string]$Path)
    $l = $Path.ToLower()
    foreach ($r in @(Get-GameRoots)) { if ($l.StartsWith($r + '\')) { return $true } }
    return $false
}

function Get-HashDb {
    # Entry fields: sha256, filename, client, platform (Bedrock|Java|Any), type, category, status (legit|malicious), verified (bool), source, updated.
    # The built-in database is intentionally EMPTY: no hash is ever invented. Entries come from the owner (Advanced > Hash database) or the premium ruleset.
    $out = New-Object System.Collections.ArrayList
    foreach ($e in @($script:Cfg.HashDb)) { if ($e.sha256) { [void]$out.Add($e) } }
    foreach ($h in @($script:Cfg.Hashes)) {
        if ($h.Sha256) { [void]$out.Add([pscustomobject]@{ sha256 = $h.Sha256; filename = ''; client = [string]$h.Label; platform = 'Any'; type = 'file'; category = 'known cheat'; status = 'malicious'; verified = $false; source = 'owner list (unverified)'; updated = '' }) }
    }
    foreach ($a in @($script:Cfg.Allow)) {
        if ($a.Hash) { [void]$out.Add([pscustomobject]@{ sha256 = $a.Hash; filename = ''; client = [string]$a.Value; platform = 'Any'; type = 'client'; category = 'allowed client'; status = 'legit'; verified = $true; source = [string]$a.Note; updated = '' }) }
    }
    return @($out)
}

function Find-DbHash {
    # An UNKNOWN hash produces no evidence at all (never automatically suspicious).
    param([string]$Sha, [string]$Edition)
    $res = @()
    if (-not $Sha) { return $res }
    foreach ($e in @(Get-HashDb)) {
        if ($e.sha256.ToLower() -ne $Sha) { continue }
        if ($e.platform -ne 'Any' -and $e.platform -ne $Edition) { continue }
        if ($e.status -eq 'legit') { $res += (New-Indicator 'TrustedReference' ('matches registered official ' + $e.client) -Edition $Edition) }
        else {
            $vtxt = 'UNVERIFIED'
            if ($e.verified -eq $true) { $vtxt = 'verified' }
            $res += (New-Indicator 'KnownHash' ('SHA-256 matches ' + $e.client + ' (' + $vtxt + ' entry)') -Edition $Edition -EKey $Sha -Verified ($e.verified -eq $true))
        }
    }
    return $res
}

function Read-CStr {
    param([byte[]]$B, [int]$Off)
    if ($Off -lt 0 -or $Off -ge $B.Length) { return '' }
    $e = $Off
    while ($e -lt $B.Length -and $B[$e] -ne 0 -and ($e - $Off) -lt 260) { $e++ }
    return [System.Text.Encoding]::ASCII.GetString($B, $Off, $e - $Off)
}

function ConvertTo-FileOffset {
    param($Secs, [uint32]$Rva)
    foreach ($s in $Secs) {
        $span = [Math]::Max([uint32]$s.VSize, [uint32]$s.RSize)
        if ($Rva -ge $s.VA -and $Rva -lt ($s.VA + $span)) { return [int]($Rva - $s.VA + $s.RPtr) }
    }
    return -1
}

function Get-PeInfo {
    # Real PE analysis (read-only): headers, architecture, compile time, sections (+permissions), imports, exports, signature blob, .NET, version strings.
    param([byte[]]$B)
    $r = [pscustomobject]@{ IsPe = $false; Machine = ''; IsDll = $false; Compiled = ''; TimestampOk = $false; Sections = @(); Imports = @{}; Exports = @()
        HasSig = $false; IsDotNet = $false; Version = @{}; WritableExec = $false }
    try {
        if ($B.Length -lt 0x100 -or $B[0] -ne 0x4D -or $B[1] -ne 0x5A) { return $r }
        $pe = [BitConverter]::ToInt32($B, 0x3C)
        if ($pe -le 0 -or ($pe + 24) -gt $B.Length -or $B[$pe] -ne 0x50 -or $B[$pe + 1] -ne 0x45) { return $r }
        $r.IsPe = $true
        $mach = [BitConverter]::ToUInt16($B, $pe + 4)
        $nsec = [BitConverter]::ToUInt16($B, $pe + 6)
        $ts = [BitConverter]::ToUInt32($B, $pe + 8)
        $optsz = [BitConverter]::ToUInt16($B, $pe + 20)
        $chars = [BitConverter]::ToUInt16($B, $pe + 22)
        $r.Machine = switch ($mach) { 0x14c { 'x86' } 0x8664 { 'x64' } 0xAA64 { 'ARM64' } 0x1c0 { 'ARM' } default { ('0x{0:X}' -f $mach) } }
        $r.IsDll = (($chars -band 0x2000) -ne 0)
        if ($ts -gt 0 -and $ts -lt 4102444800) { $r.Compiled = ([datetime]'1970-01-01').AddSeconds($ts).ToString('yyyy-MM-dd') }
        $r.TimestampOk = ($ts -gt 946684800 -and $ts -lt 4102444800)
        $opt = $pe + 24
        $plus = ([BitConverter]::ToUInt16($B, $opt) -eq 0x20B)
        $dd = $opt + 96
        if ($plus) { $dd = $opt + 112 }
        $ndd = [BitConverter]::ToUInt32($B, $dd - 4)
        $dirs = @()
        for ($i = 0; $i -lt [Math]::Min($ndd, 16); $i++) { $dirs += , @([BitConverter]::ToUInt32($B, $dd + $i * 8), [BitConverter]::ToUInt32($B, $dd + $i * 8 + 4)) }
        $secs = @()
        $so = $opt + $optsz
        for ($i = 0; $i -lt $nsec; $i++) {
            $o = $so + $i * 40
            if ($o + 40 -gt $B.Length) { break }
            $fl = [BitConverter]::ToUInt32($B, $o + 36)
            $f = ''
            if ($fl -band 0x40000000) { $f += 'R' }
            if ($fl -band 0x80000000) { $f += 'W' }
            if ($fl -band 0x20000000) { $f += 'X' }
            $secs += [pscustomobject]@{ Name = ([System.Text.Encoding]::ASCII.GetString($B, $o, 8)).TrimEnd([char]0); VSize = [BitConverter]::ToUInt32($B, $o + 8); VA = [BitConverter]::ToUInt32($B, $o + 12)
                RSize = [BitConverter]::ToUInt32($B, $o + 16); RPtr = [BitConverter]::ToUInt32($B, $o + 20); Flags = $f }
            if ($f -match 'W' -and $f -match 'X') { $r.WritableExec = $true }
        }
        $r.Sections = $secs
        if ($dirs.Count -gt 4) { $r.HasSig = ($dirs[4][1] -gt 0) }
        if ($dirs.Count -gt 14) { $r.IsDotNet = ($dirs[14][0] -gt 0) }
        $imps = @{}
        if ($dirs.Count -gt 1 -and $dirs[1][0] -gt 0) {
            $o = ConvertTo-FileOffset $secs $dirs[1][0]
            $n = 0
            while ($o -ge 0 -and ($o + 20) -le $B.Length -and $n -lt 300) {
                $oft = [BitConverter]::ToUInt32($B, $o); $nameRva = [BitConverter]::ToUInt32($B, $o + 12); $ft = [BitConverter]::ToUInt32($B, $o + 16)
                if ($nameRva -eq 0) { break }
                $dll = (Read-CStr $B (ConvertTo-FileOffset $secs $nameRva)).ToLower()
                $funcs = New-Object System.Collections.ArrayList
                $thunk = $ft
                if ($oft) { $thunk = $oft }
                $t = ConvertTo-FileOffset $secs $thunk
                $step = 4
                if ($plus) { $step = 8 }
                while ($t -ge 0 -and ($t + $step) -le $B.Length -and $funcs.Count -lt 3000) {
                    $v = [uint64]0
                    if ($plus) { $v = [BitConverter]::ToUInt64($B, $t) } else { $v = [BitConverter]::ToUInt32($B, $t) }
                    if ($v -eq 0) { break }
                    $ordinal = $false
                    if ($plus) { $ordinal = (($v -shr 63) -eq 1) } else { $ordinal = (($v -shr 31) -eq 1) }
                    if (-not $ordinal) { $no = ConvertTo-FileOffset $secs ([uint32]($v -band 0x7FFFFFFF)); if ($no -ge 0) { [void]$funcs.Add((Read-CStr $B ($no + 2))) } }
                    $t += $step
                }
                $imps[$dll] = @($funcs)
                $o += 20; $n++
            }
        }
        $r.Imports = $imps
        if ($dirs.Count -gt 0 -and $dirs[0][0] -gt 0) {
            $o = ConvertTo-FileOffset $secs $dirs[0][0]
            if ($o -ge 0 -and ($o + 40) -le $B.Length) {
                $cnt = [BitConverter]::ToUInt32($B, $o + 24); $nm = ConvertTo-FileOffset $secs ([BitConverter]::ToUInt32($B, $o + 32))
                $ex = New-Object System.Collections.ArrayList
                for ($i = 0; $i -lt [Math]::Min($cnt, 500) -and $nm -ge 0; $i++) { $q = ConvertTo-FileOffset $secs ([BitConverter]::ToUInt32($B, $nm + 4 * $i)); if ($q -ge 0) { [void]$ex.Add((Read-CStr $B $q)) } }
                $r.Exports = @($ex)
            }
        }
        $rs = @($secs | Where-Object { $_.Name -eq '.rsrc' } | Select-Object -First 1)
        if ($rs.Count -gt 0 -and $rs[0].RPtr -gt 0 -and ($rs[0].RPtr + $rs[0].RSize) -le $B.Length -and $rs[0].RSize -lt 8388608) {
            $off = [int]$rs[0].RPtr
            if ($off % 2 -ne 0) { $off++ }
            $cnt2 = [int]($rs[0].RSize - ($off - $rs[0].RPtr))
            $cnt2 = $cnt2 - ($cnt2 % 2)
            $u = [System.Text.Encoding]::Unicode.GetString($B, $off, $cnt2)
            $vi = @{}
            foreach ($key in @('CompanyName', 'FileDescription', 'ProductName', 'OriginalFilename', 'InternalName', 'FileVersion')) {
                $m = [regex]::Match($u, $key + '\0+([^\0]{1,120})')
                if ($m.Success) { $vi[$key] = $m.Groups[1].Value }
            }
            $r.Version = $vi
        }
    } catch { }
    return $r
}

$script:EngCache = @{}
function Get-NamedEngine {
    param([string]$Name, [string[]]$Texts)
    $key = $Name + ':' + (($Texts -join '|').GetHashCode())
    if (-not $script:EngCache.ContainsKey($key)) {
        $e = New-Object StrEngine
        [void]$e.Build([string[]]$Texts)
        $script:EngCache[$key] = $e
    }
    return $script:EngCache[$key]
}

function Get-DistinctMatches {
    param($Engine, [string[]]$Texts, [byte[]]$Bytes)
    $Engine.Clear()
    $Engine.ScanBytes($Bytes)
    $found = New-Object System.Collections.ArrayList
    foreach ($line in $Engine.Results()) {
        $id = [int]([int]($line.Split('|')[0]) -shr 3)
        if ($id -lt $Texts.Count -and $found -notcontains $Texts[$id]) { [void]$found.Add($Texts[$id]) }
    }
    return @($found | Sort-Object)
}

# Minecraft-specific vocabulary (author knowledge, verification status: unverified; confirm against real samples)
$script:McBedrock = @('Minecraft.Windows.exe', 'Minecraft.Windows', 'com.mojang', 'MinecraftUWP', 'minecraftpe')
$script:McBedrockInternals = @('ClientInstance', 'LocalPlayer', 'MinecraftUIRenderContext', 'MinecraftGame', 'BlockSource', 'PacketSender')
$script:McJava = @('net/minecraft/', 'net.minecraft.', 'net/minecraftforge', 'net/fabricmc', 'net/neoforged', 'javaw.exe', '.minecraft', 'Lnet/minecraft/')
$script:ScannerVocab = @('detected', 'scanning', 'scan complete', 'scan finished', 'signature', 'suspicious', 'detection', 'scanner', 'no java process', 'results opened', 'analyzing', 'analysing', 'report', 'prefetch')

function Get-BytesEvidence {
    # Content-based evidence for one PE image. A detector tool lists the strings it searches for, so ScannerContext voids string-derived claims.
    param([byte[]]$B, [string]$Edition = 'Bedrock', [bool]$Loaded = $false)
    $res = [pscustomobject]@{ Evidence = (New-Object System.Collections.ArrayList); Pe = $null; Lines = @(); Read = $false }
    if (-not $script:NativeOk) { return $res }
    $res.Read = $true
    $pe = Get-PeInfo $B
    $res.Pe = $pe
    if (-not $pe.IsPe) { return $res }
    $ev = $res.Evidence
    $names = @{}
    foreach ($k in $pe.Imports.Keys) { foreach ($f in $pe.Imports[$k]) { $names[([string]$f).ToLower()] = $true } }
    $mcB = @(Get-DistinctMatches (Get-NamedEngine 'mcb' $script:McBedrock) $script:McBedrock $B)
    $mcJ = @(Get-DistinctMatches (Get-NamedEngine 'mcj' $script:McJava) $script:McJava $B)
    $mcI = @(Get-DistinctMatches (Get-NamedEngine 'mci' $script:McBedrockInternals) $script:McBedrockInternals $B)
    $sc = @(Get-DistinctMatches (Get-NamedEngine 'scan' $script:ScannerVocab) $script:ScannerVocab $B)
    $feat = @($script:Cfg.Strings | Where-Object { $_.Group -eq 'Feature' } | ForEach-Object { [string]$_.Text })
    $ft = @()
    if ($feat.Count -gt 0) { $ft = @(Get-DistinctMatches (Get-NamedEngine 'feat' $feat) $feat $B) }
    if ($Edition -eq 'Bedrock' -and $mcB.Count -gt 0) { [void]$ev.Add((New-Indicator 'McProcessReference' ('references ' + (($mcB | Select-Object -First 3) -join ', ')) -Edition 'Bedrock')) }
    if ($Edition -eq 'Java' -and $mcJ.Count -ge 2) { [void]$ev.Add((New-Indicator 'McReferences' ('Java Minecraft references: ' + (($mcJ | Select-Object -First 3) -join ', ')) -Edition 'Java')) }
    if ($sc.Count -ge 3) { [void]$ev.Add((New-Indicator 'ScannerContext' ('contains scanner/detector vocabulary: ' + (($sc | Select-Object -First 4) -join ', ')))) }
    if ($ft.Count -ge 3) { [void]$ev.Add((New-Indicator 'StringCluster' ("$($ft.Count) cheat feature names: " + (($ft | Select-Object -First 6) -join ', ')) -Weight ([Math]::Min(70, 10 * $ft.Count)) -Edition $Edition)) }
    if ($Edition -eq 'Bedrock' -and $mcI.Count -ge 2 -and ($mcB.Count -gt 0 -or $Loaded)) { [void]$ev.Add((New-Indicator 'HooksMcInternals' ('references Bedrock internals: ' + (($mcI | Select-Object -First 4) -join ', ')) -Edition 'Bedrock')) }
    $open = $names.ContainsKey('openprocess')
    $write = ($names.ContainsKey('writeprocessmemory') -or $names.ContainsKey('ntwritevirtualmemory') -or $names.ContainsKey('virtualallocex') -or $names.ContainsKey('ntallocatevirtualmemory'))
    $run = ($names.ContainsKey('createremotethread') -or $names.ContainsKey('createremotethreadex') -or $names.ContainsKey('ntcreatethreadex') -or $names.ContainsKey('queueuserapc') -or $names.ContainsKey('rtlcreateuserthread') -or $names.ContainsKey('setwindowshookexa') -or $names.ContainsKey('setwindowshookexw'))
    if ($open -and $write -and $run) {
        if ($Edition -eq 'Bedrock' -and $mcB.Count -gt 0) { [void]$ev.Add((New-Indicator 'InjectsIntoMinecraft' 'process-injection APIs AND targets Minecraft.Windows.exe' -Edition 'Bedrock')) }
        elseif ($Edition -eq 'Java' -and $mcJ.Count -gt 0) { [void]$ev.Add((New-Indicator 'InjectsIntoMinecraft' 'process-injection APIs AND targets the Java Minecraft process' -Edition 'Java')) }
        else { [void]$ev.Add((New-Indicator 'InjectionImports' 'generic process-injection imports (no Minecraft target)')) }
    }
    if ($pe.WritableExec) { [void]$ev.Add((New-Indicator 'Packed' 'a section is writable AND executable')) }
    $lines = New-Object System.Collections.ArrayList
    $kind = 'EXE'
    if ($pe.IsDll) { $kind = 'DLL' }
    $fw = 'native'
    if ($pe.IsDotNet) { $fw = '.NET' }
    [void]$lines.Add("PE: $($pe.Machine) $kind, compiled $($pe.Compiled), $fw, imports $($pe.Imports.Count) DLLs, exports $(@($pe.Exports).Count)")
    [void]$lines.Add('Sections: ' + ((@($pe.Sections) | ForEach-Object { $_.Name + '(' + $_.Flags + ')' }) -join ' '))
    foreach ($k in @('CompanyName', 'ProductName', 'OriginalFilename')) { if ($pe.Version[$k]) { [void]$lines.Add("${k}: $($pe.Version[$k])") } }
    $res.Lines = @($lines)
    return $res
}

function Get-FileEvidence {
    param([string]$Path, [string]$Edition = 'Bedrock', [bool]$Loaded = $false)
    $empty = [pscustomobject]@{ Evidence = (New-Object System.Collections.ArrayList); Pe = $null; Lines = @(); Read = $false }
    $len = 0
    try { $len = (Get-Item -LiteralPath $Path -Force -ErrorAction Stop).Length } catch { return $empty }
    if ($len -lt 64 -or $len -gt 67108864) { return $empty }
    $bytes = $null
    try { $bytes = [System.IO.File]::ReadAllBytes($Path) } catch { Add-ScanError 'File analysis' $Path $_.Exception.Message; return $empty }
    return (Get-BytesEvidence -B $bytes -Edition $Edition -Loaded $Loaded)
}

# ---------------------------------------------------------------------------
# Shared DLL inspection (used by DLL / Signature / Hash scanners)
#   -Only All       : every indicator (name, location, signature, hash, missing file)
#   -Only Signature : digital-signature indicators only
#   -Only Hash      : known-hash indicator only
# ---------------------------------------------------------------------------
function Inspect-Dll {
    param([string]$Path, [string]$Name, [bool]$Loaded, [bool]$InData = $false, [string]$Only = 'All')
    $exists = $false
    try { $exists = Test-Path -LiteralPath $Path -PathType Leaf } catch { }
    $inSystem = $Path.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase)
    if ($inSystem -and -not $InData) { return }
    $inGame = (Test-PathLike $Path $script:GameDirs) -or (Test-InGameRoot $Path)
    $userW = Test-PathLike $Path $script:UserDirs
    $kindReg = 'File'
    if ($Loaded) { $kindReg = 'Module' }
    Register-Inspected $Path $kindReg

    $sigStatus = 'Unknown'; $signer = ''; $sha = ''
    if ($exists) {
        $sg = Get-Sig $Path
        $sigStatus = $sg.Status; $signer = $sg.Signer
        $sha = Get-Sha $Path
    }
    $ind = New-Object System.Collections.ArrayList
    if ($exists) {
        $al = Test-Allowlist -Name $Name -Path $Path -Sha $sha -Signer $signer -SigStatus $sigStatus
        if ($al.State -eq 'allowed') {
            if ($script:Mod) { $script:Mod.Allowed++ }
            if ($al.Type -eq 'Client') { $script:AllowedClientLoaded = $true }
            Add-Observation $script:Mod.Name ("Verified/allowlisted: $Name - $($al.Note)") $Path
            return
        }
        if ($al.State -eq 'impostor') { [void]$ind.Add((New-Indicator 'Impostor' $al.Note -Edition 'Bedrock')) }
    }
    foreach ($x in @(Find-DbHash $sha 'Bedrock')) { [void]$ind.Add($x) }
    if (@($ind | Where-Object { $_.Kind -eq 'TrustedReference' }).Count -gt 0) {
        Add-Observation $script:Mod.Name "Verified legitimate (hash database): $Name" $Path
        return
    }
    if ($Loaded) { [void]$ind.Add((New-Indicator 'LoadedInProcess' 'module is loaded in the Minecraft process' -Edition 'Bedrock')) }
    if ($inGame -or $InData) { [void]$ind.Add((New-Indicator 'InGameDirectory' 'located in the Minecraft install/data directory' -Edition 'Bedrock')) }

    if ($Only -eq 'All' -or $Only -eq 'Signature') {
        if ($exists) {
            switch ($sigStatus) {
                'Valid' { if (-not $inGame) { [void]$ind.Add((New-Indicator 'UnknownPublisher' "Valid signature from '$signer' (publisher not on the allowlist).")) } }
                'NotSigned' { [void]$ind.Add((New-Indicator 'Unsigned' 'File has no digital signature.')) }
                'NotSupportedFileFormat' { }
                'Unknown' { }
                default { [void]$ind.Add((New-Indicator 'BadSignature' "Signature check returned '$sigStatus'.")) }
            }
        }
    }
    $peLines = @()
    if ($Only -eq 'All') {
        if ($Loaded -and -not $exists) { [void]$ind.Add((New-Indicator 'MissingOnDisk' 'The module is loaded in Minecraft but its file is no longer on disk.')) }
        $tok = Find-Token $Path
        if ($tok -and -not ($sigStatus -eq 'Valid' -and $inGame)) {
            [void]$ind.Add((New-Indicator 'KnownName' "Path/name matches indicator '$($tok.Token)' ($($tok.Desc))." -EKey ('name:' + $tok.Token)))
        }
        if ($Loaded -and $userW -and $exists -and -not $inGame -and -not $InData) { [void]$ind.Add((New-Indicator 'UserFolder' 'Module is loaded from a user-writable folder.')) }
        if ($Loaded -and $exists -and -not $inGame -and -not $InData -and -not $userW -and -not (Test-PathLike $Path @('\Program Files\', '\Program Files (x86)\'))) {
            [void]$ind.Add((New-Indicator 'OddLocation' 'Module is loaded from outside Windows, Program Files and the game folder.'))
        }
        if ($InData -and -not $Loaded) { [void]$ind.Add((New-Indicator 'DllInGameData' 'A DLL is stored inside the Bedrock data folder.' -Edition 'Bedrock')) }
        if ($exists) {
            $fe = Get-FileEvidence -Path $Path -Edition 'Bedrock' -Loaded $Loaded
            foreach ($x in $fe.Evidence) { [void]$ind.Add($x) }
            $peLines = @($fe.Lines)
        }
    }
    $meaningful = @($ind | Where-Object { $_.Cls -ne 'Association' })
    if ($meaningful.Count -gt 0 -or $Loaded) {
        $obs = New-Object System.Collections.ArrayList
        $loadedText = 'File on disk (not loaded in the inspected process)'
        if ($Loaded) { $loadedText = 'Module loaded in Minecraft.Windows.exe' }
        [void]$obs.Add("Type: $loadedText")
        [void]$obs.Add("Signature: $sigStatus$(if ($signer) { ' - ' + $signer })")
        if ($exists) { foreach ($x in @(Get-FileFacts $Path)) { [void]$obs.Add($x) } }
        foreach ($x in $peLines) { [void]$obs.Add($x) }
        Add-Finding -Name $Name -Path $Path -Sha $sha -Sig $sigStatus -Signer $signer -Indicators $ind -Observed @($obs) -Edition 'Bedrock'
    }
}

# ---------------------------------------------------------------------------
# Scan modules
# ---------------------------------------------------------------------------
function Invoke-DllScan {
    param([string]$Only = 'All', [string]$ModuleName = 'DLL Scanner')
    Start-ScanModule $ModuleName 0
    $items = New-Object System.Collections.ArrayList
    $procs = @(Get-BedrockProc)
    if ($procs.Count -eq 0) {
        Add-Observation $ModuleName 'Minecraft is not running: loaded-module inspection skipped, files only.'
    }
    foreach ($p in $procs) {
        try {
            foreach ($m in $p.Modules) {
                if ($Only -ne 'All') {
                    $pth = $m.FileName
                    if ($pth.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase) -or (Test-PathLike $pth $script:GameDirs)) { continue }
                }
                [void]$items.Add([pscustomobject]@{ P = $p; Path = $m.FileName; Name = $m.ModuleName })
            }
        } catch { Add-ScanError $ModuleName "PID $($p.Id)" $_.Exception.Message }
    }
    $data = @()
    if ($script:Cfg.Settings.ScanFiles) { $data = @(Get-BedrockDataFiles @('.dll')) }
    $script:Mod.Total = $items.Count + $data.Count
    $rows = New-Object System.Collections.ArrayList

    foreach ($it in $items) {
        if (Step-ScanModule $it.Name) { break }
        try {
            if ($it.P.HasExited) {
                Add-ScanError $ModuleName "PID $($it.P.Id)" 'Minecraft closed during the scan; remaining modules skipped.'
                break
            }
        } catch { }
        try {
            Inspect-Dll -Path $it.Path -Name $it.Name -Loaded $true -Only $Only
            if ($Only -eq 'Signature') {
                $sg = Get-Sig $it.Path
                [void]$rows.Add([pscustomobject]@{ Name = $it.Name; Status = $sg.Status; Signer = $sg.Signer; Path = $it.Path })
            }
        } catch { Add-ScanError $ModuleName $it.Name $_.Exception.Message }
    }
    if (-not $script:Mod.Cancelled) {
        foreach ($f in $data) {
            if (Step-ScanModule $f.Name) { break }
            try { Inspect-Dll -Path $f.FullName -Name $f.Name -Loaded $false -InData $true -Only $Only }
            catch { Add-ScanError $ModuleName $f.Name $_.Exception.Message }
        }
    }
    if ($Only -eq 'Signature') {
        $script:LastRows = @($rows)
        $script:LastCols = @(
            @{ Key = 'Name'; Title = 'Module'; Width = 26 },
            @{ Key = 'Status'; Title = 'Signature'; Width = 12; Color = { param($v) if ($v -eq 'Valid') { 'Green' } elseif ($v -eq 'NotSigned') { 'Yellow' } else { 'Red' } } },
            @{ Key = 'Signer'; Title = 'Publisher'; Width = 24 },
            @{ Key = 'Path'; Title = 'Location'; Width = [Math]::Max(10, $script:W - 4 - 26 - 12 - 24 - 6); PathStyle = $true }
        )
    }
    Stop-ScanModule
}

function Invoke-SignatureScan { Invoke-DllScan -Only 'Signature' -ModuleName 'Digital Signature Scanner' }

function Invoke-HashScan {
    Start-ScanModule 'Hash Scanner' 0
    $items = New-Object System.Collections.ArrayList
    foreach ($p in @(Get-BedrockProc)) {
        try {
            foreach ($m in $p.Modules) {
                $pth = $m.FileName
                if ($pth.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase) -or (Test-PathLike $pth $script:GameDirs)) { continue }
                [void]$items.Add([pscustomobject]@{ Path = $pth; Name = $m.ModuleName; Source = 'Loaded' })
            }
        } catch { Add-ScanError 'Hash Scanner' "PID $($p.Id)" $_.Exception.Message }
    }
    if ($script:Cfg.Settings.ScanFiles) {
        foreach ($f in @(Get-BedrockDataFiles @('.dll', '.lua'))) {
            [void]$items.Add([pscustomobject]@{ Path = $f.FullName; Name = $f.Name; Source = 'GameData' })
        }
    }
    $script:Mod.Total = $items.Count
    $rows = New-Object System.Collections.ArrayList
    foreach ($it in $items) {
        if (Step-ScanModule $it.Name) { break }
        try {
            $sha = Get-Sha $it.Path
            Register-Inspected $it.Path 'File'
            $verdict = 'No match'
            if (-not $sha) { $verdict = 'Unreadable' }
            $kh = Find-KnownHash $sha
            if ($kh) {
                $verdict = 'KNOWN-BAD: ' + $kh.Label
                $ind = New-Object System.Collections.ArrayList
                [void]$ind.Add((New-Indicator 'KnownHash' "SHA-256 matches known-indicator entry: $($kh.Label)."))
                Add-Finding -Name $it.Name -Path $it.Path -Sha $sha -Indicators $ind -Observed @("Source: $($it.Source)")
            } else {
                $sg = Get-Sig $it.Path
                $al = Test-Allowlist -Name $it.Name -Path $it.Path -Sha $sha -Signer $sg.Signer -SigStatus $sg.Status
                if ($al.State -eq 'allowed') { $verdict = 'Allowlisted' }
            }
            [void]$rows.Add([pscustomobject]@{ Name = $it.Name; Sha = $sha; Source = $it.Source; Verdict = $verdict })
        } catch { Add-ScanError 'Hash Scanner' $it.Name $_.Exception.Message }
    }
    $script:LastRows = @($rows)
    $shaW = 64
    if ($script:W -lt 116) { $shaW = 20 }
    $script:LastCols = @(
        @{ Key = 'Name'; Title = 'File'; Width = 20 },
        @{ Key = 'Sha'; Title = 'SHA-256'; Width = $shaW },
        @{ Key = 'Source'; Title = 'Source'; Width = 8 },
        @{ Key = 'Verdict'; Title = 'Result'; Width = 12; Color = { param($v) if ($v -like 'KNOWN-BAD*') { 'Red' } elseif ($v -eq 'Allowlisted') { 'Green' } else { 'Gray' } } }
    )
    Stop-ScanModule
}

function Add-Event {
    param([datetime]$Time, [string]$Path, [string]$Text)
    if ($script:Events.Count -ge 3000) { return }
    [void]$script:Events.Add([pscustomobject]@{ Time = $Time; Path = $Path; Text = $Text })
}

function Resolve-DevicePath {
    param([string]$P)
    if (-not $P) { return '' }
    if ($P -match '^[A-Za-z]:\\') { return $P }
    if ($P -match '^\\Device\\HarddiskVolume\d+\\(.*)$') {
        $rest = $Matches[1]
        foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
            if ($d.DriveType -eq 'Fixed' -or $d.DriveType -eq 'Removable') {
                $c = $d.Name + $rest
                if (Test-Path -LiteralPath $c) { return $c }
            }
        }
    }
    return ''
}

function Get-RecycleBinEntries {
    # Recycle Bin $I metadata (original path + deletion time) for the CURRENT user. Proves a file was deleted via Explorer, nothing more.
    param([int]$Days)
    $out = New-Object System.Collections.ArrayList
    try {
        $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
            if ($d.DriveType -ne 'Fixed') { continue }
            $dir = $d.Name + '$Recycle.Bin\' + $sid
            if (-not (Test-Path -LiteralPath $dir)) { continue }
            foreach ($f in @(Get-ChildItem -LiteralPath $dir -Force -Filter '$I*' -ErrorAction SilentlyContinue)) {
                try {
                    $b = [System.IO.File]::ReadAllBytes($f.FullName)
                    if ($b.Length -lt 30) { continue }
                    $ver = [BitConverter]::ToInt64($b, 0)
                    $when = [DateTime]::FromFileTime([BitConverter]::ToInt64($b, 16))
                    $path = ''
                    if ($ver -eq 2) {
                        $nameLen = [BitConverter]::ToInt32($b, 24)
                        $path = [System.Text.Encoding]::Unicode.GetString($b, 28, [Math]::Min(($nameLen * 2), $b.Length - 28)).TrimEnd([char]0)
                    } else { $path = [System.Text.Encoding]::Unicode.GetString($b, 24, $b.Length - 24).TrimEnd([char]0) }
                    if ($when -ge (Get-Date).AddDays(-$Days)) { [void]$out.Add([pscustomobject]@{ Path = $path; Deleted = $when }) }
                } catch { }
            }
        }
    } catch { }
    return @($out)
}

function Get-RecentItems {
    # Windows Recent Items (.lnk). Proves the file was OPENED through Explorer/an app. It does not prove execution.
    param([int]$Days)
    $out = New-Object System.Collections.ArrayList
    $dir = Join-Path $env:APPDATA 'Microsoft\Windows\Recent'
    if (-not (Test-Path -LiteralPath $dir)) { return @() }
    $sh = $null
    try { $sh = New-Object -ComObject WScript.Shell } catch { return @() }
    foreach ($l in @(Get-ChildItem -LiteralPath $dir -Filter '*.lnk' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge (Get-Date).AddDays(-$Days) } | Select-Object -First 400)) {
        try { $t = [string]$sh.CreateShortcut($l.FullName).TargetPath; if ($t) { [void]$out.Add([pscustomobject]@{ Target = $t; Opened = $l.LastWriteTime }) } } catch { }
    }
    return @($out)
}

function Invoke-LuaScan {
    Start-ScanModule 'Lua Scanner' 0
    $cands = New-Object System.Collections.ArrayList
    $d = [int]$script:Cfg.Settings.FileDepth
    $luaWords = @('local ', 'function', ' end', 'then', 'require', 'nil')
    if ($script:Cfg.Settings.ScanFiles) {
        foreach ($f in @(Get-BedrockDataFiles @('.lua', '.luac'))) { [void]$cands.Add([pscustomobject]@{ Path = $f.FullName; Name = $f.Name; InData = $true; Disguised = $false; Time = $f.LastWriteTime }) }
        foreach ($r in @(@(Get-BedrockDataRoots) + @((Join-Path $env:USERPROFILE 'Downloads'), (Join-Path $env:USERPROFILE 'Desktop'), (Join-Path $env:USERPROFILE 'Documents')))) {
            if (-not (Test-Path -LiteralPath $r)) { continue }
            $inData = ($r -like '*MinecraftUWP*')
            try {
                foreach ($f in @(Get-ChildItem -LiteralPath $r -Recurse -Depth $d -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Length -gt 40 -and $_.Length -lt 524288 })) {
                    $ext = $f.Extension.ToLower()
                    if ($ext -eq '.lua' -and -not $inData) { [void]$cands.Add([pscustomobject]@{ Path = $f.FullName; Name = $f.Name; InData = $false; Disguised = $false; Time = $f.LastWriteTime }) }
                    elseif (@('.txt', '.dat', '.script', '.cfg', '.bin', '.cache') -contains $ext) { [void]$cands.Add([pscustomobject]@{ Path = $f.FullName; Name = $f.Name; InData = $inData; Disguised = $true; Time = $f.LastWriteTime }) }
                }
            } catch { Add-ScanError 'Lua Scanner' $r $_.Exception.Message }
        }
    }
    $script:Mod.Total = $cands.Count
    $feat = @($script:Cfg.Strings | Where-Object { $_.Group -eq 'Feature' } | ForEach-Object { [string]$_.Text })
    $cli = @($script:Cfg.Strings | Where-Object { $_.Group -eq 'Client' } | ForEach-Object { [string]$_.Text })
    foreach ($c in $cands) {
        if (Step-ScanModule $c.Name) { break }
        try {
            $txt = Read-TextCapped $c.Path
            if ($c.Disguised) {
                $n = 0
                foreach ($w in $luaWords) { if ($txt.Contains($w)) { $n++ } }
                if ($n -lt 4) { continue }
            }
            Register-Inspected $c.Path 'File'
            $sha = Get-Sha $c.Path
            $dec = ConvertFrom-LuaObfuscation $txt
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($dec)
            $ind = New-Object System.Collections.ArrayList
            foreach ($x in @(Find-DbHash $sha 'Bedrock')) { [void]$ind.Add($x) }
            if ($c.InData) { [void]$ind.Add((New-Indicator 'InGameDirectory' 'script is stored in the Bedrock data directory' -Edition 'Bedrock')) }
            if ($c.Disguised) { [void]$ind.Add((New-Indicator 'DisguisedExtension' ('Lua code stored as ' + [IO.Path]::GetExtension($c.Name)) -Edition 'Bedrock')) }
            if ($dec -match '(?i)minecraft|clientinstance|localplayer|bedrock|mcpe') { [void]$ind.Add((New-Indicator 'McReferences' 'script references Minecraft/Bedrock' -Edition 'Bedrock')) }
            $ft = @()
            if ($feat.Count -gt 0) { $ft = @(Get-DistinctMatches (Get-NamedEngine 'feat' $feat) $feat $bytes) }
            if ($ft.Count -ge 3) { [void]$ind.Add((New-Indicator 'StringCluster' ("$($ft.Count) cheat feature names in the script: " + (($ft | Select-Object -First 6) -join ', ')) -Weight ([Math]::Min(70, 10 * $ft.Count)) -Edition 'Bedrock')) }
            if ($cli.Count -gt 0) {
                $cm = @(Get-DistinctMatches (Get-NamedEngine 'cli' $cli) $cli $bytes)
                if ($cm.Count -gt 0) { [void]$ind.Add((New-Indicator 'ClientString' ('known client name in the script: ' + ($cm -join ', ')) -Edition 'Bedrock')) }
            }
            $tok = Find-Token $c.Path
            if ($tok) { [void]$ind.Add((New-Indicator 'KnownName' "Path/name matches indicator '$($tok.Token)'" -EKey ('name:' + $tok.Token))) }
            $own = @($ind | Where-Object { $_.Cls -eq 'Capability' -or $_.Cls -eq 'Identity' -or $_.Kind -eq 'DisguisedExtension' -or $_.Kind -eq 'TrustedReference' })
            if ($own.Count -gt 0) {
                $obs = New-Object System.Collections.ArrayList
                foreach ($x in @(Get-FileFacts $c.Path)) { [void]$obs.Add($x) }
                [void]$obs.Add('Script analysed after decoding escapes, string.char() and "a".."b" concatenation.')
                Add-Finding -Name $c.Name -Path $c.Path -Sha $sha -Sig 'n/a (script)' -Indicators $ind -Observed @($obs) -Edition 'Bedrock'
                Add-Event $c.Time $c.Path 'Script file last modified (a timestamp, not proof it was run)'
            }
        } catch { Add-ScanError 'Lua Scanner' $c.Name $_.Exception.Message }
    }
    Stop-ScanModule
}

function Invoke-ExternalScan {
    # External cheats run OUTSIDE the game. A program running next to Minecraft is not a cheat: it must reference Minecraft AND show capability.
    param([string]$Edition = 'Bedrock')
    $name = 'External Cheat Investigation'
    if ($Edition -eq 'Java') { $name = 'Java External Cheat Investigation' }
    Start-ScanModule $name 0
    $items = New-Object System.Collections.ArrayList
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
        $pp = ''
        try { $pp = [string]$p.Path } catch { }
        if (-not $pp -or $pp.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase)) { continue }
        if (Test-PathLike $pp @('\Program Files\', '\Program Files (x86)\', '\WindowsApps\')) { continue }
        if ($Edition -eq 'Java' -and $pp -match '(?i)\\(java|javaw)\.exe$') { continue }
        if ($Edition -eq 'Bedrock' -and $pp -match '(?i)Minecraft\.Windows\.exe$') { continue }
        [void]$items.Add([pscustomobject]@{ Name = $p.ProcessName; Path = $pp; Id = $p.Id })
    }
    $items = @($items | Sort-Object Path -Unique | Select-Object -First 150)
    $script:Mod.Total = $items.Count
    foreach ($it in $items) {
        if (Step-ScanModule $it.Name) { break }
        try {
            $sg = Get-Sig $it.Path
            $sha = Get-Sha $it.Path
            $al = Test-Allowlist -Name $it.Name -Path $it.Path -Sha $sha -Signer $sg.Signer -SigStatus $sg.Status
            if ($al.State -eq 'allowed') { if ($script:Mod) { $script:Mod.Allowed++ }; continue }
            $fe = Get-FileEvidence -Path $it.Path -Edition $Edition
            $ind = New-Object System.Collections.ArrayList
            foreach ($x in $fe.Evidence) { [void]$ind.Add($x) }
            foreach ($x in @(Find-DbHash $sha $Edition)) { [void]$ind.Add($x) }
            $tok = Find-Token $it.Path
            if ($tok) { [void]$ind.Add((New-Indicator 'KnownName' "process path matches indicator '$($tok.Token)'" -EKey ('name:' + $tok.Token) -Edition $Edition)) }
            $own = @($ind | Where-Object { $_.Cls -eq 'Capability' -or $_.Cls -eq 'Identity' -or $_.Kind -eq 'TrustedReference' })
            if ($own.Count -gt 0) {
                Register-Inspected $it.Path 'File'
                $obs = New-Object System.Collections.ArrayList
                [void]$obs.Add("Running process: $($it.Name) (PID $($it.Id)), signature $($sg.Status) $($sg.Signer)")
                foreach ($x in $fe.Lines) { [void]$obs.Add($x) }
                if ($sg.Status -eq 'NotSigned') { [void]$ind.Add((New-Indicator 'Unsigned' 'no digital signature')) }
                Add-Finding -Name ([IO.Path]::GetFileName($it.Path)) -Path $it.Path -Sha $sha -Sig $sg.Status -Signer $sg.Signer -Indicators $ind -Observed @($obs) -Edition $Edition
            }
        } catch { Add-ScanError $name $it.Name $_.Exception.Message }
    }
    Stop-ScanModule
}

function Invoke-InternalScan {
    # Internal cheats live inside the game process: loaded modules, DLL integrity, memory integrity and injection evidence must agree.
    Invoke-DllScan
    if (-not $script:CancelAll) { Invoke-StringScan }
    if (-not $script:CancelAll) { Invoke-MemoryScan }
    Start-ScanModule 'Internal Cheat Investigation' 0
    $subjects = @($script:Findings | Where-Object { $_.Class -ne 'CLEAN' -and $_.Edition -eq 'Bedrock' -and @($_.Indicators | Where-Object { $_.Kind -eq 'LoadedInProcess' -or $_.Kind -eq 'MappedPE' }).Count -gt 0 })
    $script:Mod.Total = $subjects.Count
    foreach ($f in $subjects) {
        if (Step-ScanModule $f.Name) { break }
        $by = @($f.Modules | Where-Object { $_ -ne 'Correlation' })
        $line = 'Supported independently by ' + $by.Count + ' scanner(s): ' + ($by -join ', ')
        if (@($f.Observed) -notcontains $line) { [void]$f.Observed.Add($line) }
    }
    Stop-ScanModule
}

function Invoke-Correlation {
    # One investigation per related group (same indicator name or same folder). Evidence is merged by kind+key, so the same
    # fact seen by several scanners is counted ONCE. The timeline says what each Windows artifact actually proves.
    $rank = @{ CONFIRMED = 5; HIGH = 4; SUSPICIOUS = 3; REVIEW = 2; UNKNOWN = 1; UNRELATED = 0; LEGIT = 0 }
    $cand = @($script:Findings | Where-Object { $_.Key -notlike 'corr|*' -and $rank[$_.Verdict] -ge 2 })
    $groups = @{}
    foreach ($f in $cand) {
        $keys = New-Object System.Collections.ArrayList
        foreach ($i in $f.Indicators) { if ($i.EKey -like 'name:*') { [void]$keys.Add($i.EKey) } }
        if ($f.Path -and $f.Path -match '^[A-Za-z]:\\') { [void]$keys.Add('dir:' + (Split-Path -Parent $f.Path).ToLower()) }
        foreach ($k in ($keys | Select-Object -Unique)) {
            if (-not $groups.ContainsKey($k)) { $groups[$k] = New-Object System.Collections.ArrayList }
            [void]$groups[$k].Add($f)
        }
    }
    foreach ($gk in @($groups.Keys)) {
        $members = @($groups[$gk] | Select-Object -Unique)
        if ($members.Count -lt 2) { continue }
        $ind = New-Object System.Collections.ArrayList
        foreach ($m in $members) { foreach ($i in $m.Indicators) { [void]$ind.Add($i) } }
        $edition = [string]$members[0].Edition
        $u = Get-Verdict @($ind) $edition
        $best = ($members | ForEach-Object { $rank[$_.Verdict] } | Measure-Object -Maximum).Maximum
        if ($rank[$u.Verdict] -le $best) { continue }
        $obs = New-Object System.Collections.ArrayList
        foreach ($m in $members) { [void]$obs.Add('Related: ' + $m.Name + ' [' + (Get-VerdictLabel $m.Verdict) + ']') }
        $ev = @($script:Events | Where-Object { $ep = $_.Path; @($members | Where-Object { $_.Path -and $ep -and $ep.ToLower().StartsWith((Split-Path -Parent $_.Path).ToLower()) }).Count -gt 0 })
        foreach ($m in $members) {
            if ($m.Path -and (Test-Path -LiteralPath $m.Path -ErrorAction SilentlyContinue)) {
                try {
                    $fi = Get-Item -LiteralPath $m.Path -Force
                    $ev += [pscustomobject]@{ Time = $fi.CreationTime; Path = $m.Path; Text = ('File created: ' + $fi.Name + ' (creation time only)') }
                    $ev += [pscustomobject]@{ Time = $fi.LastWriteTime; Path = $m.Path; Text = ('File modified: ' + $fi.Name + ' (modification time only)') }
                } catch { }
            }
        }
        foreach ($pr in @(Get-BedrockProc)) { try { $ev += [pscustomobject]@{ Time = $pr.StartTime; Path = ''; Text = 'Minecraft Bedrock process started' } } catch { } }
        [void]$obs.Add('Timeline (what each artifact proves: BAM/Prefetch = the program was executed; file times = created/modified only; Recent Items = opened):')
        foreach ($e in @($ev | Sort-Object Time | Select-Object -First 14)) { [void]$obs.Add('  ' + $e.Time.ToString('yyyy-MM-dd HH:mm:ss') + '  ' + $e.Text) }
        Add-Finding -Name ('Related evidence: ' + ($members[0].Name)) -Key ('corr|' + $gk) -Module 'Correlation' -Indicators $ind -Observed @($obs) -Sig 'n/a' -Edition $edition
    }
}

function Invoke-RecentFileScan {
    # Recently created/modified/opened/deleted files. Each Windows artifact proves something different; the report says what.
    param([string]$Edition = 'Bedrock')
    $name = 'Recent File Activity'
    if ($Edition -eq 'Java') { $name = 'Java Recent File History' }
    Start-ScanModule $name 0
    $days = [int]$script:Cfg.Settings.RecentDays
    $cut = (Get-Date).AddDays(-$days)
    $depth = [int]$script:Cfg.Settings.FileDepth
    $exts = @('.dll', '.lua', '.exe', '.zip', '.rar', '.7z')
    if ($Edition -eq 'Java') { $exts = @('.jar', '.dll', '.exe', '.zip', '.rar', '.7z') }
    $roots = @((Join-Path $env:USERPROFILE 'Downloads'), (Join-Path $env:USERPROFILE 'Desktop'), (Join-Path $env:USERPROFILE 'Documents'), $env:TEMP, 'C:\Users\Public')
    if ($Edition -eq 'Bedrock') { $roots = $roots + @(Get-BedrockDataRoots) } else { $roots = $roots + @(Get-JavaGameDirs) }
    $script:Mod.Total = $roots.Count + 2
    $hits = New-Object System.Collections.ArrayList
    foreach ($r in $roots) {
        if (Step-ScanModule $r) { break }
        if (-not (Test-Path -LiteralPath $r)) { continue }
        try {
            $found = @(Get-ChildItem -LiteralPath $r -Recurse -Depth $depth -File -Force -ErrorAction SilentlyContinue |
                Where-Object { $exts -contains $_.Extension.ToLower() -and ($_.LastWriteTime -ge $cut -or $_.CreationTime -ge $cut) })
            foreach ($f in $found) { [void]$hits.Add($f) }
            $script:Mod.Total += $found.Count
        } catch { Add-ScanError $name $r $_.Exception.Message }
    }
    # artifacts beyond the file system
    if (-not $script:Mod.Cancelled -and (Step-ScanModule 'Windows Recent Items')) { }
    foreach ($ri in @(Get-RecentItems $days)) {
        $x = [IO.Path]::GetExtension($ri.Target).ToLower()
        if ($exts -contains $x) { Add-Observation $name ('Recent Items: ' + [IO.Path]::GetFileName($ri.Target) + ' was OPENED (does not prove it was executed)') $ri.Target $ri.Opened.ToString('yyyy-MM-dd HH:mm'); Add-Event $ri.Opened $ri.Target ('Windows Recent Items: opened ' + [IO.Path]::GetFileName($ri.Target)) }
    }
    if (-not $script:Mod.Cancelled -and (Step-ScanModule 'Recycle Bin metadata')) { }
    foreach ($rb in @(Get-RecycleBinEntries $days)) {
        $x = [IO.Path]::GetExtension($rb.Path).ToLower()
        if ($exts -contains $x) {
            Add-Observation $name ('Recycle Bin: ' + $rb.Path + ' was deleted (original location recorded)') $rb.Path $rb.Deleted.ToString('yyyy-MM-dd HH:mm')
            Add-Event $rb.Deleted $rb.Path ('Deleted to the Recycle Bin: ' + [IO.Path]::GetFileName($rb.Path))
            $tk = Find-Token $rb.Path
            if ($tk) {
                $ind = New-Object System.Collections.ArrayList
                [void]$ind.Add((New-Indicator 'KnownName' "deleted file name matches indicator '$($tk.Token)'" -EKey ('name:' + $tk.Token)))
                Add-Finding -Name ([IO.Path]::GetFileName($rb.Path)) -Path $rb.Path -Key ('deleted|' + $rb.Path.ToLower()) -Indicators $ind -Observed @('The file is in the Recycle Bin; only its recorded path and deletion time are known.') -Sig 'n/a' -Edition $Edition
            }
        }
    }
    $rows = New-Object System.Collections.ArrayList
    $deep = 0
    if (-not $script:Mod.Cancelled) {
        foreach ($f in @($hits | Sort-Object LastWriteTime -Descending)) {
            if (Step-ScanModule $f.Name) { break }
            try {
                Register-Inspected $f.FullName 'File'
                $when = $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')
                Add-Observation $name "Recent $($f.Extension.ToLower()) file: $($f.Name)" $f.FullName $when
                Add-Event $f.CreationTime $f.FullName ('File created: ' + $f.Name + ' (creation time only)')
                if ($rows.Count -lt 40) { [void]$rows.Add([pscustomobject]@{ When = $when; Name = $f.Name; Type = $f.Extension.ToLower(); Path = $f.FullName }) }
                $ind = New-Object System.Collections.ArrayList
                $tok = Find-Token $f.FullName
                if ($tok) { [void]$ind.Add((New-Indicator 'KnownName' "Recent file path/name matches indicator '$($tok.Token)'" -EKey ('name:' + $tok.Token) -Edition $Edition)) }
                $obs = New-Object System.Collections.ArrayList
                if (($f.Extension -eq '.exe' -or $f.Extension -eq '.dll') -and $deep -lt 40) {
                    $deep++
                    $fe = Get-FileEvidence -Path $f.FullName -Edition $Edition
                    foreach ($x in $fe.Evidence) { [void]$ind.Add($x) }
                    foreach ($x in $fe.Lines) { [void]$obs.Add($x) }
                }
                $sha = Get-Sha $f.FullName
                foreach ($x in @(Find-DbHash $sha $Edition)) { [void]$ind.Add($x) }
                $own = @($ind | Where-Object { $_.Cls -eq 'Capability' -or $_.Cls -eq 'Identity' -or $_.Kind -eq 'TrustedReference' })
                if ($own.Count -gt 0) {
                    foreach ($x in @(Get-FileFacts $f.FullName)) { [void]$obs.Add($x) }
                    Add-Finding -Name $f.Name -Path $f.FullName -Sha $sha -Indicators $ind -Observed @($obs) -Sig 'n/a' -Edition $Edition
                }
            } catch { Add-ScanError $name $f.Name $_.Exception.Message }
        }
    }
    $script:LastRows = @($rows)
    $script:LastCols = @(
        @{ Key = 'When'; Title = 'Modified'; Width = 16 },
        @{ Key = 'Type'; Title = 'Type'; Width = 5 },
        @{ Key = 'Name'; Title = 'File'; Width = 28 },
        @{ Key = 'Path'; Title = 'Location'; Width = [Math]::Max(10, $script:W - 4 - 16 - 5 - 28 - 6); PathStyle = $true }
    )
    Stop-ScanModule
}

# ---------------------------------------------------------------------------
# String scanner: plain, UTF-16, reversed, Base64 and single-byte-XOR forms,
# plus Lua escape / string.char / concatenation decoding. Read-only.
# ---------------------------------------------------------------------------
$script:FormName = @('plain', 'utf16', 'reversed', 'base64', 'xor')

function ConvertFrom-LuaObfuscation {
    param([string]$Text)
    $t = $Text
    for ($round = 0; $round -lt 2; $round++) {
        $t = [regex]::Replace($t, 'string\.char\(\s*([0-9,\s]+?)\s*\)', {
            param($m)
            $chars = foreach ($n in ($m.Groups[1].Value -split '\s*,\s*')) {
                $v = 0
                if ([int]::TryParse($n, [ref]$v) -and $v -ge 0 -and $v -le 255) { [char]$v }
            }
            '"' + (-join $chars) + '"'
        })
        $t = [regex]::Replace($t, '\\(\d{1,3})', { param($m) $v = [int]$m.Groups[1].Value; if ($v -le 255) { [string][char]$v } else { $m.Value } })
        $t = [regex]::Replace($t, '\\x([0-9A-Fa-f]{2})', { param($m) [string][char][Convert]::ToInt32($m.Groups[1].Value, 16) })
        $t = [regex]::Replace($t, '\\u\{([0-9A-Fa-f]{1,4})\}', { param($m) [string][char][Convert]::ToInt32($m.Groups[1].Value, 16) })
        $t = [regex]::Replace($t, '(["''])\s*\.\.\s*\1', '')
    }
    return $t
}

function Read-TextCapped {
    param([string]$Path, [int]$MaxBytes = 4194304)
    $fs = New-Object System.IO.FileStream($Path, 'Open', 'Read', 'ReadWrite')
    try {
        $buf = New-Object byte[] $MaxBytes
        $n = $fs.Read($buf, 0, $buf.Length)
        return [System.Text.Encoding]::UTF8.GetString($buf, 0, $n)
    } finally { $fs.Dispose() }
}

function ConvertFrom-StringHits {
    param([string[]]$Raw, $Sigs)
    $byId = @{}
    foreach ($line in @($Raw)) {
        $p = $line.Split('|')
        $code = [int]$p[0]
        $id = $code -shr 3
        $form = $code -band 7
        if ($id -ge @($Sigs).Count) { continue }
        if (-not $byId.ContainsKey($id)) { $byId[$id] = [pscustomobject]@{ Sig = @($Sigs)[$id]; Forms = @{}; Total = [long]0 } }
        $o = $byId[$id]
        $o.Forms[$form] = [pscustomobject]@{ Count = [long]$p[1]; Offsets = $p[2]; Key = [int]$p[3] }
        $o.Total += [long]$p[1]
    }
    return @($byId.Values)
}

function Format-StringHit {
    param($Hit)
    $forms = @()
    foreach ($k in @($Hit.Forms.Keys | Sort-Object)) {
        $f = $Hit.Forms[$k]
        $txt = "$($script:FormName[$k]) x$($f.Count)"
        if ($k -eq 4) { $txt += (' key 0x{0:X2}' -f $f.Key) }
        $first = ($f.Offsets -split ';')[0]
        if ($first) { $txt += " @0x$first" }
        $forms += $txt
    }
    return ("'" + $Hit.Sig.Text + "' (" + ($forms -join ', ') + ')')
}

function Add-StringFinding {
    param([string]$Name, [string]$Path, [string]$Key, [string]$Scope, [string[]]$Raw, $Sigs, [bool]$ClientAllowed, [string]$Sha = '', [string]$AssocKind = '', [string]$AssocText = '')
    $hits = @(ConvertFrom-StringHits $Raw $Sigs)
    if ($hits.Count -eq 0) { return }
    $feat = @($hits | Where-Object { $_.Sig.Group -eq 'Feature' -or ($_.Sig.Group -eq 'Utility' -and -not $ClientAllowed) })
    $cli = @($hits | Where-Object { $_.Sig.Group -eq 'Client' })
    $obf = @($hits | Where-Object { $_.Sig.Group -ne 'Utility' -and @($_.Forms.Keys | Where-Object { $_ -ge 2 }).Count -gt 0 })

    $ind = New-Object System.Collections.ArrayList
    if ($feat.Count -ge 3) {
        $names = (@($feat | Select-Object -First 8 | ForEach-Object { $_.Sig.Text }) -join ', ')
        [void]$ind.Add((New-Indicator 'StringCluster' "$($feat.Count) distinct cheat-related strings in $Scope ($names)." -Weight ([Math]::Min(70, 10 * $feat.Count))))
    }
    if ($cli.Count -gt 0) {
        $cn = (@($cli | ForEach-Object { $_.Sig.Text }) -join ', ')
        [void]$ind.Add((New-Indicator 'ClientString' "Known client name found in ${Scope}: $cn."))
    }
    if ($obf.Count -gt 0 -and $ind.Count -gt 0) {
        $on = (@($obf | Select-Object -First 6 | ForEach-Object { $_.Sig.Text }) -join ', ')
        [void]$ind.Add((New-Indicator 'ObfuscatedString' "Some of these strings were stored reversed, Base64- or XOR-encoded ($on)."))
    }
    if ($ind.Count -eq 0) { return }
    if ($AssocKind) { [void]$ind.Add((New-Indicator $AssocKind $AssocText -Edition 'Bedrock')) }

    $obs = New-Object System.Collections.ArrayList
    [void]$obs.Add("Scope: $Scope")
    foreach ($h in @($hits | Sort-Object Total -Descending | Select-Object -First 12)) { [void]$obs.Add('String: ' + (Format-StringHit $h)) }
    Add-Finding -Name $Name -Path $Path -Sha $Sha -Key $Key -Indicators $ind -Observed @($obs)
}

function Invoke-StringScan {
    param([switch]$MemoryOnly)
    $name = 'String Scanner'
    Start-ScanModule $name 0
    if (-not $script:NativeOk) {
        Add-ScanError $name 'native helper' 'The string engine could not be compiled on this system.'
        Stop-ScanModule
        return
    }
    $sigs = @($script:Cfg.Strings)
    if ($sigs.Count -eq 0) {
        Add-Observation $name 'No string signatures are configured.'
        Stop-ScanModule
        return
    }
    $eng = New-Object StrEngine
    [void]$eng.Build([string[]]@($sigs | ForEach-Object { [string]$_.Text }))
    $heapCap = [long]536870912
    if ($script:Cfg.Settings.StringScope -eq 'Deep') { $heapCap = [long]3221225472 }

    # --- file targets (Bedrock data DLLs and Lua scripts) ---
    $fileTargets = New-Object System.Collections.ArrayList
    if (-not $MemoryOnly -and $script:Cfg.Settings.ScanFiles) {
        foreach ($f in @(Get-BedrockDataFiles @('.dll'))) { [void]$fileTargets.Add([pscustomobject]@{ Path = $f.FullName; Name = $f.Name; Kind = 'dll' }) }
        foreach ($f in @(Get-BedrockDataFiles @('.lua'))) { [void]$fileTargets.Add([pscustomobject]@{ Path = $f.FullName; Name = $f.Name; Kind = 'lua' }) }
    }

    # --- memory targets ---
    $memItems = New-Object System.Collections.ArrayList
    $probes = New-Object System.Collections.ArrayList
    $allowedLoaded = $false
    try {
        if ($script:Cfg.Settings.ScanMemory) {
            foreach ($p in @(Get-BedrockProc)) {
                $probe = New-Object MemProbe
                $rc = $probe.Open($p.Id)
                if ($rc -ne 0) { if ($rc -eq 5) { $script:MemoryDenied = $true }; Add-ScanError $name "PID $($p.Id)" "Windows did not allow reading Minecraft's memory (error $rc)."; continue }
                [void]$probes.Add($probe)
                [void]$probe.Collect()
                try {
                    foreach ($m in $p.Modules) {
                        $path = $m.FileName
                        if ($path.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase) -or (Test-PathLike $path $script:GameDirs)) { continue }
                        $sg = Get-Sig $path
                        $al = Test-Allowlist -Name $m.ModuleName -Path $path -Sha (Get-Sha $path) -Signer $sg.Signer -SigStatus $sg.Status
                        if ($al.State -eq 'allowed') { if ($al.Type -eq 'Client') { $allowedLoaded = $true }; continue }
                        [void]$memItems.Add([pscustomobject]@{ Type = 'Image'; Probe = $probe; ProcId = $p.Id; Name = $m.ModuleName; Path = $path; Base = [long]$m.BaseAddress.ToInt64(); Size = [long]$m.ModuleMemorySize; First = $false; Last = $false })
                    }
                } catch { Add-ScanError $name "PID $($p.Id)" $_.Exception.Message }
                $heap = New-Object System.Collections.ArrayList
                $heapBytes = [long]0
                for ($i = 0; $i -lt $probe.AllocCount(); $i++) {
                    $a = $probe.GetAlloc($i)
                    if ($a[2] -eq 1) {
                        [void]$memItems.Add([pscustomobject]@{ Type = 'Exec'; Probe = $probe; ProcId = $p.Id; Name = ('Executable allocation @0x' + $a[0].ToString('X')); Path = ''; Base = [long]$a[0]; Size = [long]$a[1]; First = $false; Last = $false })
                    } elseif ($heapBytes -lt $heapCap) {
                        $heapBytes += [long]$a[1]
                        [void]$heap.Add([pscustomobject]@{ Type = 'Heap'; Probe = $probe; ProcId = $p.Id; Name = 'Process memory (heap)'; Path = ''; Base = [long]$a[0]; Size = [long]$a[1]; First = $false; Last = $false })
                    }
                }
                if ($heap.Count -gt 0) {
                    $heap[0].First = $true
                    $heap[$heap.Count - 1].Last = $true
                    foreach ($h in $heap) { [void]$memItems.Add($h) }
                }
            }
        } else { Add-Observation $name 'Memory string scanning is switched off in Settings.' }
        if (-not $script:Cfg.Settings.ScanMemory -or @(Get-BedrockProc).Count -eq 0) {
            if (@(Get-BedrockProc).Count -eq 0) { Add-Observation $name 'Minecraft is not running: memory strings were not scanned.'; Add-Coverage 'String scan of game memory' 'skipped' 'Minecraft was not running' }
        }

        $script:Mod.Total = $fileTargets.Count + $memItems.Count

        foreach ($t in $fileTargets) {
            if (Step-ScanModule $t.Name) { break }
            try {
                Register-Inspected $t.Path 'File'
                $sha = Get-Sha $t.Path
                if ($t.Kind -eq 'dll') {
                    $sg = Get-Sig $t.Path
                    $al = Test-Allowlist -Name $t.Name -Path $t.Path -Sha $sha -Signer $sg.Signer -SigStatus $sg.Status
                    if ($al.State -eq 'allowed') { if ($al.Type -eq 'Client') { $allowedLoaded = $true }; continue }
                }
                $eng.Clear()
                if ($t.Kind -eq 'lua') {
                    $dec = ConvertFrom-LuaObfuscation (Read-TextCapped $t.Path)
                    $eng.ScanBytes([System.Text.Encoding]::UTF8.GetBytes($dec))
                } else {
                    [void]$eng.ScanFile($t.Path, [long]209715200)
                }
                Add-StringFinding -Name $t.Name -Path $t.Path -Key $t.Path.ToLower() -Scope 'the file contents' -Raw $eng.Results() -Sigs $sigs -ClientAllowed $allowedLoaded -Sha $sha -AssocKind 'InGameDirectory' -AssocText 'stored in the Bedrock data directory'
            } catch { Add-ScanError $name $t.Name $_.Exception.Message }
        }

        if (-not $script:Mod.Cancelled) {
            foreach ($it in $memItems) {
                if (Step-ScanModule ($it.Type + ': ' + $it.Name)) { break }
                try {
                    switch ($it.Type) {
                        'Image' {
                            $eng.Clear()
                            [void]$it.Probe.ScanRange($eng, $it.Base, $it.Size)
                            Add-StringFinding -Name $it.Name -Path $it.Path -Key $it.Path.ToLower() -Scope 'the loaded module image in memory' -Raw $eng.Results() -Sigs $sigs -ClientAllowed $allowedLoaded -AssocKind 'LoadedInProcess' -AssocText 'module image inside the Minecraft process'
                        }
                        'Exec' {
                            $eng.Clear()
                            [void]$it.Probe.ScanRange($eng, $it.Base, $it.Size)
                            Add-StringFinding -Name $it.Name -Path '' -Key ("str|mem|$($it.ProcId)|" + $it.Base.ToString('X')) -Scope 'an executable allocation that is not a listed module' -Raw $eng.Results() -Sigs $sigs -ClientAllowed $allowedLoaded -AssocKind 'LoadedInProcess' -AssocText 'executable memory inside the Minecraft process'
                        }
                        'Heap' {
                            if ($it.First) { $eng.Clear() }
                            [void]$it.Probe.ScanRange($eng, $it.Base, $it.Size)
                            if ($it.Last) {
                                Add-StringFinding -Name $it.Name -Path '' -Key "str|mem|$($it.ProcId)|heap" -Scope 'game heap memory' -Raw $eng.Results() -Sigs $sigs -ClientAllowed $allowedLoaded -AssocKind 'LoadedInProcess' -AssocText 'memory of the Minecraft process'
                            }
                        }
                    }
                } catch { Add-ScanError $name $it.Name $_.Exception.Message }
            }
        }
    } finally {
        foreach ($pr in $probes) { try { $pr.Close() } catch { } }
    }
    if ($allowedLoaded) { Add-Observation $name 'An allowed client is loaded: utility-type strings were not counted.' }
    Stop-ScanModule
}

function Invoke-MemoryScan {
    $name = 'Memory Integrity Scanner'
    Start-ScanModule $name 0
    $procs = @(Get-BedrockProc)
    if ($procs.Count -eq 0) {
        Add-Observation $name 'Minecraft is not running: memory inspection skipped.'
        Add-Coverage 'Memory integrity' 'skipped' 'Minecraft was not running'
        Stop-ScanModule
        return
    }
    if (-not $script:NativeOk) {
        Add-Coverage 'Memory integrity' 'skipped' 'the memory helper could not be built on this PC'
        Add-ScanError $name 'native helper' 'The memory inspection helper could not be compiled on this system.'
        Stop-ScanModule
        return
    }
    $probes = New-Object System.Collections.ArrayList
    $plan = New-Object System.Collections.ArrayList
    $rwx = 0
    try {
        foreach ($p in $procs) {
            $probe = New-Object MemProbe
            $rc = $probe.Open($p.Id)
            if ($rc -ne 0) {
                if ($rc -eq 5) { $script:MemoryDenied = $true }
                Add-Coverage 'Memory integrity' 'incomplete' "Windows did not allow reading Minecraft's memory (error $rc); needs administrator permission"
                Add-ScanError $name "PID $($p.Id)" "Windows did not allow reading Minecraft's memory (error $rc)."
                continue
            }
            [void]$probes.Add($probe)
            $n = $probe.Collect()
            $rwx += $probe.RwxCount
            for ($i = 0; $i -lt $n; $i++) { [void]$plan.Add([pscustomobject]@{ Probe = $probe; Index = $i; ProcId = $p.Id }) }
        }
        $script:Mod.Total = $plan.Count
        foreach ($w in $plan) {
            if (Step-ScanModule ("PID $($w.ProcId) allocation $($w.Index + 1)/$($plan.Count)")) { break }
            try {
                $hit = $w.Probe.Check($w.Index)
                if ($hit) {
                    $parts = $hit.Split('|')
                    $ind = New-Object System.Collections.ArrayList
                    [void]$ind.Add((New-Indicator 'MappedPE' "An executable allocation at 0x$($parts[1]) starts with a valid PE header but is not backed by a file or listed as a module."))
                    $obs = @("PID: $($w.ProcId)", "Address: 0x$($parts[1])", "First region size: $($parts[2]) bytes", "Region protection flags: 0x$($parts[3])", 'Source: VirtualQueryEx / ReadProcessMemory (read-only)')
                    Add-Finding -Name ("Mapped PE image @0x" + $parts[1]) -Key ("mem|$($w.ProcId)|$($parts[1])") -Indicators $ind -Observed $obs -Sig 'n/a (memory)'
                }
            } catch { Add-ScanError $name "allocation $($w.Index)" $_.Exception.Message }
        }
    } finally {
        foreach ($pr in $probes) { try { $pr.Close() } catch { } }
    }
    if ($rwx -gt 0) {
        Add-Observation $name "Large private read-write-execute regions: $rwx (informational; drivers and runtimes can create these)."
    }
    Stop-ScanModule
}

function Invoke-InjectionScan {
    param([switch]$SkipTraces, [switch]$TracesOnly)
    $name = 'Injection Investigation'
    if (-not (Test-IsAdmin)) { $SkipTraces = $true }
    if ($SkipTraces -and -not $TracesOnly) { Add-Coverage 'Windows traces (BAM/Prefetch)' 'incomplete' 'needs administrator permission' }
    $doTraces = $script:Cfg.Settings.ScanTraces -and -not $SkipTraces
    Start-ScanModule $name 0
    $tokens = @(Get-ScanTokens)
    $work = New-Object System.Collections.ArrayList
    $cut = (Get-Date).AddDays(-14)

    $bam = @()
    if ($doTraces) {
        try { $bam = @(Get-BamEntries) } catch { Add-ScanError $name 'BAM registry' $_.Exception.Message }
    }
    foreach ($e in $bam) {
        if ($e.Time -ge $cut) { [void]$work.Add([pscustomobject]@{ Type = 'BAM'; Name = $e.Path; Path = $e.Path; Time = $e.Time }) }
    }
    $pfDir = Join-Path $env:SystemRoot 'Prefetch'
    $pf = @()
    $pfOk = $false
    if ($doTraces) {
        try { $pf = @(Get-ChildItem -LiteralPath $pfDir -Filter '*.pf' -ErrorAction Stop); $pfOk = $true }
        catch { Add-ScanError $name 'Prefetch' $_.Exception.Message }
    }
    foreach ($f in $pf) { [void]$work.Add([pscustomobject]@{ Type = 'Prefetch'; Name = $f.Name; Path = $f.FullName; Time = $f.LastWriteTime }) }
    if (-not $TracesOnly) {
        foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
            $pp = ''
            try { $pp = [string]$p.Path } catch { }
            [void]$work.Add([pscustomobject]@{ Type = 'Process'; Name = $p.ProcessName; Path = $pp; Time = [datetime]::MinValue; Pid = $p.Id })
        }
    }
    $script:Mod.Total = $work.Count + 1

    if (Step-ScanModule 'Windows traces check') { Stop-ScanModule; return }
    if (-not $doTraces -and -not $TracesOnly) { Add-Observation $name 'Windows traces (BAM/Prefetch) were not read: Windows only lets administrators read them.' }
    if ($pfOk -and $pf.Count -eq 0) {
        $svc = 'unknown'
        try { $svc = [string](Get-Service -Name 'SysMain' -ErrorAction Stop).Status } catch { }
        $ind = New-Object System.Collections.ArrayList
        [void]$ind.Add((New-Indicator 'TraceCleared' 'The Prefetch folder contains no .pf files.'))
        Add-Finding -Name 'Prefetch folder is empty' -Path $pfDir -Key 'trace|prefetch-empty' -Indicators $ind -Sig 'n/a' -Observed @("SysMain service status: $svc", 'Prefetch can be empty if SysMain is disabled or the files were cleared.')
    }

    foreach ($w in $work) {
        if (Step-ScanModule ($w.Type + ': ' + $w.Name)) { break }
        try {
            $tok = $null
            if ($w.Type -eq 'Process') { $tok = Find-Token $w.Name } else { $tok = Find-Token $w.Path }
            if (-not $tok) { continue }
            $ind = New-Object System.Collections.ArrayList
            $leaf = $w.Name
            $obs = New-Object System.Collections.ArrayList
            switch ($w.Type) {
                'BAM' {
                    $leaf = Split-Path -Leaf $w.Path
                    [void]$ind.Add((New-Indicator 'InjectorTrace' "Background Activity Monitor shows an execution matching '$($tok.Token)' ($($tok.Desc))."))
                    [void]$obs.Add("Last execution (BAM): $($w.Time.ToString('yyyy-MM-dd HH:mm:ss'))")
                }
                'Prefetch' {
                    [void]$ind.Add((New-Indicator 'InjectorTrace' "A Prefetch entry matches '$($tok.Token)' ($($tok.Desc))."))
                    [void]$obs.Add("Prefetch last written: $($w.Time.ToString('yyyy-MM-dd HH:mm:ss'))")
                }
                default {
                    [void]$ind.Add((New-Indicator 'InjectorTrace' "A running process name matches '$($tok.Token)' ($($tok.Desc))."))
                    [void]$obs.Add("Process ID: $($w.Pid)")
                }
            }
            $key = ($w.Type + '|' + $w.Path + '|' + $w.Name).ToLower()
            [void]$ind.Add((New-Indicator 'KnownName' "name matches '$($tok.Token)'" -EKey ('name:' + $tok.Token)))
            $usePath = $w.Path
            $real = Resolve-DevicePath $w.Path
            if ($real -and (Test-Path -LiteralPath $real -PathType Leaf)) {
                $usePath = $real
                $key = $real.ToLower()
                [void]$obs.Add('Resolved file: ' + $real)
                if (@('.exe', '.dll') -contains [IO.Path]::GetExtension($real).ToLower()) {
                    $fe = Get-FileEvidence -Path $real -Edition 'Bedrock'
                    foreach ($x in $fe.Evidence) { [void]$ind.Add($x) }
                    foreach ($x in $fe.Lines) { [void]$obs.Add($x) }
                    foreach ($x in @(Find-DbHash (Get-Sha $real) 'Bedrock')) { [void]$ind.Add($x) }
                }
            }
            if ($w.Time -gt [datetime]::MinValue) { Add-Event $w.Time $usePath ('Windows recorded an execution of ' + $leaf + ' (' + $w.Type + ')') }
            Add-Finding -Name $leaf -Path $usePath -Key $key -Indicators $ind -Observed @($obs) -Sig 'n/a' -Edition 'Bedrock'
        } catch { Add-ScanError $name $w.Name $_.Exception.Message }
    }
    Stop-ScanModule
}

# ---------------------------------------------------------------------------
# Results presentation
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Auto-clicker detection, click-pattern test and execution history (v2.3)
# Read-only. Names and strings are leads; behavior is judged by staff.
# ---------------------------------------------------------------------------
$script:ClickerNames = @('autoclick', 'opautoclick', 'gsautoclick', 'murgee', 'xclicker', 'jitterclick', 'clickermann', 'rapidclick', 'fastclicker', 'tinytask', 'macrorecorder', 'mouserecorder', 'cpsbooster', 'dragclick', 'butterflyclick')
$script:ClkApi = @('sendinput', 'mouse_event', 'getasynckeystate', 'getkeystate', 'registerhotkey', 'timebeginperiod', 'queryperformancecounter', 'ntdelayexecution', 'createwaitabletimer', 'setwaitabletimer', 'postmessagea', 'postmessagew', 'sendmessagea', 'sendmessagew')
$script:ClkWords = @('autoclick', 'auto click', 'auto-click', 'click interval', 'clicks per second', 'max cps', 'min cps', 'cps limit', 'jitter click', 'butterfly', 'drag click', 'left click', 'right click', 'hold to click', 'toggle key', 'randomiz', 'blatant', 'click delay', 'clicker')
$script:ClkMc = @('minecraft', 'javaw.exe', 'lunar client', 'badlion')

$script:ClickSource = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

// Times ONLY when the left mouse button goes down and up. No keys, no screen, no other mouse data.
public class ClickProbe {
    [DllImport("user32.dll")] static extern short GetAsyncKeyState(int vk);
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
    [DllImport("winmm.dll")] static extern uint timeBeginPeriod(uint ms);
    [DllImport("winmm.dll")] static extern uint timeEndPeriod(uint ms);
    public List<double> Down = new List<double>();
    public List<double> Hold = new List<double>();
    public int InMc = 0;
    Stopwatch sw = Stopwatch.StartNew();
    bool wasDown = false;
    double downAt = 0;
    static bool McFront() {
        try {
            StringBuilder sb = new StringBuilder(256);
            if (GetWindowText(GetForegroundWindow(), sb, 256) > 0) return sb.ToString().ToLower().Contains("minecraft");
        } catch { }
        return false;
    }
    public void Record(int ms) {
        timeBeginPeriod(1);
        try {
            double end = sw.Elapsed.TotalMilliseconds + ms;
            while (sw.Elapsed.TotalMilliseconds < end) {
                bool d = (GetAsyncKeyState(1) & 0x8000) != 0;
                double t = sw.Elapsed.TotalMilliseconds;
                if (d && !wasDown) { wasDown = true; downAt = t; Down.Add(t); if (McFront()) InMc++; }
                else if (!d && wasDown) { wasDown = false; Hold.Add(t - downAt); }
                Thread.Sleep(1);
            }
        } finally { timeEndPeriod(1); }
    }
}
'@

function Initialize-ClickProbe {
    try {
        if (-not ('ClickProbe' -as [type])) { Add-Type -TypeDefinition $script:ClickSource -Language CSharp -ErrorAction Stop }
        return $true
    } catch {
        Write-Log 'ERROR' ('Click timer failed to compile: ' + $_.Exception.Message)
        return $false
    }
}

function Find-ClickerName {
    param([string]$Text)
    if (-not $Text) { return $null }
    $n = ($Text.ToLower() -replace '[\s_\-\.]', '')
    foreach ($c in $script:ClickerNames) {
        if ($n.Contains($c)) { return $c }
    }
    return $null
}

function Get-ClickerEvidence {
    # Static look at one executable. Looks for the mix an auto clicker needs: send mouse input + react to a key/hotkey + click wording.
    param([byte[]]$B, [bool]$Signed = $false)
    $res = [pscustomobject]@{ Evidence = (New-Object System.Collections.ArrayList); Lines = @() }
    if (-not $script:NativeOk -or $B.Length -lt 64 -or $B[0] -ne 77 -or $B[1] -ne 90) { return $res }
    $api = @(Get-DistinctMatches (Get-NamedEngine 'clkapi' $script:ClkApi) $script:ClkApi $B)
    $words = @(Get-DistinctMatches (Get-NamedEngine 'clkwords' $script:ClkWords) $script:ClkWords $B)
    $out = (($api -contains 'sendinput') -or ($api -contains 'mouse_event'))
    $msg = (($api -contains 'postmessagea') -or ($api -contains 'postmessagew') -or ($api -contains 'sendmessagea') -or ($api -contains 'sendmessagew'))
    $trig = (($api -contains 'getasynckeystate') -or ($api -contains 'getkeystate') -or ($api -contains 'registerhotkey'))
    $tim = @($api | Where-Object { @('timebeginperiod', 'queryperformancecounter', 'ntdelayexecution', 'createwaitabletimer', 'setwaitabletimer') -contains $_ }).Count
    $why = ''
    $need = 1
    if ($Signed) { $need = 2 }
    if ($out -and $trig -and $words.Count -ge $need) {
        $why = 'sends mouse input, reacts to a key/hotkey and contains click wording (' + (($words | Select-Object -First 4) -join ', ') + ')'
    } elseif ($words.Count -ge 3 -and ($out -or $msg)) {
        $why = 'several click-related terms (' + (($words | Select-Object -First 4) -join ', ') + ') and a way to send mouse input'
    } elseif ($out -and $trig -and $tim -ge 2 -and -not $Signed) {
        $why = 'unsigned program that sends mouse input, reacts to keys/hotkeys and uses precise timers'
    }
    if ($why) {
        [void]$res.Evidence.Add((New-Indicator 'ClickerBehavior' $why -EKey 'clicker-api'))
        $mc = @(Get-DistinctMatches (Get-NamedEngine 'clkmc' $script:ClkMc) $script:ClkMc $B)
        if ($mc.Count -gt 0) { [void]$res.Evidence.Add((New-Indicator 'McProcessReference' ('file mentions ' + ($mc -join ', ')))) }
        $res.Lines = @('Click-related APIs found: ' + ($api -join ', '))
    }
    return $res
}

function Get-ClickerScriptEvidence {
    param([string]$Text, [string]$Ext)
    $why = ''
    if ($Ext -eq '.ahk') {
        $click = ($Text -match '(?i)\b(Click|MouseClick|LButton)\b')
        $loop = ($Text -match '(?i)\b(Loop|SetTimer|While)\b')
        $hot = ($Text -match '(?m)^\s*[~*$!^+#<>]*[A-Za-z0-9_]+(\s+Up)?::')
        if ($click -and $loop -and $hot) { $why = 'AutoHotkey script that clicks in a loop and starts on a hotkey' }
    } elseif ($Ext -eq '.py') {
        $lib = ($Text -match '(?i)pyautogui|pynput|mouse_event|win32api')
        $clk = ($Text -match '(?i)\.click\(|mouseDown|mouse_event|LEFTDOWN')
        $loop = ($Text -match '(?i)\bwhile\b|\bfor\b.*\brange\b')
        $slp = ($Text -match '(?i)time\.sleep|random\.(uniform|random)')
        if ($lib -and $clk -and $loop -and $slp) { $why = 'Python script that clicks in a loop with timing' }
    }
    $list = New-Object System.Collections.ArrayList
    if ($why) {
        [void]$list.Add((New-Indicator 'ClickerBehavior' $why -EKey 'clicker-script'))
        if ($Text -match '(?i)minecraft|javaw') { [void]$list.Add((New-Indicator 'McProcessReference' 'script mentions Minecraft/javaw')) }
    }
    return @($list)
}

function Invoke-ClickerScan {
    $name = 'Auto Clicker Scanner'
    Start-ScanModule $name 0
    $cands = New-Object System.Collections.ArrayList
    $seen = @{}
    $days = 7
    try { $days = [int]$script:Cfg.Settings.RecentDays } catch { }
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
        $pp = ''
        try { $pp = [string]$p.Path } catch { }
        if (-not $pp -or $pp.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase)) { continue }
        if (Test-PathLike $pp @('\WindowsApps\')) { continue }
        $named = ($null -ne (Find-ClickerName ([IO.Path]::GetFileName($pp))))
        if (-not $named -and (Test-PathLike $pp @('\Program Files\', '\Program Files (x86)\'))) { continue }
        $k = $pp.ToLower()
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        [void]$cands.Add([pscustomobject]@{ Path = $pp; Why = ('running right now (PID ' + $p.Id + ')'); Time = [datetime]::MinValue })
    }
    try {
        foreach ($h in @(Get-HistoryRecords -Days 30 -IncludeUser $true -IncludeAdmin (Test-IsAdmin))) {
            if (-not $h.Exists) { continue }
            $x = [IO.Path]::GetExtension($h.Path).ToLower()
            if (@('.exe', '.ahk', '.py') -notcontains $x) { continue }
            if ($h.Path.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase)) { continue }
            $named = ($null -ne (Find-ClickerName ([IO.Path]::GetFileName($h.Path))))
            if (-not $named -and (Test-PathLike $h.Path @('\Program Files\', '\Program Files (x86)\', '\WindowsApps\'))) { continue }
            $k = $h.Path.ToLower()
            if ($seen.ContainsKey($k)) { continue }
            $seen[$k] = $true
            [void]$cands.Add([pscustomobject]@{ Path = $h.Path; Why = ('Windows history says it was run (' + ($h.Sources -join ', ') + ')'); Time = $h.Time })
        }
    } catch { Add-ScanError $name 'run history' $_.Exception.Message }
    if ($script:Cfg.Settings.ScanFiles) {
        $depth = [int]$script:Cfg.Settings.FileDepth
        $cut = (Get-Date).AddDays(-$days)
        $roots = @((Join-Path $env:USERPROFILE 'Downloads'), (Join-Path $env:USERPROFILE 'Desktop'), (Join-Path $env:USERPROFILE 'Documents'), $env:TEMP, 'C:\Users\Public')
        foreach ($r in $roots) {
            if (-not (Test-Path -LiteralPath $r)) { continue }
            try {
                foreach ($f in @(Get-ChildItem -LiteralPath $r -Recurse -Depth $depth -File -Force -ErrorAction SilentlyContinue | Where-Object { @('.exe', '.ahk', '.py') -contains $_.Extension.ToLower() -and ($_.LastWriteTime -ge $cut -or $_.CreationTime -ge $cut) })) {
                    $k = $f.FullName.ToLower()
                    if ($seen.ContainsKey($k) -or $cands.Count -ge 150) { continue }
                    $seen[$k] = $true
                    [void]$cands.Add([pscustomobject]@{ Path = $f.FullName; Why = ('recently created or changed file (' + $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm') + ')'); Time = $f.LastWriteTime })
                }
            } catch { Add-ScanError $name $r $_.Exception.Message }
        }
    }
    $script:Mod.Total = $cands.Count
    foreach ($c in $cands) {
        $leaf = [IO.Path]::GetFileName($c.Path)
        if (Step-ScanModule $leaf) { break }
        try {
            if (-not (Test-Path -LiteralPath $c.Path -PathType Leaf)) { continue }
            $ext = [IO.Path]::GetExtension($c.Path).ToLower()
            $ind = New-Object System.Collections.ArrayList
            $obs = New-Object System.Collections.ArrayList
            $sigStatus = ''; $signer = ''; $sha = ''
            $ck = Find-ClickerName $leaf
            $len = (Get-Item -LiteralPath $c.Path -Force).Length
            if ($ext -eq '.exe') {
                $sg = Get-Sig $c.Path
                $sigStatus = $sg.Status; $signer = $sg.Signer
                $sha = Get-Sha $c.Path
                $al = Test-Allowlist -Name $leaf -Path $c.Path -Sha $sha -Signer $signer -SigStatus $sigStatus
                if ($al.State -eq 'allowed') { if ($script:Mod) { $script:Mod.Allowed++ }; continue }
                if ($len -ge 64 -and $len -le 67108864 -and $script:NativeOk) {
                    $bytes = [System.IO.File]::ReadAllBytes($c.Path)
                    $ev = Get-ClickerEvidence -B $bytes -Signed ($sigStatus -eq 'Valid')
                    foreach ($x in $ev.Evidence) { [void]$ind.Add($x) }
                    foreach ($x in $ev.Lines) { [void]$obs.Add($x) }
                }
            } elseif ($len -gt 0 -and $len -le 1048576) {
                $txt = Read-TextCapped $c.Path 1048576
                foreach ($x in @(Get-ClickerScriptEvidence $txt $ext)) { [void]$ind.Add($x) }
            }
            if ($ck) { [void]$ind.Add((New-Indicator 'AutoClickerTool' ("file name matches the known auto clicker pattern '" + $ck + "'") -EKey ('clk:' + $ck))) }
            if ($ind.Count -eq 0) { continue }
            Register-Inspected $c.Path 'File'
            [void]$obs.Add('Found because: ' + $c.Why)
            if ($sigStatus) { [void]$obs.Add('Signature: ' + $sigStatus + $(if ($signer) { ' - ' + $signer })) }
            foreach ($x in @(Get-FileFacts $c.Path)) { [void]$obs.Add($x) }
            [void]$obs.Add('This is a heuristic. Programs from publishers you know can look similar; judge what the program actually does.')
            if ($c.Time -gt [datetime]::MinValue) { Add-Event $c.Time $c.Path ('Possible auto clicker file or run: ' + $leaf) }
            Add-Finding -Name $leaf -Path $c.Path -Sha $sha -Sig $sigStatus -Signer $signer -Indicators $ind -Observed @($obs) -Edition 'Bedrock'
        } catch { Add-ScanError $name $leaf $_.Exception.Message }
    }
    Stop-ScanModule
}

function Get-MeanSd {
    param($Values)
    $v = @($Values)
    if ($v.Count -eq 0) { return @(0.0, 0.0) }
    $sum = 0.0
    foreach ($x in $v) { $sum += [double]$x }
    $mean = $sum / $v.Count
    $ss = 0.0
    foreach ($x in $v) { $ss += ([double]$x - $mean) * ([double]$x - $mean) }
    return @($mean, [Math]::Sqrt($ss / $v.Count))
}

function Invoke-ClickTest {
    $name = 'Click Pattern Test'
    $secs = 15
    if (-not (Initialize-ClickProbe)) {
        Add-ScanError $name 'native helper' 'The click timer could not be built on this PC.'
        Add-Coverage 'Click pattern test' 'skipped' 'the click timing helper could not be built on this PC'
        return
    }
    Write-Host ''
    Write-Seg '  Ask the player to go to Minecraft and click the way they normally do for 15 seconds' 'White'
    Write-Seg '  (hit a mob, mine, or click in a menu). They should start right after you press Enter.' 'White'
    Write-Seg '  Only the moments the LEFT mouse button goes down and up are timed. No keys, screen or other mouse data is read.' 'DarkGray'
    $a = Read-Choice 'Press Enter to start (type N to skip)'
    if ($a -match '^[Nn]') { Add-Coverage 'Click pattern test' 'skipped' 'skipped by choice'; return }
    $probe = New-Object ClickProbe
    Start-ScanModule $name $secs
    for ($i = 1; $i -le $secs; $i++) {
        if (Step-ScanModule ('recording second ' + $i + ' of ' + $secs + ' - keep clicking')) { break }
        $probe.Record(1000)
    }
    Stop-ScanModule

    $down = @($probe.Down.ToArray())
    $hold = @($probe.Hold.ToArray())
    $n = $down.Count
    $iv = New-Object System.Collections.ArrayList
    for ($i = 1; $i -lt $n; $i++) {
        $d = $down[$i] - $down[$i - 1]
        if ($d -gt 0 -and $d -lt 1000) { [void]$iv.Add($d) }
    }
    $rows = New-Object System.Collections.ArrayList
    $flags = New-Object System.Collections.ArrayList
    [void]$rows.Add([pscustomobject]@{ Metric = 'Clicks recorded'; Value = [string]$n; Reading = '' })
    if ($iv.Count -lt 20) {
        [void]$rows.Add([pscustomobject]@{ Metric = 'Result'; Value = 'not enough clicks'; Reading = 'At least 21 clicks are needed to judge. Run the test again.' })
        Add-Coverage 'Click pattern test' 'incomplete' ('only ' + $n + ' clicks were recorded (at least 21 are needed)')
        Add-Observation $name ('Only ' + $n + ' clicks were recorded, which is not enough to judge.')
    } else {
        $ms = Get-MeanSd $iv
        $mean = $ms[0]; $sd = $ms[1]
        $cv = $sd / $mean
        $cps = 1000.0 / $mean
        $buckets = @{}
        foreach ($d in $iv) {
            $bk = [int][Math]::Floor($d / 5)
            if ($buckets.ContainsKey($bk)) { $buckets[$bk]++ } else { $buckets[$bk] = 1 }
        }
        $top = 0
        foreach ($bk in $buckets.Keys) { if ($buckets[$bk] -gt $top) { $top = $buckets[$bk] } }
        $share = $top / $iv.Count
        $maxWin = 0; $j = 0
        for ($i = 0; $i -lt $n; $i++) {
            while (($down[$i] - $down[$j]) -ge 1000) { $j++ }
            $c = $i - $j + 1
            if ($c -gt $maxWin) { $maxWin = $c }
        }
        $inMc = [int]$probe.InMc
        [void]$rows.Add([pscustomobject]@{ Metric = 'Average speed'; Value = ([Math]::Round($cps, 1).ToString() + ' CPS'); Reading = 'clicks per second over the whole test' })
        [void]$rows.Add([pscustomobject]@{ Metric = 'Fastest second'; Value = ([string]$maxWin + ' clicks'); Reading = 'most clicks inside any one second' })
        [void]$rows.Add([pscustomobject]@{ Metric = 'Timing variation'; Value = ([Math]::Round($cv * 100, 1).ToString() + '%'); Reading = 'how much the gap between clicks changes (low = very even)' })
        [void]$rows.Add([pscustomobject]@{ Metric = 'Same-gap share'; Value = ([Math]::Round($share * 100, 0).ToString() + '%'); Reading = 'clicks whose gap falls in the most common 5 ms window' })
        if ($hold.Count -ge 10) {
            $hs = Get-MeanSd $hold
            [void]$rows.Add([pscustomobject]@{ Metric = 'Button held'; Value = ([Math]::Round($hs[0], 0).ToString() + ' ms +/- ' + [Math]::Round($hs[1], 1).ToString()); Reading = 'how long the button stays down per click' })
        }
        [void]$rows.Add([pscustomobject]@{ Metric = 'Clicks in Minecraft'; Value = ([string]$inMc + ' of ' + $n); Reading = 'clicks made while a Minecraft window was in front' })
        $an = Get-ClickAnalysis $iv $hold
        [void]$rows.Add([pscustomobject]@{ Metric = 'Assessment'; Value = $an.Verdict; Reading = '' })
        if ($an.Verdict -ne 'Natural') { foreach ($why0 in @($an.Reasons)) { [void]$flags.Add($why0) } }
        Add-Observation $name ('Click test: ' + $n + ' clicks, ' + [Math]::Round($cps, 1) + ' CPS average, variation ' + [Math]::Round($cv * 100, 1) + '%, ' + $inMc + ' made in a Minecraft window.')
        if ($flags.Count -gt 0) {
            $ind = New-Object System.Collections.ArrayList
            $lead0 = 'click timing is unusual: '
            if ($an.Verdict -eq 'Automated') { $lead0 = 'click timing looks automated: ' }
            [void]$ind.Add((New-Indicator 'ClickPattern' ($lead0 + ($flags -join '; ')) -EKey 'pattern'))
            if ($an.Verdict -eq 'Automated') { [void]$ind.Add((New-Indicator 'ClickPattern' ('independent timing checks agree (' + $an.Score + ' points)') -EKey 'automation')) }
            if ($n -gt 0 -and ($inMc / $n) -ge 0.6) { [void]$ind.Add((New-Indicator 'InGameClicks' ($inMc.ToString() + ' of ' + $n + ' clicks were made while a Minecraft window was in front'))) }
            $obs = New-Object System.Collections.ArrayList
            foreach ($r in $rows) { [void]$obs.Add($r.Metric + ': ' + $r.Value) }
            Add-Finding -Name 'Click pattern test' -Key 'trace|click-test' -Indicators $ind -Observed @($obs) -Sig 'n/a' -Edition 'Bedrock'
        }
    }
    Write-Section 'Click test results'
    Write-Table @($rows) @(
        @{ Key = 'Metric'; Title = 'Measurement'; Width = 22 },
        @{ Key = 'Value'; Title = 'Value'; Width = 22 },
        @{ Key = 'Reading'; Title = 'What it means'; Width = [Math]::Max(10, $script:W - 4 - 22 - 22 - 6) }
    )
    Write-Host ''
    if ($flags.Count -gt 0) {
        $hd = 'The click timing is unusual:'
        if ($an.Verdict -eq 'Automated') { $hd = 'The click timing looks automated:' }
        Write-Seg ('  ' + $script:G.Warn + ' ' + $hd) 'Yellow'
        foreach ($f in $flags) { Write-Seg ('    - ' + (Format-Cut $f ($script:W - 8))) 'Yellow' }
        if ($an.Verdict -eq 'Suspicious') { Write-Seg '  Repeat the test to confirm.' 'Gray' }
    } elseif ($iv.Count -ge 20) {
        Write-Seg ('  ' + $script:G.Ok + ' The click pattern looks natural.') 'Green'
    }
    Wait-Enter 'Press Enter to continue'
}

# ---------------------------------------------------------------------------
# Execution history: what Windows remembers about programs that ran, even if the file was deleted afterwards
# ---------------------------------------------------------------------------
function ConvertFrom-Rot13 {
    param([string]$S)
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $S.ToCharArray()) {
        $v = [int]$ch
        if ($v -ge 65 -and $v -le 90) { $v = ((($v - 65 + 13) % 26) + 65) }
        elseif ($v -ge 97 -and $v -le 122) { $v = ((($v - 97 + 13) % 26) + 97) }
        [void]$sb.Append([char]$v)
    }
    return $sb.ToString()
}

function Expand-KnownFolder {
    param([string]$P)
    if ($P -match '^\{([0-9A-Fa-f\-]{36})\}\\(.*)$') {
        $id = $Matches[1].ToUpper()
        $rest = $Matches[2]
        $pf86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
        if (-not $pf86) { $pf86 = $env:ProgramFiles }
        $map = @{
            '374DE290-123F-4565-9164-39C4925E467B' = (Join-Path $env:USERPROFILE 'Downloads')
            'B4BFCC3A-DB2C-424C-B029-7FE99A87C641' = (Join-Path $env:USERPROFILE 'Desktop')
            'FDD39AD0-238F-46AF-ADB4-6C85480369C7' = (Join-Path $env:USERPROFILE 'Documents')
            'F1B32785-6FBA-4FCF-9D55-7B8E7F157091' = $env:LOCALAPPDATA
            '3EB685DB-65F9-4CF6-A03A-E3EF65729F3D' = $env:APPDATA
            '5E6C858F-0E22-4760-9AFE-EA3317B67173' = $env:USERPROFILE
            '905E63B6-C1BF-494E-B29C-65B732D3D21A' = $env:ProgramFiles
            '7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E' = $pf86
            'F38BF404-1D43-42F2-9305-67DE0B28FC23' = $env:SystemRoot
            '1AC14E77-02E7-4E5D-B744-2EB1AE5198B7' = (Join-Path $env:SystemRoot 'System32')
        }
        if ($map.ContainsKey($id) -and $map[$id]) { return (Join-Path $map[$id] $rest) }
    }
    return $P
}

function Resolve-HistPath {
    param([string]$Raw)
    $r = [pscustomobject]@{ Path = $Raw; Exists = $false; Known = $false }
    if (-not $Raw) { return $r }
    if ($Raw -match '^[A-Za-z]:\\') {
        $r.Known = $true
        try { $r.Exists = [bool](Test-Path -LiteralPath $Raw -PathType Leaf) } catch { }
        return $r
    }
    if ($Raw -match '^\\Device\\HarddiskVolume\d+\\(.*)$') {
        $rest = $Matches[1]
        $guess = ''
        foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
            if ($d.DriveType -ne 'Fixed' -and $d.DriveType -ne 'Removable') { continue }
            $c = $d.Name + $rest
            try {
                if (Test-Path -LiteralPath $c -PathType Leaf) { $r.Path = $c; $r.Exists = $true; $r.Known = $true; return $r }
                if (-not $guess) {
                    $par = Split-Path -Parent $c
                    if ($par -and (Test-Path -LiteralPath $par)) { $guess = $c }
                }
            } catch { }
        }
        if ($guess) { $r.Path = $guess; $r.Known = $true }
    }
    return $r
}

function Get-HistoryRecords {
    param([int]$Days = 30, [bool]$IncludeUser = $true, [bool]$IncludeAdmin = $false)
    $raw = New-Object System.Collections.ArrayList
    $cut = (Get-Date).AddDays(-$Days)
    if ($IncludeUser) {
        try {
            $root = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist')
            if ($root) {
                foreach ($gn in $root.GetSubKeyNames()) {
                    $ck = $root.OpenSubKey($gn + '\Count')
                    if (-not $ck) { continue }
                    foreach ($vn in $ck.GetValueNames()) {
                        if (-not $vn) { continue }
                        $v = $ck.GetValue($vn)
                        if (-not ($v -is [byte[]]) -or $v.Length -lt 68) { continue }
                        $t = [datetime]::MinValue
                        try { $ft = [BitConverter]::ToInt64($v, 60); if ($ft -gt 0) { $t = [DateTime]::FromFileTimeUtc($ft).ToLocalTime() } } catch { }
                        if ($t -lt $cut) { continue }
                        [void]$raw.Add([pscustomobject]@{ Source = 'UserAssist'; Raw = (Expand-KnownFolder (ConvertFrom-Rot13 $vn)); Time = $t })
                    }
                    $ck.Close()
                }
                $root.Close()
            }
        } catch { Add-ScanError 'Execution History' 'UserAssist' $_.Exception.Message }
        try {
            $mk = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache')
            if ($mk) {
                foreach ($vn in $mk.GetValueNames()) {
                    if ($vn -like '*.FriendlyAppName') { [void]$raw.Add([pscustomobject]@{ Source = 'MUICache'; Raw = $vn.Substring(0, $vn.Length - 16); Time = [datetime]::MinValue }) }
                }
                $mk.Close()
            }
        } catch { Add-ScanError 'Execution History' 'MUICache' $_.Exception.Message }
    }
    if ($IncludeAdmin) {
        try { foreach ($e in @(Get-BamEntries)) { if ($e.Time -ge $cut) { [void]$raw.Add([pscustomobject]@{ Source = 'BAM'; Raw = [string]$e.Path; Time = $e.Time }) } } }
        catch { Add-Coverage 'Execution history (BAM)' 'incomplete' ('BAM could not be read: ' + $_.Exception.Message) }
        try {
            foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $env:SystemRoot 'Prefetch') -Filter '*.pf' -ErrorAction Stop)) {
                if ($f.LastWriteTime -lt $cut) { continue }
                $pn = $f.Name
                $ix = $pn.LastIndexOf('-')
                if ($ix -gt 0) { $pn = $pn.Substring(0, $ix) }
                [void]$raw.Add([pscustomobject]@{ Source = 'Prefetch'; Raw = $pn; Time = $f.LastWriteTime })
            }
        } catch { Add-Coverage 'Execution history (Prefetch)' 'incomplete' ('Prefetch could not be read: ' + $_.Exception.Message) }
        try {
            $sk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache')
            if ($sk) {
                $b = $sk.GetValue('AppCompatCache')
                $sk.Close()
                if ($b -is [byte[]] -and $b.Length -gt 64) {
                    $o = -1
                    $lim = [Math]::Min(256, $b.Length - 4)
                    for ($i = 0; $i -lt $lim; $i++) {
                        if ($b[$i] -eq 49 -and $b[$i + 1] -eq 48 -and $b[$i + 2] -eq 116 -and $b[$i + 3] -eq 115) { $o = $i; break }
                    }
                    $cnt = 0
                    while ($o -ge 0 -and ($o + 14) -le $b.Length -and $cnt -lt 4000) {
                        if (-not ($b[$o] -eq 49 -and $b[$o + 1] -eq 48 -and $b[$o + 2] -eq 116 -and $b[$o + 3] -eq 115)) { break }
                        $sz = [BitConverter]::ToInt32($b, $o + 8)
                        $pl = [int][BitConverter]::ToUInt16($b, $o + 12)
                        if ($sz -lt 0 -or $pl -le 0 -or ($o + 14 + $pl) -gt $b.Length) { break }
                        $pth = [System.Text.Encoding]::Unicode.GetString($b, $o + 14, $pl)
                        [void]$raw.Add([pscustomobject]@{ Source = 'ShimCache'; Raw = $pth; Time = [datetime]::MinValue })
                        $o = $o + 12 + $sz
                        $cnt++
                    }
                }
            }
        } catch { Add-Coverage 'Execution history (ShimCache)' 'incomplete' ('ShimCache could not be read: ' + $_.Exception.Message) }
    }
    $map = @{}
    foreach ($x in $raw) {
        $k = ([string]$x.Raw).ToLower()
        if (-not $k) { continue }
        if (-not $map.ContainsKey($k)) { $map[$k] = [pscustomobject]@{ Raw = [string]$x.Raw; Sources = (New-Object System.Collections.ArrayList); Time = [datetime]::MinValue } }
        $m = $map[$k]
        if ($m.Sources -notcontains $x.Source) { [void]$m.Sources.Add($x.Source) }
        if ($x.Time -gt $m.Time) { $m.Time = $x.Time }
    }
    $out = New-Object System.Collections.ArrayList
    foreach ($m in $map.Values) {
        $rp = Resolve-HistPath $m.Raw
        [void]$out.Add([pscustomobject]@{ Raw = $m.Raw; Path = $rp.Path; Exists = $rp.Exists; Known = $rp.Known; Sources = @($m.Sources); Time = $m.Time })
    }
    return @($out)
}

function Invoke-HistoryScan {
    param([switch]$AdminOnly)
    $name = 'Execution History'
    $isAdmin = Test-IsAdmin
    $days = 30
    try { $days = [int]$script:Cfg.Settings.HistoryDays } catch { }
    if ($days -lt 1) { $days = 30 }
    Start-ScanModule $name 0
    if (-not $isAdmin) { Add-Coverage 'Execution history (ShimCache, BAM, Prefetch, Security log)' 'incomplete' 'needs administrator permission' }
    $recs = @(Get-HistoryRecords -Days $days -IncludeUser (-not $AdminOnly) -IncludeAdmin $isAdmin)
    $script:Mod.Total = $recs.Count + 1
    Merge-HistRecs $recs

    if (Step-ScanModule 'Windows logging state') { Stop-ScanModule; return }
    # 1) Was the history switched off or wiped?
    try {
        $pfOn = $null
        try { $pfOn = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' -ErrorAction Stop).EnablePrefetcher } catch { }
        $svc = $null
        try { $svc = Get-Service -Name 'SysMain' -ErrorAction Stop } catch { }
        $off = (($null -ne $pfOn) -and ([int]$pfOn -eq 0)) -or (($null -ne $svc) -and ($svc.Status -ne 'Running'))
        if ($off) {
            $st = 'unknown'; if ($svc) { $st = [string]$svc.Status }
            $ind = New-Object System.Collections.ArrayList
            [void]$ind.Add((New-Indicator 'TraceCleared' 'Windows program-run history (Prefetch/SysMain) is switched off, so recent runs are not being recorded.'))
            Add-Finding -Name 'Run history logging is off' -Key 'trace|prefetch-off' -Indicators $ind -Sig 'n/a' -Edition 'Bedrock' -Observed @("SysMain service: $st", "EnablePrefetcher: $pfOn", 'Some PCs have this off for performance; ask the player and check when it was changed.')
        }
    } catch { Add-ScanError $name 'logging state' $_.Exception.Message }
    foreach ($lg in @(@('System', 104), @('Security', 1102))) {
        if ($lg[0] -eq 'Security' -and -not $isAdmin) { continue }
        try {
            $evs = @(Get-WinEvent -FilterHashtable @{ LogName = $lg[0]; ProviderName = 'Microsoft-Windows-Eventlog'; Id = $lg[1] } -MaxEvents 3 -ErrorAction Stop)
            if ($evs.Count -gt 0) {
                $t = $evs[0].TimeCreated
                Add-Event $t '' ('A Windows event log was cleared (' + $lg[0] + ' log, event ' + $lg[1] + ')')
                if ($t -ge (Get-Date).AddDays(-$days)) {
                    $ind = New-Object System.Collections.ArrayList
                    [void]$ind.Add((New-Indicator 'TraceCleared' ('A Windows event log was cleared on ' + $t.ToString('yyyy-MM-dd HH:mm') + ' (' + $lg[0] + ' log).')))
                    Add-Finding -Name ('Event log cleared (' + $lg[0] + ')') -Key ('trace|log-cleared-' + $lg[0].ToLower()) -Indicators $ind -Sig 'n/a' -Edition 'Bedrock' -Observed @('Clearing logs removes records of what ran. There are innocent reasons (maintenance, reinstall), so ask the player.')
                } else { Add-Observation $name ('An event log was cleared on ' + $t.ToString('yyyy-MM-dd') + ', before the ' + $days + '-day window.') }
            }
        } catch {
            if ($_.Exception.Message -notmatch '(?i)no events') { Add-Coverage ('Event log check (' + $lg[0] + ')') 'incomplete' ('could not be read: ' + $_.Exception.Message) }
        }
    }

    # 2) Programs that ran
    $ghosts = New-Object System.Collections.ArrayList
    foreach ($r in $recs) {
        if (Step-ScanModule $r.Raw) { break }
        try {
            $leaf = [IO.Path]::GetFileName($r.Raw)
            if (-not $leaf) { $leaf = $r.Raw }
            $m = [string]$r.Raw
            if ($m.StartsWith($env:USERPROFILE, [StringComparison]::OrdinalIgnoreCase)) { $m = $m.Substring($env:USERPROFILE.Length) }
            $onlyPf = (@($r.Sources).Count -eq 1 -and @($r.Sources)[0] -eq 'Prefetch')
            $tok = $null
            if (-not $onlyPf) { $tok = Find-Token $m }
            $ck = Find-ClickerName $m
            $ext = [IO.Path]::GetExtension($r.Raw).ToLower()
            $inUser = ($r.Known -and (Test-PathLike $r.Path $script:UserDirs))
            if (-not $tok -and -not $ck) {
                if ($r.Known -and -not $r.Exists -and $inUser -and (@('.exe', '.dll', '.jar', '.bat', '.cmd', '.ps1', '.scr') -contains $ext) -and $r.Time -gt [datetime]::MinValue -and $ghosts.Count -lt 60) {
                    [void]$ghosts.Add($r)
                    Add-Event $r.Time $r.Path ('A program from a user folder was run and no longer exists: ' + $leaf + ' (' + ($r.Sources -join '/') + ')')
                }
                continue
            }
            $srcText = ($r.Sources -join ', ')
            $ind = New-Object System.Collections.ArrayList
            $obs = New-Object System.Collections.ArrayList
            if ($tok) {
                [void]$ind.Add((New-Indicator 'KnownName' ("name matches '" + $tok.Token + "' (" + $tok.Desc + ')') -EKey ('name:' + $tok.Token)))
                [void]$ind.Add((New-Indicator 'InjectorTrace' ('Windows history (' + $srcText + ') shows this program was run') -EKey ('name:' + $tok.Token)))
            }
            if ($ck) { [void]$ind.Add((New-Indicator 'AutoClickerTool' ("name matches the known auto clicker pattern '" + $ck + "'") -EKey ('clk:' + $ck))) }
            if ($r.Known -and -not $r.Exists) { [void]$ind.Add((New-Indicator 'DeletedAfterRun' ('Windows recorded this program (' + $srcText + ') but the file is no longer at ' + $r.Path))) }
            $sha = ''
            if ($r.Exists -and (@('.exe', '.dll') -contains $ext)) {
                $sha = Get-Sha $r.Path
                $fe = Get-FileEvidence -Path $r.Path -Edition 'Bedrock'
                foreach ($x in $fe.Evidence) { [void]$ind.Add($x) }
                foreach ($x in $fe.Lines) { [void]$obs.Add($x) }
                foreach ($x in @(Find-DbHash $sha 'Bedrock')) { [void]$ind.Add($x) }
            }
            [void]$obs.Add('Seen in: ' + $srcText)
            if ($r.Time -gt [datetime]::MinValue) {
                [void]$obs.Add('Last recorded: ' + $r.Time.ToString('yyyy-MM-dd HH:mm:ss'))
                Add-Event $r.Time $r.Path ('Windows recorded a run of ' + $leaf + ' (' + $srcText + ')')
            }
            [void]$obs.Add('UserAssist = launched from Explorer (time of last launch). BAM = last execution time. Prefetch = program ran. ShimCache and MUICache = Windows saw the program; no run time.')
            $key = 'trace|hist|' + ([string]$r.Raw).ToLower()
            if ($r.Exists) { $key = $r.Path.ToLower() }
            Add-Finding -Name $leaf -Path $r.Path -Sha $sha -Key $key -Indicators $ind -Observed @($obs) -Sig 'n/a' -Edition 'Bedrock'
        } catch { Add-ScanError $name ([string]$r.Raw) $_.Exception.Message }
    }
    if ($ghosts.Count -gt 0) {
        $names = @($ghosts | Sort-Object Time -Descending | Select-Object -First 8 | ForEach-Object { [IO.Path]::GetFileName($_.Raw) })
        Add-Observation $name ($ghosts.Count.ToString() + ' program(s) from user folders were run in the last ' + $days + ' days and no longer exist: ' + ($names -join ', ') + '. Unusual names are worth asking about; this alone is not proof.')
        foreach ($g in @($ghosts | Sort-Object Time -Descending | Select-Object -First 10)) {
            Add-Observation $name ('Ran, then removed: ' + [IO.Path]::GetFileName($g.Raw) + ' (' + ($g.Sources -join ', ') + ')') $g.Path $g.Time.ToString('yyyy-MM-dd HH:mm')
        }
    }
    Stop-ScanModule
}

# ---------------------------------------------------------------------------
# Run time, close time and Minecraft launch timeline.
# Read-only: it only reads what Windows already recorded (UserAssist, BAM, Prefetch, the process list and,
# when auditing is on, the Security log). Anything Windows did not record is shown as "not recorded".
# ---------------------------------------------------------------------------
function Format-When {
    param($T, [string]$Fmt = 'yyyy-MM-dd HH:mm:ss')
    if ($null -eq $T) { return '-' }
    try {
        $d = [datetime]$T
        if ($d.Year -lt 2000) { return '-' }
        return $d.ToString($Fmt)
    } catch { return '-' }
}

function Format-Span {
    param([TimeSpan]$Span)
    $s = [Math]::Abs($Span.TotalSeconds)
    if ($s -lt 90) { return ([string][int]$s) + 's' }
    if ($s -lt 5400) { return ([string][int][Math]::Round($s / 60)) + 'm' }
    if ($s -lt 172800) { return ([string][int][Math]::Floor($s / 3600)) + 'h ' + ([string][int][Math]::Floor(($s % 3600) / 60)) + 'm' }
    return ([string][int][Math]::Floor($s / 86400)) + 'd ' + ([string][int][Math]::Floor(($s % 86400) / 3600)) + 'h'
}

function ConvertTo-Stamp {
    param($T)
    if ($null -eq $T) { return '' }
    try {
        $d = [datetime]$T
        if ($d.Year -lt 2000) { return '' }
        return $d.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    } catch { return '' }
}

function ConvertFrom-Stamp {
    param($V)
    if ($null -eq $V) { return $null }
    if ($V -is [datetime]) { return $V }
    $s = [string]$V
    if (-not $s) { return $null }
    $d = [datetime]::MinValue
    if ([datetime]::TryParseExact($s, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$d)) { return $d }
    return $null
}

function Merge-HistRecs {
    param($New)
    $map = @{}
    foreach ($h in @($script:HistRecs)) { $map[([string]$h.Raw).ToLower()] = $h }
    foreach ($n in @($New)) {
        if ($null -eq $n) { continue }
        $k = ([string]$n.Raw).ToLower()
        if (-not $k) { continue }
        if ($map.ContainsKey($k)) {
            $o = $map[$k]
            if ($n.Time -gt $o.Time) { $o.Time = $n.Time }
            foreach ($s in @($n.Sources)) { if (@($o.Sources) -notcontains $s) { $o.Sources = @($o.Sources) + $s } }
            if (-not $o.Exists -and $n.Exists) { $o.Exists = $true; $o.Path = $n.Path }
        } else { $map[$k] = $n }
    }
    $script:HistRecs = @($map.Values)
}

function Initialize-HistRecs {
    if (@($script:HistRecs).Count -gt 0) { return }
    try {
        $days = 30
        try { $days = [int]$script:Cfg.Settings.HistoryDays } catch { }
        if ($days -lt 1) { $days = 30 }
        Merge-HistRecs @(Get-HistoryRecords -Days $days -IncludeUser $true -IncludeAdmin (Test-IsAdmin))
    } catch { Add-ScanError 'Run timeline' 'history' $_.Exception.Message }
}

function Get-ProcSnapshot {
    if ($null -ne $script:ProcSnap) { return @($script:ProcSnap) }
    $list = New-Object System.Collections.ArrayList
    try {
        foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction Stop)) {
            $st = $null
            try { if ($p.CreationDate) { $st = [datetime]$p.CreationDate } } catch { }
            [void]$list.Add([pscustomobject]@{ Id = [int]$p.ProcessId; Name = [string]$p.Name; Path = [string]$p.ExecutablePath; Cmd = [string]$p.CommandLine; Start = $st })
        }
    } catch { Add-ScanError 'Run timeline' 'process list' $_.Exception.Message }
    $script:ProcSnap = @($list)
    return @($script:ProcSnap)
}

function Test-IsMcProc {
    param($P)
    if ($P.Name -ieq 'Minecraft.Windows.exe') { return $true }
    if (($P.Name -ieq 'javaw.exe' -or $P.Name -ieq 'java.exe') -and ([string]$P.Cmd -match '(?i)net\.minecraft|minecraft|fabric|forge|cpw\.mods|lunar|badlion|--gameDir')) { return $true }
    return $false
}

function Get-McModuleSet {
    if ($null -ne $script:ModSet) { return $script:ModSet }
    $set = @{}
    foreach ($p in @(Get-ProcSnapshot)) {
        if (-not (Test-IsMcProc $p)) { continue }
        try {
            foreach ($m in @((Get-Process -Id $p.Id -ErrorAction Stop).Modules)) {
                try { $set[([string]$m.FileName).ToLower()] = $true } catch { }
            }
        } catch { }
    }
    $script:ModSet = $set
    return $set
}

function Get-ExitEvents {
    # Process-exit records (Security event 4689). Windows only writes these when "Audit process termination" is on.
    if ($null -ne $script:ExitCache) { return $script:ExitCache }
    $c = [pscustomobject]@{ Events = @(); Note = '' }
    if (-not (Test-IsAdmin)) {
        $c.Note = 'close times need administrator rights'
        $script:ExitCache = $c
        return $c
    }
    try {
        $days = 30
        try { $days = [int]$script:Cfg.Settings.HistoryDays } catch { }
        if ($days -lt 1) { $days = 30 }
        $evs = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4689; StartTime = (Get-Date).AddDays(-$days) } -MaxEvents 6000 -ErrorAction Stop)
        $out = New-Object System.Collections.ArrayList
        foreach ($e in $evs) {
            try { [void]$out.Add([pscustomobject]@{ Time = $e.TimeCreated; Proc = [string]$e.Properties[6].Value }) } catch { }
        }
        $c.Events = @($out | Sort-Object Time)
    } catch {
        if ($_.Exception.Message -match '(?i)no events') { $c.Note = 'Windows is not auditing process exits, so close times are not recorded' }
        else { $c.Note = 'close times could not be read from the Security log' }
    }
    $script:ExitCache = $c
    return $c
}

function Find-ExitTime {
    param([string]$Match, $After)
    if (-not $Match -or $null -eq $After) { return $null }
    $c = Get-ExitEvents
    $full = $Match.Contains('\')
    foreach ($e in @($c.Events)) {
        if ($e.Time -lt $After) { continue }
        $pn = [string]$e.Proc
        if ($full) {
            if ($pn.Equals($Match, [StringComparison]::OrdinalIgnoreCase)) { return $e.Time }
        } else {
            $lf = ''
            try { $lf = [IO.Path]::GetFileName($pn) } catch { }
            if ($lf -and $lf.Equals($Match, [StringComparison]::OrdinalIgnoreCase)) { return $e.Time }
        }
    }
    return $null
}

function Initialize-PrefetchNative {
    if ($script:PfNative) { return $true }
    try {
        if (-not ('BssPf' -as [type])) {
            $pfSrc = @'
using System;
using System.Runtime.InteropServices;
public static class BssPf {
    [DllImport("ntdll.dll")] static extern uint RtlGetCompressionWorkSpaceSize(ushort format, out uint workSpace, out uint fragWorkSpace);
    [DllImport("ntdll.dll")] static extern uint RtlDecompressBufferEx(ushort format, byte[] outBuf, uint outSize, byte[] inBuf, uint inSize, out uint finalSize, byte[] workSpace);
    public static byte[] Unpack(byte[] data) {
        if (data.Length < 8 || data[0] != 0x4D || data[1] != 0x41 || data[2] != 0x4D) return data;
        uint outSize = BitConverter.ToUInt32(data, 4);
        if (outSize < 256 || outSize > 20000000) return null;
        byte[] comp = new byte[data.Length - 8];
        Buffer.BlockCopy(data, 8, comp, 0, comp.Length);
        uint ws, frag;
        if (RtlGetCompressionWorkSpaceSize(4, out ws, out frag) != 0) return null;
        byte[] work = new byte[frag];
        byte[] outBuf = new byte[outSize];
        uint fin;
        if (RtlDecompressBufferEx(4, outBuf, outSize, comp, (uint)comp.Length, out fin, work) != 0) return null;
        return outBuf;
    }
}
'@
            Add-Type -TypeDefinition $pfSrc -Language CSharp -ErrorAction Stop
        }
        $script:PfNative = $true
    } catch { $script:PfNative = $false }
    return $script:PfNative
}

function Read-PrefetchRuns {
    # Reads the (up to 8) last-run times stored inside one Prefetch file. Anything that does not look right is discarded.
    param($File)
    try {
        if (-not (Initialize-PrefetchNative)) { return @() }
        $raw = [IO.File]::ReadAllBytes($File.FullName)
        $d = [BssPf]::Unpack($raw)
        if ($null -eq $d -or $d.Length -lt 200) { return @() }
        if ([System.Text.Encoding]::ASCII.GetString($d, 4, 4) -ne 'SCCA') { return @() }
        $ver = [int][BitConverter]::ToUInt32($d, 0)
        $n = 0
        if ($ver -eq 23) { $n = 1 } elseif ($ver -eq 26 -or $ver -eq 30 -or $ver -eq 31) { $n = 8 } else { return @() }
        $now = Get-Date
        $times = New-Object System.Collections.ArrayList
        for ($i = 0; $i -lt $n; $i++) {
            $off = 128 + (8 * $i)
            if (($off + 8) -gt $d.Length) { break }
            try {
                $ft = [BitConverter]::ToInt64($d, $off)
                if ($ft -le 0) { continue }
                $t = [DateTime]::FromFileTimeUtc($ft).ToLocalTime()
                if ($t.Year -lt 2012 -or $t -gt $now.AddDays(2)) { continue }
                [void]$times.Add($t)
            } catch { }
        }
        if ($times.Count -eq 0) { return @() }
        $newest = @($times | Sort-Object -Descending)[0]
        if ([Math]::Abs(($newest - $File.LastWriteTime).TotalDays) -gt 1.5) { return @() }
        return @($times)
    } catch { return @() }
}

function Get-PrefetchTimes {
    param([string]$Pattern)
    if ($script:PfTimes.ContainsKey($Pattern)) { return @($script:PfTimes[$Pattern]) }
    $out = New-Object System.Collections.ArrayList
    if (-not (Test-IsAdmin)) { return @() }
    try {
        foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $env:SystemRoot 'Prefetch') -Filter $Pattern -ErrorAction Stop)) {
            foreach ($t in @(Read-PrefetchRuns $f)) { [void]$out.Add($t) }
        }
    } catch { }
    $res = @($out | Sort-Object -Descending)
    $script:PfTimes[$Pattern] = $res
    return $res
}

function Get-McSessions {
    if ($null -ne $script:McSess) { return @($script:McSess) }
    Initialize-HistRecs
    $out = New-Object System.Collections.ArrayList
    $procs = @(Get-ProcSnapshot)
    $defs = @(
        @{ Edition = 'Bedrock'; Label = 'Bedrock Edition (Minecraft.Windows.exe)'; Leaf = 'Minecraft.Windows.exe'; Pf = 'MINECRAFT.WINDOWS.EXE-*.pf'; Hist = @('minecraft.windows.exe', 'microsoft.minecraftuwp_8wekyb3d8bbwe!app') },
        @{ Edition = 'Java'; Label = 'Java Edition (javaw.exe)'; Leaf = 'javaw.exe'; Pf = 'JAVAW.EXE-*.pf'; Hist = @('javaw.exe', 'minecraftlauncher.exe', 'minecraft.exe') }
    )
    foreach ($d in $defs) {
        try {
            $live = @()
            foreach ($p in $procs) {
                if ($d.Edition -eq 'Bedrock') { if ($p.Name -ieq 'Minecraft.Windows.exe') { $live += $p } }
                elseif (($p.Name -ieq 'javaw.exe' -or $p.Name -ieq 'java.exe') -and (Test-IsMcProc $p)) { $live += $p }
            }
            $cands = New-Object System.Collections.ArrayList
            $cur = $null; $curPid = 0
            $withStart = @($live | Where-Object { $_.Start } | Sort-Object Start -Descending)
            if ($withStart.Count -gt 0) {
                $cur = $withStart[0].Start
                $curPid = [int]$withStart[0].Id
                [void]$cands.Add([pscustomobject]@{ Time = $cur; Src = 'process start'; Rank = 0 })
            } elseif ($live.Count -gt 0) { $curPid = [int]$live[0].Id }
            $pfTimes = @(Get-PrefetchTimes $d.Pf)
            foreach ($t in $pfTimes) { [void]$cands.Add([pscustomobject]@{ Time = [datetime]$t; Src = 'Prefetch'; Rank = 1 }) }
            if ($pfTimes.Count -eq 0) {
                $ht = $null; $hs = ''
                foreach ($h in @($script:HistRecs)) {
                    $raw = ([string]$h.Raw).ToLower()
                    $lf = ''
                    try { $lf = [IO.Path]::GetFileName($raw) } catch { }
                    if (-not ($d.Hist -contains $raw -or ($lf -and $d.Hist -contains $lf))) { continue }
                    if ($h.Time -gt [datetime]::MinValue -and ($null -eq $ht -or $h.Time -gt $ht)) { $ht = $h.Time; $hs = (@($h.Sources) -join '/') }
                }
                if ($null -ne $ht) { [void]$cands.Add([pscustomobject]@{ Time = $ht; Src = $hs; Rank = 2 }) }
            }
            $kept = New-Object System.Collections.ArrayList
            foreach ($c in @($cands | Sort-Object Rank, @{ Expression = { $_.Time }; Descending = $true })) {
                $dup = $false
                foreach ($k in $kept) { if ([Math]::Abs(($k.Time - $c.Time).TotalSeconds) -lt 180) { $dup = $true; break } }
                if (-not $dup) { [void]$kept.Add($c) }
            }
            $sorted = @($kept | Sort-Object Time -Descending)
            $last = $null; $before = $null
            if ($null -ne $cur) {
                $older = @($sorted | Where-Object { $_.Time -lt $cur.AddSeconds(-180) })
                if ($older.Count -gt 0) { $last = $older[0] }
                if ($older.Count -gt 1) { $before = $older[1] }
            } else {
                if ($sorted.Count -gt 0) { $last = $sorted[0] }
                if ($sorted.Count -gt 1) { $before = $sorted[1] }
            }
            $lastClosed = $null
            $why = ''
            if ($null -ne $last) {
                $lastClosed = Find-ExitTime $d.Leaf $last.Time.AddSeconds(-60)
                if ($null -eq $lastClosed) {
                    $ec = Get-ExitEvents
                    if ($ec.Note) { $why = [string]$ec.Note } elseif (@($ec.Events).Count -eq 0) { $why = 'Windows is not auditing process exits, so close times are not recorded' } else { $why = 'no exit record found for that launch' }
                }
            }
            $note = ''
            if ($pfTimes.Count -eq 0 -and -not (Test-IsAdmin)) { $note = 'Earlier launches come from Prefetch, which needs administrator rights (run the Windows Traces check).' }
            elseif ($pfTimes.Count -eq 0) { $note = 'Prefetch has no readable entry for this program, so earlier launches are not available.' }
            [void]$out.Add([pscustomobject]@{
                Edition = $d.Edition; Label = $d.Label; Running = ($live.Count -gt 0); Current = $cur; ProcId = $curPid
                Last = $(if ($null -ne $last) { $last.Time } else { $null }); LastSrc = $(if ($null -ne $last) { $last.Src } else { '' })
                LastClosed = $lastClosed; Before = $(if ($null -ne $before) { $before.Time } else { $null }); BeforeSrc = $(if ($null -ne $before) { $before.Src } else { '' })
                Why = $why; Note = $note
            })
        } catch { Add-ScanError 'Run timeline' $d.Edition $_.Exception.Message }
    }
    $script:McSess = @($out)
    return @($script:McSess)
}

function Get-McReference {
    # The Minecraft launch that findings are compared against: the current one if Minecraft is running, else the last one.
    $best = $null
    foreach ($s in @(Get-McSessions)) {
        if ($s.Running -and $s.Current) {
            if ($null -eq $best -or $s.Current -gt $best.Time) { $best = [pscustomobject]@{ Time = $s.Current; Label = 'current MC launch' } }
        }
    }
    if ($null -ne $best) { return $best }
    foreach ($s in @(Get-McSessions)) {
        if ($s.Last) {
            if ($null -eq $best -or $s.Last -gt $best.Time) { $best = [pscustomobject]@{ Time = $s.Last; Label = 'last MC launch' } }
        }
    }
    return $best
}

function Get-FindingRunInfo {
    # Execution times come only from execution evidence (UserAssist, BAM, Prefetch, process start). File times are never used.
    param($F)
    $r = [pscustomobject]@{
        LastRun = $null; Sources = ''; State = 'Unknown'; Started = $null; ClosedAt = $null; ProcId = 0; Why = ''; Rel = ''
        LastRunText = ''; StateText = ''; ClosedText = ''; Summary = ''; Color = 'Gray'
    }
    try {
        $path = [string]$F.Path
        $leaf = ''
        if ($path) { try { $leaf = [IO.Path]::GetFileName($path) } catch { } }
        if (-not $leaf) { $leaf = [string]$F.Name }
        $ext = ''
        try { $ext = [IO.Path]::GetExtension($leaf).ToLower() } catch { }
        Initialize-HistRecs

        $best = $null; $srcs = @()
        foreach ($h in @($script:HistRecs)) {
            $hp = [string]$h.Path; $hr = [string]$h.Raw
            $same = $false
            if ($path) {
                if ($hp -and $hp.Equals($path, [StringComparison]::OrdinalIgnoreCase)) { $same = $true }
                elseif ($hr -and $hr.Equals($path, [StringComparison]::OrdinalIgnoreCase)) { $same = $true }
            } elseif ($leaf) {
                $hl = ''
                try { $hl = [IO.Path]::GetFileName($hr) } catch { }
                if ($hl -and $hl.Equals($leaf, [StringComparison]::OrdinalIgnoreCase)) { $same = $true }
            }
            if (-not $same) { continue }
            if ($h.Time -gt [datetime]::MinValue -and ($null -eq $best -or $h.Time -gt $best)) { $best = $h.Time; $srcs = @($h.Sources) }
        }
        if ($null -eq $best) {
            foreach ($o in @($F.Observed)) {
                if ([string]$o -match '^Last recorded:\s*(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})') {
                    $dd = ConvertFrom-Stamp $Matches[1]
                    if ($null -ne $dd) { $best = $dd; $srcs = @('Windows history') }
                    break
                }
            }
        }

        if ($ext -eq '.dll') {
            $mcLive = @(Get-ProcSnapshot | Where-Object { Test-IsMcProc $_ })
            if ($mcLive.Count -eq 0) { $r.State = 'McClosed' }
            else {
                $set = Get-McModuleSet
                if ($path -and $set.ContainsKey($path.ToLower())) { $r.State = 'Loaded' } else { $r.State = 'NotLoaded' }
            }
        } else {
            $live = @()
            $byPath = $false
            foreach ($p in @(Get-ProcSnapshot)) {
                if ($path -and $p.Path -and $p.Path.Equals($path, [StringComparison]::OrdinalIgnoreCase)) { $live += $p; $byPath = $true }
            }
            if ($live.Count -eq 0 -and $leaf -and (-not $path -or -not (Test-Path -LiteralPath $path))) {
                foreach ($p in @(Get-ProcSnapshot)) { if ($p.Name.Equals($leaf, [StringComparison]::OrdinalIgnoreCase)) { $live += $p } }
            }
            if ($live.Count -gt 0) {
                $r.State = 'Running'
                $first = @($live | Where-Object { $_.Start } | Sort-Object Start)
                if ($first.Count -gt 0) { $r.Started = $first[0].Start }
                $r.ProcId = [int]$live[0].Id
                if (-not $byPath) { $r.Why = 'same file name, path not confirmed' }
            } elseif ($null -ne $best) { $r.State = 'Closed' }
        }

        $r.Sources = (@($srcs) -join '/')
        if ($r.State -eq 'Running' -and $null -ne $r.Started) { $r.LastRun = $r.Started } else { $r.LastRun = $best }

        if ($r.State -eq 'Closed') {
            $m = $path; if (-not $m) { $m = $leaf }
            $r.ClosedAt = Find-ExitTime $m ($best.AddSeconds(-60))
            if ($null -eq $r.ClosedAt) {
                $ec = Get-ExitEvents
                if ($ec.Note) { $r.Why = [string]$ec.Note }
                elseif (@($ec.Events).Count -eq 0) { $r.Why = 'Windows is not auditing process exits, so close times are not recorded' }
                else { $r.Why = 'no exit record found for this run' }
            }
        }

        $ref = Get-McReference
        if ($null -ne $ref -and $null -ne $r.LastRun) {
            $delta = $r.LastRun - $ref.Time
            if ([Math]::Abs($delta.TotalSeconds) -lt 60) { $r.Rel = 'about the same time as the ' + $ref.Label }
            elseif ($delta.TotalSeconds -lt 0) { $r.Rel = (Format-Span $delta) + ' before the ' + $ref.Label }
            else { $r.Rel = (Format-Span $delta) + ' after the ' + $ref.Label }
        }

        # Only what is known is written. Nothing is printed for missing information.
        $parts = New-Object System.Collections.ArrayList
        if ($null -ne $r.LastRun) {
            $r.LastRunText = (Format-When $r.LastRun)
            if ($r.State -eq 'Running') { $r.LastRunText += ' (process start)' } elseif ($r.Sources) { $r.LastRunText += ' (' + $r.Sources + ')' }
        }
        switch ($r.State) {
            'Running' {
                $r.StateText = 'Running now (PID ' + $r.ProcId + ')'
                $r.Color = 'Cyan'
                if ($null -ne $r.Started) { [void]$parts.Add('Running since ' + (Format-RunStamp $r.Started)) } else { [void]$parts.Add('Running now') }
            }
            'Closed' {
                if ($null -ne $r.LastRun) { [void]$parts.Add('Ran ' + (Format-RunStamp $r.LastRun)) }
                if ($null -ne $r.ClosedAt) {
                    $ran = ''
                    if ($null -ne $r.LastRun) { $ran = ' (about ' + (Format-Span ($r.ClosedAt - $r.LastRun)) + ')' }
                    $r.ClosedText = (Format-When $r.ClosedAt) + $ran
                    [void]$parts.Add('closed ' + (Format-RunStamp $r.ClosedAt) + $ran)
                }
            }
            'Loaded' { $r.StateText = 'Loaded in the running Minecraft'; $r.Color = 'Cyan'; [void]$parts.Add('Loaded in the running Minecraft') }
            default { }
        }
        if ($r.Rel -and $parts.Count -gt 0) { [void]$parts.Add($r.Rel) }
        $r.Summary = ($parts -join ', ')
        if ($r.Rel -and $parts.Count -gt 1) { $r.Summary = (($parts | Select-Object -First ($parts.Count - 1)) -join ', ') + '  |  ' + $r.Rel }
    } catch { }
    return $r
}

function Write-McSessionPanel {
    $sess = @()
    try { $sess = @(Get-McSessions) } catch { Add-ScanError 'Run timeline' 'sessions' $_.Exception.Message }
    $live = @($sess | Where-Object { $_.Running -or $_.Last })
    if ($live.Count -eq 0) { return }
    Write-Section 'Minecraft launches'
    foreach ($s in $live) {
        Write-Seg ('  ' + $s.Label) 'White'
        if ($s.Running) {
            $cur = (Format-When $s.Current)
            if ($s.Current) { $cur += '   running for ' + (Format-Span ((Get-Date) - $s.Current)) }
            Write-Seg ('    ' + 'Current launch'.PadRight(20)) 'DarkGray' -NoNewline
            Write-Seg $cur 'Cyan'
        }
        if ($s.Last) {
            Write-Seg ('    ' + 'Last launch'.PadRight(20)) 'DarkGray' -NoNewline
            Write-Seg (Format-When $s.Last) 'White'
            if ($s.LastClosed) {
                Write-Seg ('    ' + 'Last session closed'.PadRight(20)) 'DarkGray' -NoNewline
                Write-Seg (Format-When $s.LastClosed) 'White'
            }
        }
        if ($s.Before) {
            Write-Seg ('    ' + 'Launch before that'.PadRight(20)) 'DarkGray' -NoNewline
            Write-Seg (Format-When $s.Before) 'Gray'
        }
    }
}

function Get-McTimelineForReport {
    $o = New-Object System.Collections.ArrayList
    try {
        foreach ($s in @(Get-McSessions)) {
            if (-not $s.Running -and -not $s.Last) { continue }
            [void]$o.Add([pscustomobject]@{
                Edition = [string]$s.Label; Running = [bool]$s.Running; CurrentLaunch = (ConvertTo-Stamp $s.Current); ProcessId = $s.ProcId
                LastLaunch = (ConvertTo-Stamp $s.Last); LastLaunchSource = [string]$s.LastSrc; LastSessionClosed = (ConvertTo-Stamp $s.LastClosed)
                LaunchBefore = (ConvertTo-Stamp $s.Before); LaunchBeforeSource = [string]$s.BeforeSrc; Note = ([string]$s.Why + ' ' + [string]$s.Note).Trim()
            })
        }
    } catch { }
    return @($o)
}

function New-TimelineExport {
    # Used by the short administrator window: hands the admin-only timing data back to the main window.
    $hist = @($script:HistRecs | Where-Object { $_.Time -gt [datetime]::MinValue } | ForEach-Object {
        [pscustomobject]@{ Raw = [string]$_.Raw; Path = [string]$_.Path; Exists = [bool]$_.Exists; Time = (ConvertTo-Stamp $_.Time); Sources = @($_.Sources | ForEach-Object { [string]$_ }) }
    })
    $pfB = @(Get-PrefetchTimes 'MINECRAFT.WINDOWS.EXE-*.pf' | ForEach-Object { ConvertTo-Stamp $_ })
    $pfJ = @(Get-PrefetchTimes 'JAVAW.EXE-*.pf' | ForEach-Object { ConvertTo-Stamp $_ })
    $ec = Get-ExitEvents
    $ex = @($ec.Events | Where-Object { ([string]$_.Proc) -notmatch '(?i)^[a-z]:\\windows\\' } | Select-Object -First 3000 | ForEach-Object {
        [pscustomobject]@{ Time = (ConvertTo-Stamp $_.Time); Proc = [string]$_.Proc }
    })
    return [pscustomobject]@{ Hist = $hist; PfBedrock = $pfB; PfJava = $pfJ; Exits = $ex; ExitNote = [string]$ec.Note }
}

function Import-TimelineData {
    param($Tl)
    if (-not $Tl) { return }
    try {
        $new = New-Object System.Collections.ArrayList
        foreach ($h in @($Tl.Hist)) {
            if ($null -eq $h) { continue }
            $t = ConvertFrom-Stamp $h.Time
            if ($null -eq $t) { continue }
            [void]$new.Add([pscustomobject]@{ Raw = [string]$h.Raw; Path = [string]$h.Path; Exists = [bool]$h.Exists; Known = $true; Sources = @($h.Sources | ForEach-Object { [string]$_ }); Time = $t })
        }
        Merge-HistRecs @($new)
        foreach ($pair in @(@('MINECRAFT.WINDOWS.EXE-*.pf', $Tl.PfBedrock), @('JAVAW.EXE-*.pf', $Tl.PfJava))) {
            $list = New-Object System.Collections.ArrayList
            foreach ($s in @($pair[1])) {
                $d = ConvertFrom-Stamp $s
                if ($null -ne $d) { [void]$list.Add($d) }
            }
            if ($list.Count -gt 0) { $script:PfTimes[[string]$pair[0]] = @($list | Sort-Object -Descending) }
        }
        $evs = New-Object System.Collections.ArrayList
        foreach ($e in @($Tl.Exits)) {
            if ($null -eq $e) { continue }
            $d = ConvertFrom-Stamp $e.Time
            if ($null -ne $d) { [void]$evs.Add([pscustomobject]@{ Time = $d; Proc = [string]$e.Proc }) }
        }
        if ($evs.Count -gt 0 -or $Tl.ExitNote) {
            $script:ExitCache = [pscustomobject]@{ Events = @($evs | Sort-Object Time); Note = [string]$Tl.ExitNote }
        }
        $script:McSess = $null
    } catch { Add-ScanError 'Run timeline' 'import' $_.Exception.Message }
}

# ---------------------------------------------------------------------------
# Run times, copy-path helpers, scan-issue summary, last reports, click analysis, DLL noise gate
# ---------------------------------------------------------------------------
function Format-RunStamp {
    param($T)
    if ($null -eq $T) { return '' }
    try {
        $d = [datetime]$T
        if ($d.Year -lt 2000) { return '' }
        if ($d.Date -eq (Get-Date).Date) { return $d.ToString('HH:mm:ss') }
        $fmt = 'MMM d, HH:mm:ss'
        if ($d.Year -ne (Get-Date).Year) { $fmt = 'MMM d yyyy, HH:mm:ss' }
        return $d.ToString($fmt, [Globalization.CultureInfo]::InvariantCulture)
    } catch { return '' }
}

function Copy-PathToClipboard {
    param([string]$Path)
    if (-not $Path) { Write-Status warn 'There is no file path to copy.'; Start-Sleep -Milliseconds 900; return $false }
    try {
        Set-Clipboard -Value $Path -ErrorAction Stop
        Write-Status ok 'Path copied.'
        Start-Sleep -Milliseconds 800
        return $true
    } catch {
        Write-Status warn 'The clipboard is not available in this session.'
        Start-Sleep -Milliseconds 1000
        return $false
    }
}

function Select-PathToCopy {
    param($Items)
    $list = @($Items | Where-Object { $_ -and $_.Path })
    if ($list.Count -eq 0) { Write-Status warn 'There are no file paths on this screen.'; Start-Sleep -Milliseconds 900; return }
    Write-Host ''
    $i = 0
    foreach ($it in @($list | Select-Object -First 30)) {
        $i++
        Write-Seg ('  [' + ([string]$i).PadLeft(2) + '] ') 'Cyan' -NoNewline
        Write-Seg ((Format-Cut ([string]$it.Label) 26).PadRight(28)) 'White' -NoNewline
        Write-Seg (Format-PathCut ([string]$it.Path) ($script:W - 40)) 'DarkGray'
    }
    $n = Read-Choice 'Number to copy (Enter to cancel)'
    $idx = 0
    if ([int]::TryParse($n, [ref]$idx) -and $idx -ge 1 -and $idx -le [Math]::Min(30, $list.Count)) { [void](Copy-PathToClipboard ([string]$list[$idx - 1].Path)) }
}

function Write-ErrorSummary {
    param($RunErrors, $RunMods)
    $groups = @($RunErrors | Group-Object Module)
    if ($groups.Count -eq 0) { return }
    Write-Section 'Scan issues'
    foreach ($g in $groups) {
        $base = ([string]$g.Name) -replace ' \(administrator\)$', ''
        $mod = $null
        foreach ($m in @($RunMods)) { if ((([string]$m.Name) -replace ' \(administrator\)$', '') -eq $base) { $mod = $m } }
        $n = $g.Count
        $acc = @($g.Group | Where-Object { $_.Kind -eq 'AccessDenied' }).Count
        $label = $base
        if ($script:FriendlyModule.ContainsKey($base)) { $label = $script:FriendlyModule[$base] }
        if ($mod -and $mod.Status -ne 'Completed') { $text = $label + ': stopped before it finished, some evidence may be missing.' }
        elseif ($acc -eq $n) { $text = $label + ': ' + $n + ' item(s) could not be opened (access denied). Administrator rights give full coverage.' }
        else { $text = $label + ': ' + $n + ' item(s) could not be read. The rest of the scan completed.' }
        Write-Seg ('  ' + $script:G.Warn + ' ' + (Format-Cut $text ($script:W - 6))) 'Yellow'
    }
}

function Write-FindingGroup {
    param([string]$Title, $Items, $Infos)
    $list = @($Items)
    if ($list.Count -eq 0) { return }
    Write-Host ''
    Write-Seg ('  ' + $Title + '  (' + $list.Count + ')') 'White'
    $detW = 26; $fileW = 22
    $locW = $script:W - 4 - (4 + $detW + $fileW) - 6
    if ($locW -lt 14) { $detW = 22; $fileW = 18; $locW = $script:W - 4 - (4 + $detW + $fileW) - 6 }
    $rows = @($list | ForEach-Object {
        $mark = [string]$_.Id; if ($_.Reviewed) { $mark += 'r' }
        $ri = $Infos[[int]$_.Id]
        $loc = $_.Path; if (-not $loc) { $loc = $_.Key }
        $rc = 'Yellow'; if ($_.Class -eq 'HIGH') { $rc = 'Red' }
        [pscustomobject]@{ Id = $mark; Det = $_.Detection; Name = $_.Name; Loc = $loc; Sub = $ri.Summary; SubColor = $ri.Color; RowColor = $rc }
    })
    $cols = @(
        @{ Key = 'Id'; Title = '#'; Width = 4 },
        @{ Key = 'Det'; Title = 'Detection'; Width = $detW },
        @{ Key = 'Name'; Title = 'File'; Width = $fileW }
    )
    if ($locW -ge 10) { $cols += @{ Key = 'Loc'; Title = 'Location'; Width = $locW; PathStyle = $true; Color = { param($v) 'Gray' } } }
    Write-Table $rows $cols -SubKey 'Sub'
}

function Show-LastReports {
    $files = @(Get-ReportFiles)
    if ($files.Count -eq 0) { Write-Status warn 'No report yet. Run a scan first.'; Wait-Enter; return }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    while ($true) {
        Show-Header 'Last Reports'
        $shown = @($files | Select-Object -First 8)
        $i = 0
        $sep = '  ' + ($script:G.H * [Math]::Max(10, [Math]::Min(64, $script:W - 6)))
        foreach ($f in $shown) {
            $i++
            $type = ''; $status = ''; $count = ''; $when = $f.LastWriteTime
            try {
                $j = Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
                if ($j.PSObject.Properties['ScanType'] -and $j.ScanType) { $type = [string]$j.ScanType }
                if ($j.PSObject.Properties['ScanStatus'] -and $j.ScanStatus) { $status = [string]$j.ScanStatus }
                $mods = @($j.Modules)
                if (-not $type) {
                    if ($mods.Count -ge 8) { $type = 'Full System Scan' } elseif ($mods.Count -gt 0) { $type = [string]$mods[0].Name } else { $type = 'Scan' }
                }
                if (-not $status) {
                    $status = 'Completed'
                    if (@($mods | Where-Object { $_.Status -eq 'Cancelled' }).Count -gt 0) { $status = 'Cancelled' }
                }
                $count = [string]([int]$j.Summary.HighConfidence + [int]$j.Summary.Suspicious)
                $gen = [datetime]::MinValue
                if ([datetime]::TryParseExact([string]$j.Generated, 'yyyy-MM-dd HH:mm:ss', $inv, [Globalization.DateTimeStyles]::None, [ref]$gen)) { $when = $gen }
            } catch { }
            if (-not $type) { $type = 'Scan' }
            Write-Seg ('  [' + $i + '] ' + $type.ToUpper()) 'Cyan'
            Write-Seg ('      ' + $when.ToString('MMMM d, yyyy', $inv) + ' - ' + $when.ToString('h:mm tt', $inv)) 'White'
            Write-Host ''
            if ($status) { Write-Seg ('      Status:    ' + $status) 'Gray' }
            if ($count) { Write-Seg ('      Findings:  ' + $count) 'Gray' }
            Write-Seg ('      Report:    ' + (Format-PathCut ([IO.Path]::ChangeExtension($f.FullName, '.txt')) ($script:W - 18))) 'DarkGray'
            Write-Host ''
            Write-Seg $sep 'DarkCyan'
            Write-Host ''
        }
        $pick = Read-Choice 'Report number to open, P and a number to copy its path, Enter to go back'
        if (-not $pick) { return }
        $m = [regex]::Match($pick, '^([Pp]?)\s*(\d+)$')
        $idx = 0
        if ($m.Success -and [int]::TryParse($m.Groups[2].Value, [ref]$idx) -and $idx -ge 1 -and $idx -le $shown.Count) {
            if ($m.Groups[1].Value) { [void](Copy-PathToClipboard ([IO.Path]::ChangeExtension($shown[$idx - 1].FullName, '.txt'))) }
            else { Show-ReportViewer $shown[$idx - 1] }
        } else { Write-Status warn 'That is not a listed report.'; Start-Sleep -Milliseconds 900 }
    }
}

function Test-MicrosoftNoise {
    # True only for a DLL whose signature is a valid Microsoft one AND that shows no Minecraft, injection or cheat evidence.
    # The decision rests on the signed file content, never on the file name.
    param([string]$Path, [string]$Sig, [string]$Signer, $Indicators)
    if (-not $Path -or -not $Path.ToLower().EndsWith('.dll')) { return $false }
    $keep = @('McProcessReference', 'McReferences', 'HooksMcInternals', 'InjectsIntoMinecraft', 'StringCluster', 'ClientString', 'CheatClassCluster', 'ObfuscatedString', 'KnownHash', 'KnownName', 'LoadedInProcess', 'InGameDirectory', 'DllInGameData', 'Impostor', 'HashMismatchReference', 'MappedPE', 'Packed', 'MissingOnDisk', 'BadSignature', 'DeletedAfterRun', 'TraceCleared')
    foreach ($i in @($Indicators)) { if ($keep -contains $i.Kind) { return $false } }
    $status = $Sig; $who = $Signer
    if ($status -ne 'Valid') {
        if (@('', 'n/a', 'Unknown') -notcontains $status) { return $false }
        try { if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false } } catch { return $false }
        try { $g = Get-Sig $Path; $status = [string]$g.Status; $who = [string]$g.Signer } catch { return $false }
    }
    if ($status -ne 'Valid') { return $false }
    return ($who -match '(?i)microsoft')
}

# ---- click timing analysis ----------------------------------------------------
function Get-SeriesMedian {
    param($Sorted)
    $v = @($Sorted)
    $n = $v.Count
    if ($n -eq 0) { return 0.0 }
    if ($n % 2 -eq 1) { return [double]$v[[int](($n - 1) / 2)] }
    return (([double]$v[$n / 2 - 1] + [double]$v[$n / 2]) / 2.0)
}

function Get-LagMatch {
    param($V, [int]$Lag, [double]$Tol)
    $m = 0; $t = 0
    for ($i = $Lag; $i -lt $V.Count; $i++) {
        $t++
        if ([Math]::Abs($V[$i] - $V[$i - $Lag]) -le $Tol) { $m++ }
    }
    if ($t -eq 0) { return 0.0 }
    return ([double]$m / $t)
}

function Get-ClickAnalysis {
    # Several independent checks, grouped into families so one fact is never counted twice.
    # Speed alone never counts. Verdicts: Natural / Suspicious (needs a look) / Automated (decisive pattern or several agreeing families).
    param($Intervals, $Hold)
    $res = [pscustomobject]@{ Verdict = 'Natural'; Score = 0; Decisive = $false; Reasons = @(); Cv = 0.0 }
    $iv = @($Intervals | ForEach-Object { [double]$_ })
    $n = $iv.Count
    if ($n -lt 20) { return $res }
    $ms = Get-MeanSd $iv
    $mean = [double]$ms[0]; $sd = [double]$ms[1]
    if ($mean -le 0) { return $res }
    $cv = $sd / $mean
    $res.Cv = $cv
    $sorted = @($iv | Sort-Object)
    $med = Get-SeriesMedian $sorted
    if ($med -le 0) { return $res }
    $devs = @($iv | ForEach-Object { [Math]::Abs($_ - $med) } | Sort-Object)
    $rcv = (1.4826 * (Get-SeriesMedian $devs)) / $med
    $within = 0
    foreach ($x in $iv) { if ([Math]::Abs($x - $med) -le (0.08 * $med)) { $within++ } }
    $withinShare = $within / $n
    $kurt = 0.0
    if ($sd -gt 0) {
        $m4 = 0.0
        foreach ($x in $iv) { $z = ($x - $mean) / $sd; $m4 += $z * $z * $z * $z }
        $kurt = ($m4 / $n) - 3.0
    }
    $buckets = @{}
    foreach ($x in $iv) { $bk = [int][Math]::Floor($x / 5); if ($buckets.ContainsKey($bk)) { $buckets[$bk]++ } else { $buckets[$bk] = 1 } }
    $top = 0
    foreach ($bk in $buckets.Keys) { if ($buckets[$bk] -gt $top) { $top = $buckets[$bk] } }
    $topShare = $top / $n

    $fam = @{ reg = 0; shape = 0; range = 0; struct = 0; hold = 0 }
    $why = New-Object System.Collections.ArrayList
    $decisive = $false
    $cvTxt = [string][Math]::Round($cv * 100, 1) + '%'

    # 1) regularity
    if ($cv -lt 0.03 -and $n -ge 30) { $decisive = $true }
    if ($cv -lt 0.06) { $fam.reg = 2; [void]$why.Add('the gaps between clicks are almost identical (variation ' + $cvTxt + ')') }
    elseif ($n -ge 25 -and $cv -lt 0.08) { $fam.reg = 1; [void]$why.Add('the gaps between clicks are unusually even (variation ' + $cvTxt + ')') }
    if ($n -ge 30 -and $withinShare -ge 0.85 -and $rcv -lt 0.04 -and $cv -ge 0.06) { $fam.reg = 2; $decisive = $true; [void]$why.Add('almost every gap is the same, with a few longer pauses mixed in') }
    if ($n -ge 25 -and $topShare -ge 0.5) { $fam.reg = 2; [void]$why.Add('over half of the gaps fall inside the same 5 ms window') }
    # 2) distribution shape
    if ($n -ge 50 -and $kurt -lt -0.9 -and $cv -le 0.30) { $fam.shape = 1; [void]$why.Add('the gaps are spread evenly between a minimum and a maximum, like a random-delay setting') }
    if ($n -ge 60 -and $cv -ge 0.10 -and (($sorted[$n - 1] - $sorted[0]) / $med) -lt 0.6) { $fam.range = 1; [void]$why.Add('no long pauses or very short gaps in ' + $n + ' clicks, which hand clicking almost always has') }
    # 3) structure over time
    if ($n -ge 30) {
        $tol = [Math]::Max(2.0, 0.03 * $med)
        $bestR = 0.0; $bestP = 0
        for ($p = 2; $p -le 8; $p++) { $r = Get-LagMatch $iv $p $tol; if ($r -gt $bestR) { $bestR = $r; $bestP = $p } }
        if ($bestP -gt 0 -and $cv -ge 0.06 -and $bestR -ge 0.75) {
            $ctrl = 0.0
            for ($q = 1; $q -le 9; $q++) { if ($q % $bestP -ne 0) { $r = Get-LagMatch $iv $q $tol; if ($r -gt $ctrl) { $ctrl = $r } } }
            if ($ctrl -le 0.4) { $fam.struct = 2; $decisive = $true; [void]$why.Add('a pattern of ' + $bestP + ' gaps repeats over and over') }
        }
        $den = 0.0
        foreach ($x in $iv) { $den += ($x - $mean) * ($x - $mean) }
        if ($den -gt 0 -and $fam.struct -lt 2) {
            $a1 = 0.0; $a2 = 0.0
            for ($i = 1; $i -lt $n; $i++) { $a1 += ($iv[$i] - $mean) * ($iv[$i - 1] - $mean) }
            for ($i = 2; $i -lt $n; $i++) { $a2 += ($iv[$i] - $mean) * ($iv[$i - 2] - $mean) }
            if (($a1 / $den) -le -0.6 -and ($a2 / $den) -ge 0.5) { $fam.struct = 2; $decisive = $true; [void]$why.Add('the gaps alternate between two values') }
        }
        if ($fam.struct -lt 1) {
            $lo = [double]$sorted[[int][Math]::Floor(0.25 * ($n - 1))]; $hi = [double]$sorted[[int][Math]::Floor(0.9 * ($n - 1))]
            if ($lo -gt 0 -and ($hi / $lo) -ge 3) {
                $thr = [Math]::Sqrt($lo * $hi)
                $fast = @($iv | Where-Object { $_ -lt $thr }); $slow = @($iv | Where-Object { $_ -ge $thr })
                if ($fast.Count -ge 15 -and $slow.Count -ge 4) {
                    $fs = Get-MeanSd $fast; $ss = Get-MeanSd $slow
                    if ($fs[0] -gt 0 -and $ss[0] -gt 0 -and ($fs[1] / $fs[0]) -lt 0.06 -and ($ss[1] / $ss[0]) -lt 0.15) { $fam.struct = 1; [void]$why.Add('clicks come in bursts with an identical rhythm inside every burst') }
                }
            }
        }
    }
    # 4) button hold time
    $h = @($Hold | ForEach-Object { [double]$_ })
    if ($h.Count -ge 20) {
        $hs = Get-MeanSd $h
        if ($hs[0] -gt 0 -and ((($hs[1] / $hs[0]) -lt 0.06) -or ($hs[0] -lt 20 -and $hs[1] -lt 2.5))) {
            $fam.hold = 1
            [void]$why.Add('the button is released after almost exactly the same time on every click (about ' + [Math]::Round($hs[0], 0) + ' ms)')
        }
    }
    $score = 0; $strong = $false
    foreach ($k in @($fam.Keys)) { $score += [int]$fam[$k]; if ([int]$fam[$k] -ge 2) { $strong = $true } }
    $verdict = 'Natural'
    if ($decisive -or $score -ge 4 -or ($strong -and $score -ge 3)) { $verdict = 'Automated' }
    elseif ($score -ge 2) { $verdict = 'Suspicious' }
    $res.Verdict = $verdict; $res.Score = $score; $res.Decisive = $decisive
    if ($verdict -ne 'Natural') { $res.Reasons = @($why) }
    return $res
}

function Get-Counts {
    $h = @($script:Findings | Where-Object { $_.Class -eq 'HIGH' }).Count
    $s = @($script:Findings | Where-Object { $_.Class -eq 'SUSPICIOUS' }).Count
    $c = @($script:Findings | Where-Object { $_.Class -eq 'CLEAN' }).Count
    return [pscustomobject]@{ High = $h; Suspicious = $s; Clean = $c }
}

function Show-FindingDetail {
    param($F)
    $ri = Get-FindingRunInfo $F
    while ($true) {
        Show-Header ('Finding #' + $F.Id)
        $col = Get-ClassColor $F.Class
        Write-Seg ('  ' + (Get-ClassLabel $F.Class) + '   ' + $F.Detection) $col
        $rv = 'No'; if ($F.Reviewed) { $rv = 'Yes (marked by staff)' }
        Write-Section 'Observed facts'
        $facts = @(
            @('Detection', $F.Detection), @('Name', $F.Name), @('Path', $F.Path), @('SHA-256', $F.Sha256),
            @('Signature', ($F.Signature + $(if ($F.Signer) { ' - ' + $F.Signer }))), @('Detected', $F.Detected),
            @('Last run', $ri.LastRunText), @('State', $ri.StateText), @('Closed', $ri.ClosedText), @('MC timing', $ri.Rel),
            @('Found by', ($F.Modules -join ', ')), @('Reviewed', $rv)
        )
        foreach ($p in $facts) {
            $val = [string]$p[1]
            if (-not $val) { if (@('Last run', 'State', 'Closed', 'MC timing') -contains $p[0]) { continue }; $val = '-' }
            Write-Seg ('  ' + ([string]$p[0]).PadRight(11)) 'DarkGray' -NoNewline
            Write-Seg (Format-Cut $val ($script:W - 16)) 'White'
        }
        foreach ($o in $F.Observed) { Write-Seg ('  ' + $script:G.Info + ' ' + (Format-Cut $o ($script:W - 6))) 'Gray' }
        Write-Section 'Indicators'
        foreach ($i in $F.Indicators) {
            Write-Seg ('  ' + $script:G.Warn + ' ') 'Yellow' -NoNewline
            Write-Seg ($script:KindTitle[$i.Kind] + ': ') 'White' -NoNewline
            Write-Seg (Format-Cut $i.Text ($script:W - 8 - $script:KindTitle[$i.Kind].Length)) 'Gray'
        }
        Write-Section 'Automated interpretation'
        $conf = 'Informational'; if ($F.Class -eq 'HIGH') { $conf = 'High (multiple independent indicators or known-bad hash)' }
        if ($F.Class -eq 'SUSPICIOUS') { $conf = 'Needs manual review' }
        Write-Seg ('  Confidence: ' + $conf + '   Score: ' + $F.Score) $col
        $words = $F.Explanation -split ' '
        $line = '  '
        foreach ($wd in $words) {
            if (($line.Length + $wd.Length + 1) -gt ($script:W - 4)) { Write-Seg $line 'Gray'; $line = '  ' }
            $line += $wd + ' '
        }
        if ($line.Trim()) { Write-Seg $line 'Gray' }
        Write-Section 'Recommended investigation steps'
        $n = 0
        foreach ($st in $F.Steps) { $n++; Write-Seg ('  ' + $n + '. ' + (Format-Cut $st ($script:W - 8))) 'Gray' }
        Write-Host ''
        $menuLine = '  [R] mark reviewed   [A] allowlist hash   [P] copy path   [C] copy details   [B] back'
        if (-not (Test-Permission 'Allowlist.Manage')) { $menuLine = '  [R] mark reviewed   [P] copy path   [C] copy details   [B] back' }
        Write-Seg $menuLine 'Cyan'
        $a = (Read-Choice 'Action').ToUpper()
        switch ($a) {
            'R' {
                $key = Get-ReviewKey $F
                if (@($script:Cfg.Reviewed) -notcontains $key) { $script:Cfg.Reviewed = @($script:Cfg.Reviewed) + $key; [void](Export-Config) }
                Update-Finding $F
            }
            'A' {
                if (-not (Assert-Permission 'Allowlist.Manage')) { }
                elseif (-not $F.Sha256) { Write-Status warn 'This finding has no file hash to allowlist.'; Start-Sleep -Milliseconds 1200 }
                else {
                    $ok = Read-Choice 'Allowlist this exact SHA-256 as legitimate? (Y/N)'
                    if ($ok -match '^[Yy]') {
                        $script:Cfg.Allow = @($script:Cfg.Allow) + [pscustomobject]@{ Type = 'Hash'; Value = $F.Sha256; Hash = $F.Sha256; Note = ('Added by staff for ' + $F.Name) }
                        [void](Export-Config)
                        Write-Status ok 'Added to the allowlist. It will be skipped in future scans.'
                        Start-Sleep -Milliseconds 1200
                    }
                }
            }
            'C' {
                $txt = "[{0}] {1}`r`nName: {2}`r`nPath: {3}`r`nSHA-256: {4}`r`nSignature: {5}`r`nIndicators: {6}`r`n{7}" -f (Get-ClassLabel $F.Class), $F.Detection, $F.Name, $F.Path, $F.Sha256, $F.Signature, (($F.Indicators | ForEach-Object { $_.Text }) -join ' | '), $F.Explanation
                $txt = $txt + "`r`nRun info: " + $ri.Summary
                try { Set-Clipboard -Value $txt; Write-Status ok 'Copied.' } catch { Write-Status warn 'Clipboard is not available in this session.' }
                Start-Sleep -Milliseconds 900
            }
            'P' { [void](Copy-PathToClipboard ([string]$F.Path)) }
            'B' { return }
            '' { return }
        }
    }
}

function Show-ScanResults {
    param([string]$Title)
    $runMods = @($script:ModResults | Select-Object -Skip $script:RunStart)
    $runNames = @($runMods | ForEach-Object { $_.Name }) + @('Correlation')
    $all = @($script:Findings | Where-Object { $f = $_; @($f.Modules | Where-Object { $runNames -contains $_ }).Count -gt 0 })
    $bad = @($all | Where-Object { $_.Class -ne 'CLEAN' } | Sort-Object @{ Expression = { if ($_.Class -eq 'HIGH') { 0 } else { 1 } } }, Id)
    $nHigh = @($bad | Where-Object { $_.Class -eq 'HIGH' }).Count
    $nSus = @($bad | Where-Object { $_.Class -eq 'SUSPICIOUS' }).Count
    $cancelled = @($runMods | Where-Object { $_.Status -eq 'Cancelled' }).Count -gt 0

    $script:ProcSnap = $null; $script:ModSet = $null; $script:McSess = $null

    while ($true) {
        Show-Header ($Title + ' - Results')
        if ($nHigh -gt 0) { Write-Seg ("  $($script:G.Bad) HIGH CONFIDENCE: $nHigh" + $(if ($nSus) { ", plus $nSus suspicious" })) 'Red' }
        elseif ($nSus -gt 0) { Write-Seg "  $($script:G.Warn) SUSPICIOUS: $nSus finding(s) to review" 'Yellow' }
        else { Write-Seg "  $($script:G.Ok) CLEAN: nothing suspicious found" 'Green' }
        if ($cancelled) { Write-Status warn 'The scan was cancelled, so these results are partial.' }

        Write-Section 'Modules'
        $mrows = @($runMods | ForEach-Object {
            [pscustomobject]@{ Name = $_.Name; Items = [string]$_.Items; Found = [string]$_.Findings; Allow = [string]$_.Allowlisted; Err = [string]$_.Errors; Time = ([string]$_.Seconds + 's'); Status = $_.Status }
        })
        Write-Table $mrows @(
            @{ Key = 'Name'; Title = 'Module'; Width = 28 },
            @{ Key = 'Items'; Title = 'Items'; Width = 7 },
            @{ Key = 'Found'; Title = 'Findings'; Width = 8; Color = { param($v) if ($v -ne '0') { 'Yellow' } else { 'Green' } } },
            @{ Key = 'Allow'; Title = 'Allowed'; Width = 8 },
            @{ Key = 'Err'; Title = 'Errors'; Width = 7; Color = { param($v) if ($v -ne '0') { 'Yellow' } else { 'Gray' } } },
            @{ Key = 'Time'; Title = 'Time'; Width = 8 },
            @{ Key = 'Status'; Title = 'Status'; Width = 10; Color = { param($v) if ($v -eq 'Completed') { 'Green' } else { 'Yellow' } } }
        )

        if (@($script:LastRows).Count -gt 0 -and @($script:LastCols).Count -gt 0) {
            Write-Section 'Details'
            Write-Table $script:LastRows $script:LastCols
        }

        $runErrs = @($script:Errors | Select-Object -Skip $script:RunErrStart)
        if ($runErrs.Count -gt 0) { Write-ErrorSummary $runErrs $runMods }

        $pathItems = New-Object System.Collections.ArrayList
        foreach ($f in $bad) { if ($f.Path) { [void]$pathItems.Add([pscustomobject]@{ Label = ('#' + $f.Id + '  ' + $f.Name); Path = [string]$f.Path }) } }
        foreach ($r in @($script:LastRows)) {
            if ($r.PSObject.Properties['Path'] -and $r.Path) {
                $nm = ''; if ($r.PSObject.Properties['Name']) { $nm = [string]$r.Name }
                if (-not $nm) { $nm = [IO.Path]::GetFileName([string]$r.Path) }
                if (@($pathItems | Where-Object { $_.Path -eq [string]$r.Path }).Count -eq 0) { [void]$pathItems.Add([pscustomobject]@{ Label = $nm; Path = [string]$r.Path }) }
            }
        }

        if ($bad.Count -gt 0) {
            Write-McSessionPanel
            Write-Section 'Findings'
            $today = (Get-Date).Date
            $infos = @{}
            foreach ($f in $bad) { $infos[[int]$f.Id] = Get-FindingRunInfo $f }
            $gToday = @(); $gPrev = @(); $gOther = @()
            foreach ($f in $bad) {
                $ri = $infos[[int]$f.Id]
                if ($null -ne $ri.LastRun) { if ($ri.LastRun.Date -eq $today) { $gToday += $f } else { $gPrev += $f } }
                else { $gOther += $f }
            }
            $gToday = @($gToday | Sort-Object { $infos[[int]$_.Id].LastRun } -Descending)
            $gPrev = @($gPrev | Sort-Object { $infos[[int]$_.Id].LastRun } -Descending)
            Write-FindingGroup 'TODAY' $gToday $infos
            Write-FindingGroup 'PREVIOUS ACTIVITY' $gPrev $infos
            $otherTitle = 'OTHER FINDINGS'
            if ($gToday.Count -eq 0 -and $gPrev.Count -eq 0) { $otherTitle = 'FINDINGS' }
            Write-FindingGroup $otherTitle $gOther $infos
            Write-Host ''
            $pick = Read-Choice 'Finding # for details, P to copy a path, Enter to go back'
            if (-not $pick) { return }
            $pm = [regex]::Match($pick, '^[Pp]\s*(\d+)$')
            if ($pm.Success) {
                $pid2 = [int]$pm.Groups[1].Value
                $pf = $bad | Where-Object { $_.Id -eq $pid2 } | Select-Object -First 1
                if ($pf) { [void](Copy-PathToClipboard ([string]$pf.Path)) } else { Write-Status warn 'That is not a listed finding number.'; Start-Sleep -Milliseconds 900 }
                continue
            }
            if ($pick -match '^[Pp]$') { Select-PathToCopy $pathItems; continue }
            $num = 0
            if ([int]::TryParse(($pick -replace 'r', ''), [ref]$num)) {
                $f = $bad | Where-Object { $_.Id -eq $num } | Select-Object -First 1
                if ($f) { Show-FindingDetail $f; continue }
            }
            Write-Status warn 'That is not a listed finding number.'
            Start-Sleep -Milliseconds 900
        } else {
            if ($pathItems.Count -gt 0) {
                Write-Host ''
                $a = Read-Choice 'P to copy a path, Enter to return to the menu'
                if ($a -match '^[Pp]$') { Select-PathToCopy $pathItems; continue }
                return
            }
            Wait-Enter 'Press Enter to return to the menu'
            return
        }
    }
}

# ---------------------------------------------------------------------------
# Administrator-only checks run in a SHORT-LIVED elevated child process.
# The main scanner is never closed or restarted: it waits for the child (-Wait),
# then merges the child's results from a JSON file. Everything else needs no admin.
# ---------------------------------------------------------------------------
function Export-TaskResults {
    param([string]$Path)
    $fnd = @($script:Findings | ForEach-Object {
        $fi = $_
        [pscustomobject]@{
            Name = $fi.Name; Path = $fi.Path; Sha256 = $fi.Sha256; Signature = $fi.Signature; Signer = $fi.Signer; Key = $fi.Key
            Modules = @($fi.Modules)
            Indicators = @($fi.Indicators | ForEach-Object { [pscustomobject]@{ Kind = $_.Kind; Text = $_.Text; Weight = $_.Weight } })
            Observed = @($fi.Observed)
        }
    })
    $tl = $null
    try { $tl = New-TimelineExport } catch { }
    $o = [pscustomobject]@{ Findings = $fnd; Observations = @($script:Observations); Errors = @($script:Errors); Modules = @($script:ModResults); IsAdmin = (Test-IsAdmin); Timeline = $tl }
    $o | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Path -Encoding UTF8
}

function Import-TaskResults {
    param([string]$Path)
    $j = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($j.PSObject.Properties['Timeline']) { Import-TimelineData $j.Timeline }
    foreach ($f in @($j.Findings)) {
        $ind = New-Object System.Collections.ArrayList
        foreach ($i in @($f.Indicators)) { [void]$ind.Add((New-Indicator ([string]$i.Kind) ([string]$i.Text) -Weight ([int]$i.Weight))) }
        if ($ind.Count -eq 0) { continue }
        $mod = 'Administrator checks'
        $first = @($f.Modules)
        if ($first.Count -gt 0) { $mod = ([string]$first[0]) + ' (administrator)' }
        $sig = ''
        if ($f.Signature) { $sig = [string]$f.Signature }
        Add-Finding -Name ([string]$f.Name) -Path ([string]$f.Path) -Sha ([string]$f.Sha256) -Sig $sig -Signer ([string]$f.Signer) -Indicators $ind -Observed @($f.Observed | ForEach-Object { [string]$_ }) -Key ([string]$f.Key) -Module $mod
    }
    foreach ($o in @($j.Observations)) { Add-Observation ([string]$o.Module) ([string]$o.Text) ([string]$o.Path) ([string]$o.When) }
    foreach ($e in @($j.Errors)) {
        [void]$script:Errors.Add([pscustomobject]@{ Time = [string]$e.Time; Module = [string]$e.Module; Target = [string]$e.Target; Kind = [string]$e.Kind; Message = [string]$e.Message })
    }
    foreach ($m in @($j.Modules)) {
        [void]$script:ModResults.Add([pscustomobject]@{ Name = ([string]$m.Name + ' (administrator)'); Items = $m.Items; Findings = $m.Findings; Allowlisted = $m.Allowlisted; Errors = $m.Errors; Seconds = $m.Seconds; Status = [string]$m.Status })
    }
}

function Request-AdminTask {
    param([string]$Task, [string]$Title, [string]$Why)
    if (Test-IsAdmin) { return $false }
    if (-not $script:SelfPath -or -not (Test-Path -LiteralPath $script:SelfPath)) {
        Add-Observation $Title 'Skipped: needs administrator permission, and the scanner was not started from a file.'
        return $false
    }
    Write-Host ''
    Write-Seg ('  ' + $script:G.Warn + ' ' + $Title + ' needs administrator permission') 'Yellow'
    Write-Seg ('  ' + $Why) 'Gray'
    Write-Seg '  Only this one check runs in a short administrator window. This window keeps waiting and your scan is not restarted.' 'Gray'
    $a = Read-Choice 'Allow it? (Y = yes, N = skip this check)'
    if ($a -notmatch '^[Yy]') {
        Add-Observation $Title 'Skipped by choice (administrator permission was not given).'
        Write-Status info 'Skipped. The rest of the scan is not affected.'
        return $false
    }
    $dir = Join-Path $env:LOCALAPPDATA 'BedrockSS\work'
    $res = Join-Path $dir ('task_' + [guid]::NewGuid().ToString('N') + '.json')
    try { if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null } }
    catch { Write-Status warn ('Could not prepare a work folder: ' + $_.Exception.Message); return $false }
    if (-not (Assert-Permission 'Scan.Run')) { return $false }
    if ($script:SelfHash) {
        $nowHash = ''
        try { $nowHash = (Get-FileHash -LiteralPath $script:SelfPath -Algorithm SHA256).Hash.ToLower() } catch { }
        if ($nowHash -ne $script:SelfHash) {
            Write-Audit 'TAMPER' 'script file changed on disk before elevation'
            Write-Status bad 'The scanner file changed on disk after it started, so the administrator check was refused.'
            Add-Observation $Title 'Skipped: the scanner file changed on disk after it started.'
            return $false
        }
    }
    $authFile = Join-Path $dir ('auth_' + [guid]::NewGuid().ToString('N') + '.tok')
    try { [IO.File]::WriteAllText($authFile, (Get-ChildTicket)) }
    catch { Write-Status warn ('Could not prepare the authorization for the administrator window: ' + $_.Exception.Message); return $false }
    Write-Status info 'Waiting for the administrator window to finish ...'
    try {
        $p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $script:SelfPath + '"'), '-Task', $Task, '-ResultFile', ('"' + $res + '"'), '-AuthFile', ('"' + $authFile + '"'))
    } catch {
        Write-Status warn 'Administrator permission was not given, so this check was skipped. The rest of the scan is not affected.'
        Add-Observation $Title 'Skipped: the Windows administrator prompt was cancelled.'
        try { Remove-Item -LiteralPath $authFile -Force -ErrorAction SilentlyContinue } catch { }
        return $false
    }
    try { Remove-Item -LiteralPath $authFile -Force -ErrorAction SilentlyContinue } catch { }
    if (Test-Path -LiteralPath $res) {
        try {
            Import-TaskResults $res
            if ($Task -eq 'Traces') { Clear-Coverage 'Windows traces (BAM/Prefetch)'; Clear-Coverage 'Execution history (ShimCache, BAM, Prefetch, Security log)' }
            if ($Task -eq 'Memory') { Clear-Coverage 'Memory integrity' }
            Write-Status ok ($Title + ' finished and was added to the results.')
            return $true
        } catch { Write-Status warn ('Could not read the administrator result: ' + $_.Exception.Message) }
        finally { try { Remove-Item -LiteralPath $res -Force -ErrorAction SilentlyContinue } catch { } }
    } else {
        Write-Status warn 'The administrator window ended without returning results (it may have run under a different Windows account).'
        Add-Observation $Title 'No result came back from the administrator window.'
    }
    return $false
}

function Start-TaskChild {
    $script:Cfg = New-DefaultConfig
    Initialize-Console
    $acc = @(Initialize-Access -AuthFile $AuthFile)
    if ($acc[$acc.Count - 1] -ne 'ok') { exit 4 }
    Import-Config
    Initialize-Native
    Initialize-Console
    $script:RunId = 1
    Show-Header ('Administrator check: ' + $Task)
    Write-Status info 'This window runs one check and closes by itself. You do not need to do anything.'
    $code = 0
    try {
        switch ($Task) {
            'Traces' { Invoke-InjectionScan -TracesOnly; Invoke-HistoryScan -AdminOnly }
            'Memory' { Invoke-MemoryScan; Invoke-StringScan -MemoryOnly }
            default  { throw "Unknown task '$Task'" }
        }
    } catch {
        $code = 1
        Add-ScanError ('Administrator ' + $Task) 'task' $_.Exception.Message
        Write-Status bad ('The check stopped: ' + $_.Exception.Message)
    }
    try { if ($ResultFile) { Export-TaskResults $ResultFile } }
    catch { $code = 2; Write-Status bad ('Could not save the result: ' + $_.Exception.Message); Start-Sleep -Seconds 4 }
    Write-Status ok 'Done. Closing ...'
    Start-Sleep -Seconds 2
    exit $code
}

function Invoke-InjectionStep {
    Invoke-InjectionScan
    if (-not (Test-IsAdmin) -and $script:Cfg.Settings.ScanTraces -and -not $script:CancelAll) {
        [void](Request-AdminTask 'Traces' 'The Windows traces check' 'It reads the lists Windows keeps of programs that ran (BAM, Prefetch, ShimCache) and whether event logs were cleared. This catches injectors and clickers that were run and then deleted. Windows only lets administrators read these lists.')
    }
}

function Invoke-MemoryElevationIfNeeded {
    if ($script:MemoryDenied -and -not (Test-IsAdmin) -and -not $script:CancelAll) {
        $script:MemoryDenied = $false
        [void](Request-AdminTask 'Memory' 'The memory check' 'Windows refused to let this window read Minecraft''s memory. The check looks for hidden or injected code and cheat names.')
    }
}

# ---------------------------------------------------------------------------
# Scan passes, second-look confirmation, plain-language completion screen, auto mode
# ---------------------------------------------------------------------------
function Invoke-ScanPass {
    param([int]$Run)
    $script:RunId = $Run
    $s = $script:Cfg.Settings
    Invoke-DllScan
    if ($Run -eq 1) {
        if (-not $script:CancelAll) { Invoke-SignatureScan }
        if (-not $script:CancelAll) { Invoke-HashScan }
        if (-not $script:CancelAll -and $s.ScanFiles) { Invoke-LuaScan }
        if (-not $script:CancelAll -and ($s.ScanFiles -or $s.ScanMemory)) { Invoke-StringScan }
        if (-not $script:CancelAll -and $s.ScanMemory) { Invoke-MemoryScan }
        if (-not $script:CancelAll -and $s.ScanFiles) { Invoke-RecentFileScan }
        if (-not $script:CancelAll) { Invoke-ClickerScan }
        if (-not $script:CancelAll) { Invoke-HistoryScan }
    } else {
        if (-not $script:CancelAll -and $s.ScanMemory) { Invoke-StringScan -MemoryOnly; Invoke-MemoryScan }
    }
}

# Second look at everything flagged. What cannot be reproduced can no longer count as HIGH CONFIDENCE.
function Confirm-Findings {
    foreach ($f in @($script:Findings | Where-Object { $_.Class -ne 'CLEAN' })) {
        $key = [string]$f.Key
        $conf = ''
        if ($key -like 'mem|*' -or $key -like 'str|mem|*') {
            if (@($f.Runs).Count -ge 2) { $conf = 'Confirmed (seen in 2 of 2 scans)' }
            else { $conf = 'Unconfirmed (seen in only 1 of 2 scans)' }
        } elseif ($key -like 'bam|*' -or $key -like 'prefetch|*' -or $key -like 'process|*' -or $key -like 'trace|*' -or $key -like 'corr|*') {
            $conf = 'Recorded (system artifact)'
        } elseif ($f.Path) {
            $exists = $false
            try { $exists = Test-Path -LiteralPath $f.Path -PathType Leaf } catch { }
            $missingExpected = @($f.Indicators | Where-Object { $_.Kind -eq 'MissingOnDisk' }).Count -gt 0
            if ($missingExpected) {
                if (-not $exists) { $conf = 'Confirmed (file still missing from disk)' } else { $conf = 'Changed (file reappeared during the scan)' }
            } elseif (-not $exists) {
                $conf = 'Disappeared (file no longer exists on re-check)'
            } else {
                $h = ''
                try { $h = (Get-FileHash -LiteralPath $f.Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch { }
                if ($f.Sha256 -and $h -and $h -ne $f.Sha256) { $conf = 'Changed (hash differs on re-check)' }
                else { $conf = 'Confirmed (file re-verified)' }
            }
        }
        $f.Confirmation = $conf
        Update-Finding $f
    }
}

$script:FriendlyModule = @{
    'DLL Scanner'                = 'Programs (DLLs) loaded into Minecraft and its folders'
    'Digital Signature Scanner'  = 'Who signed those programs'
    'Hash Scanner'               = 'File fingerprints compared with known cheats'
    'Lua Scanner'                = 'Script files'
    'String Scanner'             = 'Cheat names hidden in files and memory (even disguised)'
    'Memory Integrity Scanner'   = 'Hidden code inside Minecraft'
    'Injection Investigation'    = 'Signs of injector programs'
    'Recent File Activity'       = 'Recently downloaded or changed files'
    'Auto Clicker Scanner'       = 'Auto clickers and click macros (known and unknown)'
    'Execution History'          = 'Programs that ran before, even if they were deleted'
    'Click Pattern Test'         = 'How the player clicks (15 second test)'
}

function Show-Completion {
    param([string]$Title)
    $runMods = @($script:ModResults | Select-Object -Skip $script:RunStart)
    $runNames = @($runMods | ForEach-Object { $_.Name }) + @('Correlation')
    $all = @($script:Findings | Where-Object { $f = $_; @($f.Modules | Where-Object { $runNames -contains $_ }).Count -gt 0 })
    $bad = @($all | Where-Object { $_.Class -ne 'CLEAN' })
    $nHigh = @($bad | Where-Object { $_.Class -eq 'HIGH' }).Count
    $nSus = @($bad | Where-Object { $_.Class -eq 'SUSPICIOUS' }).Count
    $cancelled = @($runMods | Where-Object { $_.Status -eq 'Cancelled' }).Count -gt 0
    $errs = 0
    foreach ($m in $runMods) { $errs += [int]$m.Errors }

    Show-Header ($Title + ' - finished')
    if ($cancelled) {
        Write-Seg "  $($script:G.Warn) SCAN CANCELLED - only part of the checks ran" 'Yellow'
        Write-Seg '  The results below are partial.' 'Gray'
    } elseif ($nHigh -gt 0) {
        Write-Seg "  $($script:G.Bad) RESULT: LIKELY CHEAT FOUND" 'Red'
    } elseif ($nSus -gt 0) {
        Write-Seg "  $($script:G.Warn) RESULT: SOME THINGS NEED A LOOK" 'Yellow'
    } else {
        Write-Seg "  $($script:G.Ok) RESULT: NOTHING SUSPICIOUS FOUND" 'Green'
    }
    Write-Section 'What was checked'
    foreach ($m in $runMods) {
        $base = ([string]$m.Name) -replace ' \(administrator\)$', ''
        $label = $base
        if ($script:FriendlyModule.ContainsKey($base)) { $label = $script:FriendlyModule[$base] }
        $mark = $script:G.Ok; $col = 'Green'
        if ($m.Status -ne 'Completed') { $mark = $script:G.Warn; $col = 'Yellow' }
        Write-Seg ('  ' + $mark + ' ') $col -NoNewline
        Write-Seg (Format-Cut ($label + '  (' + $m.Items + ' items)') ($script:W - 8)) 'White'
    }
    Write-Section 'Findings'
    $c1 = 'Green'; if ($nHigh -gt 0) { $c1 = 'Red' }
    $c2 = 'Green'; if ($nSus -gt 0) { $c2 = 'Yellow' }
    Write-Seg ('  Confirmed detections (high confidence): ' + $nHigh) $c1
    Write-Seg ('  Suspicious findings (need a human look): ' + $nSus) $c2
    if ($errs -gt 0) { Write-Seg ('  ' + $errs + ' item(s) skipped. Details are in the report.') 'DarkGray' }
    Write-Host ''
    if ($script:LastReportBase) {
        Write-Seg '  Report saved automatically:' 'Cyan'
        Write-Seg ('    ' + $script:LastReportBase + '.txt   (also .json)') 'White'
        Write-Seg ('    Folder: ' + (Split-Path -Parent $script:LastReportBase)) 'DarkGray'
    }
    if ($bad.Count -gt 0) {
        Write-Host ''
        $a = Read-Choice 'Press Enter to see what was found (or type X to finish)'
        if ($a -match '^[Xx]') { return $false }
        return $true
    }
    Wait-Enter 'Press Enter to go back'
    return $false
}

function Invoke-AutoBody {
    $script:Findings.Clear(); $script:Observations.Clear(); $script:Errors.Clear(); $script:ModResults.Clear()
    $script:NextId = 1; $script:RunStart = 0; $script:RunErrStart = 0
    Invoke-ScanPass 1
    if (-not $script:CancelAll) { Invoke-InjectionStep; Invoke-MemoryElevationIfNeeded }
    if (-not $script:CancelAll -and @(Get-BedrockProc).Count -gt 0) {
        Write-Host ''
        Write-Status info 'Double-checking everything that can change while the game runs ...'
        Invoke-ScanPass 2
    }
    Confirm-Findings
    Invoke-Correlation
    Confirm-Findings
}

function Start-AutoRun {
    $script:Cfg = New-DefaultConfig
    Initialize-Console
    $acc = @(Initialize-Access)
    if ($acc[$acc.Count - 1] -ne 'ok') { Wait-Enter 'Press Enter to close'; exit 2 }
    Import-Config
    Initialize-Native
    Initialize-Console
    try { $Host.UI.RawUI.WindowTitle = 'BEDROCK SS - automatic scan' } catch { }
    Show-Header -Full
    Write-Seg '  AUTOMATIC SCAN' 'Magenta'
    Write-Host ''
    Write-Seg '  This runs every check by itself, then checks the results a second time.' 'Gray'
    Write-Seg '  Nothing is changed, deleted or sent anywhere. A report is saved on this PC.' 'Gray'
    Write-Seg '  You do not need administrator rights; one optional check will ask for permission.' 'Gray'
    Write-Host ''
    while (@(Get-BedrockProc).Count -eq 0) {
        Write-Status warn 'Minecraft Bedrock is not running.'
        $a = Read-Choice 'Open Minecraft and join a world, then press Enter (type S to scan files only)'
        if ($a -match '^[Ss]') { break }
    }
    $script:Findings.Clear(); $script:Observations.Clear(); $script:Errors.Clear(); $script:ModResults.Clear()
    $script:NextId = 1
    Invoke-ScanAction 'Automatic scan' { Invoke-AutoBody }
    Write-Host ''
    Write-Status ok 'Finished. You can close this window.'
    Wait-Enter 'Press Enter to close'
}

function Invoke-ScanAction {
    param([string]$Title, [scriptblock]$Body)
    if ($script:Busy) { Write-Status warn 'A scan is already running.'; return }
    if (-not (Assert-Permission 'Scan.Run')) { return }
    Write-Audit 'SCAN_START' $Title
    $script:Busy = $true
    try {
        Show-Header $Title
        $script:CancelAll = $false
        $script:RunStart = $script:ModResults.Count
        $script:RunErrStart = $script:Errors.Count
        $script:LastRows = @(); $script:LastCols = @()
        $script:MemoryDenied = $false
        $script:RunId = 1
        $script:Coverage.Clear(); $script:Events.Clear()
        try { & $Body }
        catch {
            Write-Status bad ("The scan stopped unexpectedly: " + $_.Exception.Message)
            Write-Log 'ERROR' ("Scan aborted: " + $_.Exception.Message)
            if ($script:Mod) { $script:Mod = $null }
        }
        $script:LastScan = Get-Date
        if ($script:CancelAll) {
            Write-Host ''
            Write-Status warn 'Scan cancelled by you. Nothing was changed on this PC. Showing what was found so far.'
            Start-Sleep -Milliseconds 1500
        }
        $script:ScanTitle = $Title
        $script:ScanStatus = 'Completed'
        if ($script:CancelAll) { $script:ScanStatus = 'Cancelled' }
        $script:LastReportBase = ''
        try { $script:LastReportBase = Save-Report } catch { Write-Log 'WARN' ('Report could not be saved: ' + $_.Exception.Message) }
        if (Show-Completion $Title) { Show-ScanResults $Title }
    } finally { $script:Busy = $false }
}

function Invoke-FullScan {
    $script:Findings.Clear(); $script:Observations.Clear(); $script:Errors.Clear(); $script:ModResults.Clear()
    $script:NextId = 1
    $script:RunStart = 0
    $script:RunErrStart = 0
    $s = $script:Cfg.Settings
    Invoke-DllScan
    if (-not $script:CancelAll) { Invoke-SignatureScan }
    if (-not $script:CancelAll) { Invoke-HashScan }
    if (-not $script:CancelAll -and $s.ScanFiles) { Invoke-LuaScan }
    if (-not $script:CancelAll -and ($s.ScanFiles -or $s.ScanMemory)) { Invoke-StringScan }
    if (-not $script:CancelAll -and $s.ScanMemory) { Invoke-MemoryScan }
    if (-not $script:CancelAll -and $s.ScanFiles) { Invoke-RecentFileScan }
        if (-not $script:CancelAll) { Invoke-ClickerScan }
        if (-not $script:CancelAll) { Invoke-HistoryScan }
    if (-not $script:CancelAll -and $s.ScanTraces) { Invoke-InjectionStep }
    if (-not $script:CancelAll) { Invoke-MemoryElevationIfNeeded }
    Invoke-Correlation
    $script:LastRows = @(); $script:LastCols = @()
}

# ===========================================================================
# JAVA EDITION ENGINE - fully separate from Bedrock: own scanners, own signatures, own findings (Edition = 'Java'), own classification.
# ===========================================================================
try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop } catch { }
$script:JavaPopularMods = @('sodium', 'lithium', 'iris', 'fabric-api', 'fabricloader', 'modmenu', 'optifine', 'xaerominimap', 'journeymap', 'jei', 'rei', 'emi', 'ferritecore', 'entityculling', 'indium', 'starlight', 'continuity', 'lambdynlights', 'create', 'architectury', 'cloth-config', 'betterf3', 'appleskin')
$script:JavaCheatWords = @('killaura', 'triggerbot', 'aimassist', 'autoclicker', 'reach', 'velocity', 'scaffold', 'criticals', 'nofall', 'flight', 'speed', 'esp', 'xray', 'tracers', 'bhop', 'antibot', 'fly', 'nuker', 'cheststealer', 'autototem', 'aimbot')
$script:JavaUtilityWords = @('freecam', 'fullbright', 'zoom', 'minimap', 'waypoint', 'hud')
$script:JavaPkgMarkers = @('/module/', '/modules/', '/combat/', '/movement/', '/features/module', '/hack/', '/hacks/', '/cheat/')
$script:JarCache = @{}

function Get-JavaProc {
    $out = @()
    try {
        foreach ($c in @(Get-CimInstance Win32_Process -Filter "Name='javaw.exe' OR Name='java.exe'" -ErrorAction Stop)) {
            $cmd = [string]$c.CommandLine
            if ($cmd -match '(?i)net\.minecraft|minecraft|fabric|forge|cpw\.mods|lunar|badlion|--gameDir') {
                $out += [pscustomobject]@{ Id = [int]$c.ProcessId; Parent = [int]$c.ParentProcessId; Cmd = $cmd; Path = [string]$c.ExecutablePath }
            }
        }
    } catch { Add-ScanError 'Java process' 'WMI' $_.Exception.Message }
    return @($out)
}

function Get-JavaGameDirs {
    $cands = New-Object System.Collections.ArrayList
    foreach ($x in @((Join-Path $env:APPDATA '.minecraft'), (Join-Path $env:APPDATA 'PrismLauncher\instances'), (Join-Path $env:APPDATA 'PolyMC\instances'),
            (Join-Path $env:APPDATA 'MultiMC\instances'), (Join-Path $env:APPDATA 'ATLauncher\instances'), (Join-Path $env:APPDATA 'ModrinthApp\profiles'),
            (Join-Path $env:APPDATA '.tlauncher'), (Join-Path $env:USERPROFILE 'curseforge\minecraft\Instances'), (Join-Path $env:USERPROFILE 'Documents\curseforge\minecraft\Instances'))) { [void]$cands.Add($x) }
    foreach ($p in @(Get-JavaProc)) { if ($p.Cmd -match '--gameDir\s+"?([^"]+?)"?(\s+--|\s*$)') { [void]$cands.Add($Matches[1].Trim()) } }
    foreach ($x in @(([string]$script:Cfg.Settings.JavaDirs) -split ';')) { if ($x.Trim()) { [void]$cands.Add($x.Trim()) } }
    $out = New-Object System.Collections.ArrayList
    foreach ($d in $cands) { if ($d -and (Test-Path -LiteralPath $d) -and ($out -notcontains $d)) { [void]$out.Add($d) } }
    return @($out)
}

function Find-JarCandidates {
    $out = New-Object System.Collections.ArrayList
    $depth = [int]$script:Cfg.Settings.FileDepth + 3
    $skipExt = @('.png', '.json', '.txt', '.toml', '.cfg', '.log', '.dat', '.nbt', '.ogg', '.lang', '.properties', '.mcmeta', '.class', '.jpg', '.ico', '.yml', '.yaml')
    foreach ($d in @(Get-JavaGameDirs)) {
        try {
            foreach ($f in @(Get-ChildItem -LiteralPath $d -Recurse -Depth $depth -File -Force -ErrorAction SilentlyContinue)) {
                $ext = $f.Extension.ToLower()
                $inMods = ($f.FullName -match '(?i)\\(mods|coremods|plugins)\\')
                $isJar = ($ext -eq '.jar')
                $maybe = $false
                if (-not $isJar -and $f.Length -gt 1024 -and $f.Length -lt 209715200 -and ($inMods -or $f.DirectoryName -eq $d) -and ($skipExt -notcontains $ext) -and ($ext -ne '.zip' -or $inMods)) {
                    try { $fs = [IO.File]::OpenRead($f.FullName); $m = New-Object byte[] 4; [void]$fs.Read($m, 0, 4); $fs.Dispose(); $maybe = ($m[0] -eq 0x50 -and $m[1] -eq 0x4B -and $m[2] -eq 3 -and $m[3] -eq 4) } catch { }
                }
                if ($f.Name -match '(?i)\.jar\.(disabled|old|bak)$') { $isJar = $true; $maybe = $false }
                if ($isJar -or $maybe) {
                    [void]$out.Add([pscustomobject]@{ Path = $f.FullName; Name = $f.Name; Hidden = (($f.Attributes -band [IO.FileAttributes]::Hidden) -ne 0); InMods = $inMods
                        Disguised = $maybe; Time = $f.LastWriteTime; Created = $f.CreationTime; Length = $f.Length })
                }
            }
        } catch { Add-ScanError 'Java JAR discovery' $d $_.Exception.Message }
    }
    $seen = @{}
    $res = New-Object System.Collections.ArrayList
    foreach ($o in $out) { if (-not $seen.ContainsKey($o.Path.ToLower())) { $seen[$o.Path.ToLower()] = $true; [void]$res.Add($o) } }
    return @($res)
}

function Get-ClassStrings {
    # UTF-8 constants of a class file (constant pool parse). Used instead of plain string search so names inside bytecode are read in context.
    param([byte[]]$B)
    $out = New-Object System.Collections.ArrayList
    try {
        $n = ([int]$B[8] -shl 8) + $B[9]
        $i = 10; $k = 1
        while ($k -lt $n -and $i -lt $B.Length) {
            $t = $B[$i]
            if ($t -eq 1) {
                $ln = ([int]$B[$i + 1] -shl 8) + $B[$i + 2]
                if ($i + 3 + $ln -gt $B.Length) { break }
                [void]$out.Add([System.Text.Encoding]::UTF8.GetString($B, $i + 3, $ln)); $i += 3 + $ln
            }
            elseif (@(3, 4, 9, 10, 11, 12, 17, 18) -contains $t) { $i += 5 }
            elseif (@(5, 6) -contains $t) { $i += 9; $k++ }
            elseif (@(7, 8, 16, 19, 20) -contains $t) { $i += 3 }
            elseif ($t -eq 15) { $i += 4 }
            else { break }
            $k++
        }
    } catch { }
    return @($out)
}

function Read-ZipEntry {
    param($Entry, [int]$Max = 2097152)
    if ($Entry.Length -gt $Max) { return @() }
    $s = $Entry.Open()
    try { $ms = New-Object System.IO.MemoryStream; $s.CopyTo($ms); return $ms.ToArray() } finally { $s.Dispose() }
}

function Get-JarInfo {
    param([string]$Path, [string]$FileName = '')
    $fi = $null
    try { $fi = Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { return $null }
    $ck = $Path.ToLower() + '|' + $fi.Length + '|' + $fi.LastWriteTime.Ticks
    if ($script:JarCache.ContainsKey($ck)) { return $script:JarCache[$ck] }
    if (-not $FileName) { $FileName = $fi.Name }
    $info = [pscustomobject]@{ Path = $Path; Name = $FileName; Sha256 = (Get-Sha $Path); Size = $fi.Length; IsZip = $false; BadZip = $false; DisguisedExt = $false
        ModId = ''; ModName = ''; Version = ''; Loader = ''; HasMeta = $false; Classes = @(); Entries = @(); Packages = @(); Strings = @(); NativeEvidence = @()
        Agent = ''; MainClass = ''; Time = $fi.LastWriteTime }
    $fs = $null; $zip = $null
    try {
        $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        $m = New-Object byte[] 4
        [void]$fs.Read($m, 0, 4); $fs.Position = 0
        if (-not ($m[0] -eq 0x50 -and $m[1] -eq 0x4B)) { $script:JarCache[$ck] = $info; return $info }
        $info.IsZip = $true
        $ext = [IO.Path]::GetExtension($FileName).ToLower()
        if ($ext -ne '.jar' -and $ext -ne '.zip' -and $FileName -notmatch '(?i)\.jar\.(disabled|old|bak)$') { $info.DisguisedExt = $true }
        $zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Read)
        $classes = New-Object System.Collections.ArrayList; $entries = New-Object System.Collections.ArrayList; $pk = @{}
        $strs = New-Object System.Collections.ArrayList; $nat = New-Object System.Collections.ArrayList; $budget = 8388608
        foreach ($e in $zip.Entries) {
            $n = $e.FullName
            if ($entries.Count -lt 4000) { [void]$entries.Add($n) }
            if ($n -eq 'fabric.mod.json') {
                try { $j = ([System.Text.Encoding]::UTF8.GetString((Read-ZipEntry $e))) | ConvertFrom-Json; $info.ModId = [string]$j.id; $info.ModName = [string]$j.name; $info.Version = [string]$j.version; $info.Loader = 'fabric' } catch { }
            }
            elseif ($n -eq 'META-INF/neoforge.mods.toml' -or ($n -eq 'META-INF/mods.toml' -and -not $info.Loader)) {
                try {
                    $t = [System.Text.Encoding]::UTF8.GetString((Read-ZipEntry $e))
                    $mm = [regex]::Match($t, 'modId\s*=\s*"([^"]+)"'); if ($mm.Success) { $info.ModId = $mm.Groups[1].Value }
                    $vv = [regex]::Match($t, '(?m)^\s*version\s*=\s*"([^"]+)"'); if ($vv.Success) { $info.Version = $vv.Groups[1].Value }
                    $dn = [regex]::Match($t, 'displayName\s*=\s*"([^"]+)"'); if ($dn.Success) { $info.ModName = $dn.Groups[1].Value }
                    $info.Loader = $(if ($n -like '*neoforge*') { 'neoforge' } else { 'forge' })
                } catch { }
            }
            elseif ($n -eq 'META-INF/MANIFEST.MF') {
                try {
                    $t = [System.Text.Encoding]::UTF8.GetString((Read-ZipEntry $e))
                    $ag = [regex]::Match($t, '(?m)^(Premain-Class|Agent-Class|Launcher-Agent-Class):\s*(\S+)'); if ($ag.Success) { $info.Agent = $ag.Groups[2].Value }
                    $mc = [regex]::Match($t, '(?m)^Main-Class:\s*(\S+)'); if ($mc.Success) { $info.MainClass = $mc.Groups[1].Value }
                } catch { }
            }
            elseif ($n.EndsWith('.class')) {
                [void]$classes.Add($n)
                $pk[(($n -split '/')[0..([Math]::Max(0, ($n -split '/').Count - 2))] -join '/')] = $true
                if ($strs.Count -lt 60000 -and $budget -gt 0 -and $e.Length -lt 524288) {
                    try { $cb = Read-ZipEntry $e 524288; $budget -= $cb.Length; foreach ($s2 in (Get-ClassStrings $cb)) { [void]$strs.Add($s2) } } catch { }
                }
            }
            elseif ($n.ToLower().EndsWith('.dll') -and $nat.Count -lt 6) {
                try {
                    $nb = Read-ZipEntry $e 8388608
                    if ($nb.Length -gt 64) {
                        $ne = Get-BytesEvidence -B $nb -Edition 'Java'
                        $sh = ([BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($nb)) -replace '-', '').ToLower()
                        [void]$nat.Add([pscustomobject]@{ Name = $n; Sha256 = $sh; Evidence = @($ne.Evidence); Lines = @($ne.Lines) })
                    }
                } catch { }
            }
        }
        $info.Classes = @($classes); $info.Entries = @($entries); $info.Packages = @($pk.Keys); $info.Strings = @($strs); $info.NativeEvidence = @($nat)
        $info.HasMeta = [bool]$info.Loader
    } catch { $info.BadZip = $true }
    finally { if ($zip) { $zip.Dispose() }; if ($fs) { $fs.Dispose() } }
    $script:JarCache[$ck] = $info
    return $info
}

function Get-JavaJarEvidence {
    # Mirror of java_evidence() in ref/bss_core.py (tested).
    param($Info, [bool]$InMods = $true)
    $ev = New-Object System.Collections.ArrayList
    if ($Info.HasMeta) { [void]$ev.Add((New-Indicator 'ModMetadata' ('Minecraft mod metadata (' + $Info.Loader + ')') -Edition 'Java')) }
    elseif ($InMods) { [void]$ev.Add((New-Indicator 'InGameDirectory' 'stored in a Minecraft mods directory' -Edition 'Java')) }
    if ($Info.DisguisedExt) { [void]$ev.Add((New-Indicator 'DisguisedExtension' 'archive stored with a non-.jar extension' -Edition 'Java')) }
    $simple = @($Info.Classes | ForEach-Object { (($_ -replace '^.*/', '') -replace '\.class$', '').ToLower() })
    $cheat = @($script:JavaCheatWords | Where-Object { $w = $_; @($simple | Where-Object { $_ -eq $w -or ($_.StartsWith($w) -and $_.Length -le ($w.Length + 8)) }).Count -gt 0 })
    $pkgs = (@($Info.Packages) | ForEach-Object { '/' + $_.ToLower() + '/' }) -join ' '
    $marker = $false
    foreach ($m in $script:JavaPkgMarkers) { if ($pkgs.Contains($m)) { $marker = $true } }
    if ($cheat.Count -ge 4 -and $marker) { [void]$ev.Add((New-Indicator 'CheatClassCluster' ("$($cheat.Count) cheat-module class names under module packages: " + (($cheat | Select-Object -First 6) -join ', ')) -Edition 'Java')) }
    $sigHit = $false
    foreach ($s in @($script:Cfg.JavaSigs)) {
        if (@($Info.Packages | Where-Object { $_.StartsWith([string]$s.Pkg) }).Count -gt 0) {
            $sigHit = $true
            $vt = 'unverified'; if ($s.Verified -eq $true) { $vt = 'verified' }
            [void]$ev.Add((New-Indicator 'ClientString' ("package matches $($s.Name) (signature $vt, confidence $($s.Confidence))") -Edition 'Java' -EKey ('sig:' + $s.Id)))
        }
    }
    if ($Info.ModId -and @($Info.Packages).Count -gt 0) {
        $mid = ($Info.ModId.ToLower() -replace '[^a-z0-9]', '')
        $own = @($Info.Packages | Where-Object { (($_.ToLower()) -replace '[^a-z0-9]', '').Contains($mid) }).Count -gt 0
        if (-not $own -and ($cheat.Count -gt 0 -or $sigHit) -and $marker) {
            [void]$ev.Add((New-Indicator 'IdentityMismatch' ("declares mod id '$($Info.ModId)' but ships a different cheat client's code") -Edition 'Java'))
        }
    }
    $joined = ($Info.Strings -join "`n")
    if ($joined.Contains('java/awt/Robot') -and $joined.Contains('mousePress')) { [void]$ev.Add((New-Indicator 'JavaAutomation' 'uses java.awt.Robot mouse input (automation)' -Edition 'Java')) }
    foreach ($x in @(Find-DbHash $Info.Sha256 'Java')) { [void]$ev.Add($x) }
    foreach ($n in @($Info.NativeEvidence)) { foreach ($x in @($n.Evidence)) { if ($x.Cls -eq 'Capability' -or $x.Cls -eq 'Identity') { [void]$ev.Add($x) } } }
    return [pscustomobject]@{ Evidence = $ev; Cheat = $cheat }
}

function Get-JvmEvidence {
    param([string]$Cmd)
    $ev = New-Object System.Collections.ArrayList
    $agents = New-Object System.Collections.ArrayList
    foreach ($m in [regex]::Matches($Cmd, '(?i)-javaagent:("[^"]+"|\S+)')) {
        $a = $m.Groups[1].Value.Trim('"')
        $pth = $a.Split('=')[0]
        [void]$agents.Add($pth)
        if ($pth -match '(?i)\\(temp|downloads|desktop|users\\public)\\') { [void]$ev.Add((New-Indicator 'JavaAgentFromTemp' ("Java agent loaded from a user-writable folder: $pth") -Edition 'Java' -EKey ('agent:' + $pth.ToLower()))) }
    }
    $native = @([regex]::Matches($Cmd, '(?i)-(agentpath|agentlib):\S+') | ForEach-Object { $_.Value })
    foreach ($n in $native) { [void]$ev.Add((New-Indicator 'OddLocation' ("native agent argument: $n") -Edition 'Java' -EKey ('nagent:' + $n.ToLower()))) }
    $boot = @([regex]::Matches($Cmd, '(?i)-X?bootclasspath\S*') | ForEach-Object { $_.Value })
    return [pscustomobject]@{ Evidence = $ev; Agents = @($agents); Native = $native; Boot = $boot }
}

function Invoke-JavaJarPass {
    # One analysis engine, four independent MODULES that emit different kinds of evidence (so each can be run and reported on its own).
    param([string]$Mode, [string]$ModuleName)
    Start-ScanModule $ModuleName 0
    $cands = @(Find-JarCandidates)
    if (@(Get-JavaGameDirs).Count -eq 0) { Add-Observation $ModuleName 'No Minecraft Java game folders were found (add one in Java menu > Folders).'; Add-Coverage 'Java JAR scan' 'skipped' 'no Java game folder found' }
    $script:Mod.Total = $cands.Count
    $sigClients = @($script:Cfg.Strings | Where-Object { $_.Group -eq 'Client' } | ForEach-Object { [string]$_.Text })
    $bySha = @{}
    foreach ($c in $cands) {
        if (Step-ScanModule $c.Name) { break }
        try {
            Register-Inspected $c.Path 'File'
            $info = Get-JarInfo $c.Path $c.Name
            if (-not $info) { continue }
            if (-not $bySha.ContainsKey($info.Sha256)) { $bySha[$info.Sha256] = New-Object System.Collections.ArrayList }
            [void]$bySha[$info.Sha256].Add($c)
            $all = Get-JavaJarEvidence $info $c.InMods
            $ind = New-Object System.Collections.ArrayList
            $assoc = @($all.Evidence | Where-Object { $_.Cls -eq 'Association' })
            foreach ($x in $assoc) { [void]$ind.Add($x) }
            $own = New-Object System.Collections.ArrayList
            foreach ($x in $all.Evidence) {
                $take = $false
                switch ($Mode) {
                    'Discovery' { $take = ($x.Kind -eq 'DisguisedExtension') }
                    'Identity'  { $take = ($x.Kind -eq 'DisguisedExtension' -or $x.Kind -eq 'IdentityMismatch' -or $x.Kind -eq 'TrustedReference') }
                    'Internal'  { $take = ($x.Kind -eq 'CheatClassCluster' -or $x.Kind -eq 'JavaAutomation' -or $x.Kind -eq 'InjectsIntoMinecraft' -or $x.Kind -eq 'HooksMcInternals' -or $x.Kind -eq 'StringCluster') }
                    'Signature' { $take = ($x.Kind -eq 'ClientString' -or $x.Kind -eq 'KnownHash' -or $x.Kind -eq 'TrustedReference') }
                }
                if ($take) { [void]$ind.Add($x); [void]$own.Add($x) }
            }
            if ($Mode -eq 'Discovery') {
                if ($c.Hidden) { [void]$ind.Add((New-Indicator 'HiddenFile' 'file has the Hidden attribute' -Edition 'Java')); [void]$own.Add($ind[$ind.Count - 1]) }
                if ($info.BadZip) { Add-Observation $ModuleName ('Corrupt or unreadable archive: ' + $c.Name) $c.Path }
                if ($c.Created -ge (Get-Date).AddDays(-[int]$script:Cfg.Settings.RecentDays)) { Add-Observation $ModuleName ('Recently created JAR: ' + $c.Name) $c.Path $c.Created.ToString('yyyy-MM-dd HH:mm'); Add-Event $c.Created $c.Path ('JAR created: ' + $c.Name + ' (creation time only)') }
            }
            if ($Mode -eq 'Signature' -and $sigClients.Count -gt 0 -and $info.Strings.Count -gt 0) {
                $cm = @(Get-DistinctMatches (Get-NamedEngine 'jcli' $sigClients) $sigClients ([System.Text.Encoding]::UTF8.GetBytes(($info.Strings -join "`n"))))
                if ($cm.Count -gt 0) { $xi = New-Indicator 'ClientString' ('known client name inside the bytecode strings: ' + ($cm -join ', ')) -Edition 'Java'; [void]$ind.Add($xi); [void]$own.Add($xi) }
            }
            if ($own.Count -gt 0) {
                $obs = New-Object System.Collections.ArrayList
                [void]$obs.Add("Archive: $($info.Size) bytes, $(@($info.Classes).Count) classes, mod id '$($info.ModId)' $($info.Version) ($($info.Loader))")
                if ($info.Agent) { [void]$obs.Add('Manifest declares a Java agent class: ' + $info.Agent) }
                foreach ($n in @($info.NativeEvidence)) { [void]$obs.Add('Embedded native library: ' + $n.Name + ' sha256 ' + $n.Sha256) }
                foreach ($x in @(Get-FileFacts $c.Path)) { [void]$obs.Add($x) }
                Add-Finding -Name $c.Name -Path $c.Path -Sha $info.Sha256 -Sig 'n/a (archive)' -Indicators $ind -Observed @($obs) -Key ('java|' + $c.Path.ToLower()) -Edition 'Java'
            }
        } catch { Add-ScanError $ModuleName $c.Name $_.Exception.Message }
    }
    if ($Mode -eq 'Discovery') {
        foreach ($k in $bySha.Keys) {
            $grp = @($bySha[$k])
            $names = @($grp | ForEach-Object { $_.Name.ToLower() } | Select-Object -Unique)
            if ($grp.Count -gt 1 -and $names.Count -gt 1) {
                Add-Observation $ModuleName ("Identical file (same SHA-256) under different names: " + (($grp | ForEach-Object { $_.Name }) -join ', ')) $grp[0].Path
                foreach ($g in $grp) {
                    $di = New-Object System.Collections.ArrayList
                    [void]$di.Add((New-Indicator 'DuplicateRenamed' ('same content as: ' + ((@($grp | Where-Object { $_.Path -ne $g.Path } | ForEach-Object { $_.Name }) | Select-Object -First 3) -join ', ')) -Edition 'Java'))
                    [void]$di.Add((New-Indicator 'InGameDirectory' 'stored in a Minecraft directory' -Edition 'Java'))
                    Add-Finding -Name $g.Name -Path $g.Path -Sha $k -Sig 'n/a (archive)' -Indicators $di -Observed @('Renamed copies of one file can hide a known file under a harmless name.') -Key ('java|' + $g.Path.ToLower()) -Edition 'Java'
                }
            }
        }
    }
    Stop-ScanModule
}

function Invoke-JarDiscoveryScan { Invoke-JavaJarPass -Mode 'Discovery' -ModuleName 'Hidden JAR Discovery' }
function Invoke-JarIdentityScan { Invoke-JavaJarPass -Mode 'Identity' -ModuleName 'Disguised Mod Investigation' }
function Invoke-JavaInternalScan { Invoke-JavaJarPass -Mode 'Internal' -ModuleName 'Java Internal Cheat Investigation' }
function Invoke-JavaSignatureScan { Invoke-JavaJarPass -Mode 'Signature' -ModuleName 'Java Signature Scanner' }

function Add-JavaReference {
    # Staff registers a trusted JAR (downloaded from the official source). Later JARs claiming the same mod id + version are compared to it.
    param([string]$Path)
    if (-not (Assert-Permission 'Db.Manage')) { return 'Restricted to the owner.' }
    $info = Get-JarInfo $Path
    if (-not $info -or -not $info.HasMeta -or -not $info.ModId) { return 'That file has no readable mod metadata.' }
    $script:Cfg.JavaRefs = @($script:Cfg.JavaRefs) + [pscustomobject]@{ ModId = $info.ModId; Version = $info.Version; Sha256 = $info.Sha256; Size = $info.Size; Classes = @($info.Classes); Entries = @($info.Entries); Source = $Path; Added = (Get-Date).ToString('yyyy-MM-dd') }
    [void](Export-Config)
    return "Registered $($info.ModId) $($info.Version) ($($info.Sha256.Substring(0, 12))...)."
}

function Invoke-JarCompareScan {
    # Same mod + same version but different bytes = investigate WHAT changed. Different size/hash alone never means malicious.
    $name = 'JAR Comparison'
    Start-ScanModule $name 0
    $cands = @(Find-JarCandidates)
    $script:Mod.Total = $cands.Count
    $byId = @{}
    foreach ($c in $cands) {
        if (Step-ScanModule $c.Name) { break }
        try {
            $info = Get-JarInfo $c.Path $c.Name
            if (-not $info -or -not $info.ModId) { continue }
            $k = $info.ModId.ToLower() + '|' + $info.Version
            if (-not $byId.ContainsKey($k)) { $byId[$k] = New-Object System.Collections.ArrayList }
            [void]$byId[$k].Add([pscustomobject]@{ C = $c; I = $info })
            foreach ($r in @($script:Cfg.JavaRefs | Where-Object { $_.ModId -eq $info.ModId -and $_.Version -eq $info.Version })) {
                if ($r.Sha256 -ne $info.Sha256) {
                    $ac = @($info.Classes | Where-Object { @($r.Classes) -notcontains $_ } | Select-Object -First 20)
                    $rc = @($r.Classes | Where-Object { @($info.Classes) -notcontains $_ } | Select-Object -First 20)
                    $ar = @($info.Entries | Where-Object { @($r.Entries) -notcontains $_ -and $_ -notlike '*.class' } | Select-Object -First 20)
                    $ind = New-Object System.Collections.ArrayList
                    [void]$ind.Add((New-Indicator 'HashMismatchReference' "claims $($info.ModId) $($info.Version) but its SHA-256 differs from the registered reference" -Edition 'Java'))
                    [void]$ind.Add((New-Indicator 'ModMetadata' 'Minecraft mod metadata' -Edition 'Java'))
                    $obs = @("Reference: $($r.Sha256)", "Found:     $($info.Sha256)", ('Size change: ' + ($info.Size - [int64]$r.Size) + ' bytes'),
                        ('Classes ADDED: ' + $(if ($ac.Count) { $ac -join ', ' } else { 'none' })), ('Classes REMOVED: ' + $(if ($rc.Count) { $rc -join ', ' } else { 'none' })),
                        ('Resources ADDED: ' + $(if ($ar.Count) { $ar -join ', ' } else { 'none' })), 'A newer legitimate build or a repackaging produces the same kind of difference; read what was added before deciding.')
                    Add-Finding -Name $c.Name -Path $c.Path -Sha $info.Sha256 -Sig 'n/a (archive)' -Indicators $ind -Observed $obs -Key ('java|' + $c.Path.ToLower()) -Edition 'Java'
                }
            }
        } catch { Add-ScanError $name $c.Name $_.Exception.Message }
    }
    foreach ($k in $byId.Keys) {
        $grp = @($byId[$k])
        $shas = @($grp | ForEach-Object { $_.I.Sha256 } | Select-Object -Unique)
        if ($shas.Count -gt 1) {
            $first = $grp[0].I
            foreach ($g in ($grp | Select-Object -Skip 1)) {
                if ($g.I.Sha256 -eq $first.Sha256) { continue }
                $ac = @($g.I.Classes | Where-Object { @($first.Classes) -notcontains $_ } | Select-Object -First 20)
                $rc = @($first.Classes | Where-Object { @($g.I.Classes) -notcontains $_ } | Select-Object -First 20)
                $ind = New-Object System.Collections.ArrayList
                [void]$ind.Add((New-Indicator 'HashMismatchReference' "two JARs claim the same mod and version ($k) but differ" -Edition 'Java'))
                [void]$ind.Add((New-Indicator 'ModMetadata' 'Minecraft mod metadata' -Edition 'Java'))
                $obs = @("Compared with: $($grp[0].C.Path)", ('Size change: ' + ($g.I.Size - $first.Size) + ' bytes'), ('Classes ADDED: ' + $(if ($ac.Count) { $ac -join ', ' } else { 'none' })), ('Classes REMOVED: ' + $(if ($rc.Count) { $rc -join ', ' } else { 'none' })), 'No registered reference exists, so neither file is assumed to be the genuine one.')
                Add-Finding -Name $g.C.Name -Path $g.C.Path -Sha $g.I.Sha256 -Sig 'n/a (archive)' -Indicators $ind -Observed $obs -Key ('java|' + $g.C.Path.ToLower()) -Edition 'Java'
            }
        }
    }
    Stop-ScanModule
}

function Invoke-JavaDllScan {
    # Native libraries around the JVM. LWJGL/JNA natives in %TEMP% and the JVM's own runtime are normal; "Java is running" is never evidence.
    $name = 'Java DLL Scanner'
    Start-ScanModule $name 0
    $mods = New-Object System.Collections.ArrayList
    $procs = @(Get-JavaProc)
    if ($procs.Count -eq 0) { Add-Observation $name 'No Minecraft Java process is running: loaded native libraries were not checked.'; Add-Coverage 'Java loaded native libraries' 'skipped' 'no Minecraft Java process was running' }
    foreach ($jp in $procs) {
        try {
            $proc = Get-Process -Id $jp.Id -ErrorAction Stop
            foreach ($m in $proc.Modules) {
                $path = $m.FileName
                if ($path.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase)) { continue }
                if ($path -match '(?i)\\(runtime|jre|jdk|java)[^\\]*\\' -or $path -match '(?i)\\Program Files\\(Java|Eclipse Adoptium|Microsoft\\jdk)') { continue }
                [void]$mods.Add([pscustomobject]@{ Path = $path; Name = $m.ModuleName; Loaded = $true })
            }
        } catch { Add-ScanError $name ("PID " + $jp.Id) $_.Exception.Message; Add-Coverage 'Java loaded native libraries' 'incomplete' 'Windows did not allow reading the Java process modules' }
    }
    foreach ($d in @(Get-JavaGameDirs)) {
        try { foreach ($f in @(Get-ChildItem -LiteralPath $d -Recurse -Depth ([int]$script:Cfg.Settings.FileDepth + 2) -File -Force -Filter '*.dll' -ErrorAction SilentlyContinue)) { [void]$mods.Add([pscustomobject]@{ Path = $f.FullName; Name = $f.Name; Loaded = $false }) } } catch { }
    }
    $jars = @(Find-JarCandidates)
    $script:Mod.Total = $mods.Count + $jars.Count
    foreach ($m in $mods) {
        if (Step-ScanModule $m.Name) { break }
        try {
            Register-Inspected $m.Path 'Module'
            $sg = Get-Sig $m.Path; $sha = Get-Sha $m.Path
            $al = Test-Allowlist -Name $m.Name -Path $m.Path -Sha $sha -Signer $sg.Signer -SigStatus $sg.Status
            if ($al.State -eq 'allowed') { if ($script:Mod) { $script:Mod.Allowed++ }; continue }
            $ind = New-Object System.Collections.ArrayList
            foreach ($x in @(Find-DbHash $sha 'Java')) { [void]$ind.Add($x) }
            $lw = ($m.Name -match '(?i)^(lwjgl.*|glfw.*|openal.*|jemalloc.*|msvcp.*|vcruntime.*)\.dll$') -and ($m.Path -match '(?i)\\temp\\(lwjgl|jna|jansi)[^\\]*\\')
            if ($m.Loaded) { [void]$ind.Add((New-Indicator 'LoadedInProcess' 'native library is loaded in the Minecraft Java process' -Edition 'Java')) }
            else { [void]$ind.Add((New-Indicator 'InGameDirectory' 'DLL stored in a Minecraft Java folder' -Edition 'Java')) }
            if ($sg.Status -eq 'NotSigned' -and -not $lw) { [void]$ind.Add((New-Indicator 'Unsigned' 'no digital signature')) }
            elseif ($sg.Status -ne 'Valid' -and $sg.Status -ne 'NotSigned' -and $sg.Status -ne 'Unknown' -and $sg.Status -ne 'NotSupportedFileFormat') { [void]$ind.Add((New-Indicator 'BadSignature' ('signature check returned ' + $sg.Status))) }
            if ($m.Loaded -and -not $lw -and (Test-PathLike $m.Path $script:UserDirs)) { [void]$ind.Add((New-Indicator 'UserFolder' 'loaded from a user-writable folder')) }
            $tok = Find-Token $m.Path
            if ($tok) { [void]$ind.Add((New-Indicator 'KnownName' "name matches indicator '$($tok.Token)'" -EKey ('name:' + $tok.Token) -Edition 'Java')) }
            $fe = Get-FileEvidence -Path $m.Path -Edition 'Java' -Loaded $m.Loaded
            foreach ($x in $fe.Evidence) { if (-not ($lw -and $x.Kind -eq 'Unsigned')) { [void]$ind.Add($x) } }
            $obs = @("Signature: $($sg.Status) $($sg.Signer)") + @($fe.Lines)
            Add-Finding -Name $m.Name -Path $m.Path -Sha $sha -Sig $sg.Status -Signer $sg.Signer -Indicators $ind -Observed $obs -Key ('java|' + $m.Path.ToLower()) -Edition 'Java'
        } catch { Add-ScanError $name $m.Name $_.Exception.Message }
    }
    if (-not $script:Mod.Cancelled) {
        foreach ($j in $jars) {
            if (Step-ScanModule ($j.Name + ' (embedded natives)')) { break }
            try {
                $info = Get-JarInfo $j.Path $j.Name
                foreach ($n in @($info.NativeEvidence)) {
                    $ind = New-Object System.Collections.ArrayList
                    [void]$ind.Add((New-Indicator 'ModMetadata' 'JAR with Minecraft mod metadata' -Edition 'Java'))
                    foreach ($x in @($n.Evidence)) { [void]$ind.Add($x) }
                    [void]$ind.Add((New-Indicator 'Unsigned' 'embedded DLL has no verified signature'))
                    foreach ($x in @(Find-DbHash $n.Sha256 'Java')) { [void]$ind.Add($x) }
                    Add-Finding -Name ($j.Name + '!' + $n.Name) -Path $j.Path -Sha $n.Sha256 -Indicators $ind -Observed (@('DLL embedded INSIDE the JAR (JNI-style native component)') + @($n.Lines)) -Key ('java|' + $j.Path.ToLower() + '!' + $n.Name) -Edition 'Java'
                }
            } catch { Add-ScanError $name $j.Name $_.Exception.Message }
        }
    }
    Stop-ScanModule
}

function Invoke-JavaInjectionScan {
    # JVM arguments, agents and native agents are FACTS first. An agent is not malicious by itself: origin and the agent JAR's contents decide.
    $name = 'Java Injection Investigation'
    Start-ScanModule $name 0
    $procs = @(Get-JavaProc)
    if ($procs.Count -eq 0) {
        Add-Observation $name 'No Minecraft Java process is running: JVM arguments could not be inspected.'
        Add-Coverage 'Java injection investigation' 'skipped' 'no Minecraft Java process was running'
        Stop-ScanModule
        return
    }
    $script:Mod.Total = $procs.Count
    foreach ($jp in $procs) {
        if (Step-ScanModule ('java PID ' + $jp.Id)) { break }
        try {
            $je = Get-JvmEvidence $jp.Cmd
            $ind = New-Object System.Collections.ArrayList
            [void]$ind.Add((New-Indicator 'LoadedInProcess' 'this is the Minecraft Java process' -Edition 'Java'))
            foreach ($x in $je.Evidence) { [void]$ind.Add($x) }
            $obs = New-Object System.Collections.ArrayList
            [void]$obs.Add('Command line (arguments only): ' + (Format-Cut ($jp.Cmd -replace '(?i)--(accessToken|uuid|session|xuid|clientId)\s+\S+', '--$1 <hidden>') 400))
            $parent = ''
            try { $parent = (Get-Process -Id $jp.Parent -ErrorAction Stop).ProcessName } catch { $parent = '(exited)' }
            [void]$obs.Add('Started by: ' + $parent)
            foreach ($a in $je.Agents) {
                [void]$obs.Add('Java agent: ' + $a)
                if (Test-Path -LiteralPath $a -PathType Leaf) {
                    $ai = Get-JarInfo $a
                    if ($ai) {
                        $ae = Get-JavaJarEvidence $ai $false
                        foreach ($x in $ae.Evidence) { if ($x.Cls -eq 'Capability' -or $x.Cls -eq 'Identity') { [void]$ind.Add($x) } }
                        [void]$obs.Add("Agent JAR: sha256 $($ai.Sha256), $(@($ai.Classes).Count) classes, agent class '$($ai.Agent)'")
                    }
                } else { [void]$obs.Add('The agent file no longer exists on disk.'); [void]$ind.Add((New-Indicator 'MissingOnDisk' ('agent file missing: ' + $a) -Edition 'Java')) }
            }
            foreach ($n in $je.Native) { [void]$obs.Add('Native agent: ' + $n) }
            foreach ($b in $je.Boot) { [void]$obs.Add('Boot classpath argument: ' + $b) }
            $hasFacts = ($je.Agents.Count + $je.Native.Count + $je.Boot.Count) -gt 0
            if ($hasFacts) { Add-Finding -Name ('java.exe PID ' + $jp.Id + ' (JVM arguments)') -Path '' -Key ('java|args|' + $jp.Id) -Indicators $ind -Observed @($obs) -Sig 'n/a' -Edition 'Java' }
            else { Add-Observation $name ('PID ' + $jp.Id + ': no agents, native agents or boot classpath changes in the JVM arguments') }
        } catch { Add-ScanError $name ('PID ' + $jp.Id) $_.Exception.Message }
    }
    Stop-ScanModule
}

function Invoke-JavaFullScan {
    $script:Findings.Clear(); $script:Observations.Clear(); $script:Errors.Clear(); $script:ModResults.Clear(); $script:Coverage.Clear(); $script:Events.Clear()
    $script:NextId = 1; $script:RunStart = 0; $script:RunErrStart = 0; $script:RunId = 1
    Invoke-JarDiscoveryScan
    if (-not $script:CancelAll) { Invoke-JarIdentityScan }
    if (-not $script:CancelAll) { Invoke-JarCompareScan }
    if (-not $script:CancelAll) { Invoke-JavaDllScan }
    if (-not $script:CancelAll) { Invoke-JavaInjectionScan }
    if (-not $script:CancelAll) { Invoke-ExternalScan -Edition 'Java' }
    if (-not $script:CancelAll) { Invoke-JavaInternalScan }
    if (-not $script:CancelAll) { Invoke-JavaSignatureScan }
    if (-not $script:CancelAll) { Invoke-RecentFileScan -Edition 'Java' }
    Invoke-Correlation
    $script:LastRows = @(); $script:LastCols = @()
}

# ---------------------------------------------------------------------------
# Process inspector
# ---------------------------------------------------------------------------
function Show-ProcessInspector {
    if (-not (Assert-Permission 'Scan.Run')) { return }
    Show-Header 'Minecraft Process Inspector'
    $procs = @(Get-BedrockProc)
    if ($procs.Count -eq 0) {
        Write-Status warn 'Minecraft.Windows.exe is not running. Open Bedrock and join a world, then try again.'
        Wait-Enter
        return
    }
    $pathItems = New-Object System.Collections.ArrayList
    foreach ($p in $procs) {
        try { $p.Refresh() } catch { }
        $path = ''; try { $path = [string]$p.Path } catch { $path = '(access denied)' }
        $start = ''; $up = ''
        try { $start = $p.StartTime.ToString('yyyy-MM-dd HH:mm:ss'); $up = ((Get-Date) - $p.StartTime).ToString('hh\:mm\:ss') } catch { $start = '(unavailable)' }
        $mods = @(); $modErr = ''
        try { $mods = @($p.Modules) } catch { $modErr = $_.Exception.Message }
        $sys = 0; $game = 0; $other = 0
        foreach ($m in $mods) {
            if ($m.FileName.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase)) { $sys++ }
            elseif (Test-PathLike $m.FileName $script:GameDirs) { $game++ }
            else { $other++; [void]$pathItems.Add([pscustomobject]@{ Label = [string]$m.ModuleName; Path = [string]$m.FileName }) }
        }
        $sig = ''
        if ($path -and (Test-Path -LiteralPath $path)) { $g = Get-Sig $path; $sig = $g.Status; if ($g.Signer) { $sig += ' - ' + $g.Signer } }
        $ver = Get-McVersion; if (-not $ver) { $ver = '(unavailable)' }
        if ($path -and $path -ne '(access denied)') { $pathItems.Insert(0, [pscustomobject]@{ Label = 'Minecraft.Windows.exe'; Path = $path }) }
        Write-Section ('Process ' + $p.Id)
        $rows = @(
            @('Process ID', [string]$p.Id), @('Executable', $path), @('Executable signature', $sig), @('Package version', $ver),
            @('Started', $start), @('Uptime', $up), @('Memory (working set)', ([string][Math]::Round($p.WorkingSet64 / 1MB, 0) + ' MB')),
            @('Threads / handles', ([string]$p.Threads.Count + ' / ' + [string]$p.HandleCount)),
            @('Responding', [string]$p.Responding)
        )
        foreach ($r in $rows) {
            Write-Seg ('  ' + $r[0].PadRight(22)) 'DarkGray' -NoNewline
            Write-Seg (Format-PathCut $r[1] ($script:W - 28)) 'White'
        }
        if ($modErr) { Write-Status warn ('Modules unreadable: ' + $modErr) }
        else {
            Write-Seg ('  ' + 'Loaded modules'.PadRight(22)) 'DarkGray' -NoNewline
            Write-Seg ("$($mods.Count) total: $sys Windows, $game Minecraft, $other other") 'White'
        }
    }
    while ($true) {
        Write-Host ''
        $a = Read-Choice 'P to copy a path, Enter to go back'
        if ($a -match '^[Pp]$') { Select-PathToCopy $pathItems; continue }
        return
    }
}

# ---------------------------------------------------------------------------
# Evidence reports
# ---------------------------------------------------------------------------
function New-ReportObject {
    $c = Get-Counts
    $isAdmin = Test-IsAdmin
    $procs = @(Get-BedrockProc)
    $os = ''; try { $os = [string](Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).Caption } catch { }
    $fnd = @($script:Findings | ForEach-Object {
        $fi = $_
        [pscustomobject]@{
            Id = $fi.Id; Key = $fi.Key; Class = $fi.Class; Score = $fi.Score; Detection = $fi.Detection; Name = $fi.Name
            Path = $fi.Path; Sha256 = $fi.Sha256; Signature = $fi.Signature; Signer = $fi.Signer; Detected = $fi.Detected
            Modules = @($fi.Modules)
            Indicators = @($fi.Indicators | ForEach-Object { [pscustomobject]@{ Kind = $_.Kind; Text = $_.Text; Weight = $_.Weight } })
            RunInfo = (Get-FindingRunInfo $fi | ForEach-Object { [pscustomobject]@{ LastRun = (ConvertTo-Stamp $_.LastRun); State = $_.State; ClosedAt = (ConvertTo-Stamp $_.ClosedAt); WhyNoCloseTime = $_.Why; VsMinecraft = $_.Rel; Summary = $_.Summary } }); ObservedFacts = @($fi.Observed); AutomatedInterpretation = $fi.Explanation; RecommendedSteps = @($fi.Steps); Reviewed = $fi.Reviewed; Confirmation = $fi.Confirmation
        }
    })
    $scope = @(
        'Loaded modules of Minecraft.Windows.exe (path, signature, hash, allowlist, indicator database)',
        'DLL and Lua files inside the Bedrock data folders (RoamingState, LocalState)',
        'Executable memory allocations of Minecraft.Windows.exe (read-only PE header check)',
        'String scan of added modules, executable/heap memory and Bedrock data files (plain, UTF-16, reversed, Base64, single-byte XOR, Lua escapes)',
        'Execution traces (BAM, Prefetch, running process names) matched against the indicator database',
        ('Recent .dll/.lua/.exe/.zip/.rar/.7z files in Downloads, Desktop, Documents, Temp, Public, Bedrock data (last ' + $script:Cfg.Settings.RecentDays + ' days)'),
        'Auto clickers: running programs, recently run/changed .exe/.ahk/.py files, known clicker names, and click-sending behavior in program contents',
        ('Execution history (last ' + $script:Cfg.Settings.HistoryDays + ' days): UserAssist, MUICache, and with administrator rights BAM, Prefetch, ShimCache and cleared-event-log checks'),
        'Click pattern test (only when run): timing of left mouse button presses for 15 seconds; nothing else is recorded',
        'Not collected: passwords, browser data, cookies, documents, or any personal file contents'
    )
    $lim = @(
        'Manually mapped code with an erased PE header may not be detected.',
        'Kernel-mode, hypervisor-based or hardware cheats are outside the scope of a user-mode scan.',
        'Name-based indicators only match what is in the known-indicator database.',
        'Unsigned, unfamiliar or oddly named files are never treated as malicious on their own.',
        'Unknown auto clickers are found by behavior and click timing, which can be fooled by clickers that randomize timing, hardware macros or mouse software.',
        'Execution history only shows what Windows recorded; switching logging off or clearing it can hide a run.',
        'A clean result is not proof that no cheat was used.'
    )
    [pscustomobject]@{
        Tool = 'BEDROCK SS'; ScanType = $script:ScanTitle; ScanStatus = $script:ScanStatus; Version = $script:Version; IndicatorDatabase = $script:DbVersion; Publisher = $script:Publisher; Role = $script:Auth.Role; Operator = $script:Auth.Name; OperatorId = $script:Auth.Id
        Generated = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); Machine = $env:COMPUTERNAME; WindowsUser = $env:USERNAME
        OperatingSystem = $os; RanAsAdministrator = $isAdmin; MinecraftRunning = ($procs.Count -gt 0); MinecraftPackageVersion = (Get-McVersion)
        Summary = [pscustomobject]@{ HighConfidence = $c.High; Suspicious = $c.Suspicious; CleanObservations = $c.Clean
            FilesInspected = $script:SeenFiles.Count; ModulesInspected = $script:SeenModules.Count }
        Scope = $scope
        MinecraftLaunchTimeline = @(Get-McTimelineForReport)
        Modules = @($script:ModResults)
        Findings = $fnd
        Observations = @($script:Observations)
        Errors = @($script:Errors)
        Limitations = $lim
        Log = $(if ($script:Auth.Role -eq 'OWNER') { @($script:Log | Where-Object { $_.Level -ne 'DEBUG' -or $script:Cfg.Settings.LogLevel -eq 'Verbose' }) } else { @() })
    }
}

function ConvertTo-ReportText {
    param($R)
    $t = New-Object System.Collections.ArrayList
    $bar = ('=' * 78)
    [void]$t.Add($bar); [void]$t.Add(' BEDROCK SS - EVIDENCE REPORT'); [void]$t.Add($bar)
    [void]$t.Add("Tool version : $($R.Version)   Indicator DB: $($R.IndicatorDatabase)   Publisher: $($R.Publisher)")
    [void]$t.Add("Generated    : $($R.Generated)   Operator: $($R.Operator) ($($R.Role))")
    [void]$t.Add("Machine/User : $($R.Machine) / $($R.WindowsUser)   Administrator: $($R.RanAsAdministrator)")
    [void]$t.Add("Windows      : $($R.OperatingSystem)")
    [void]$t.Add("Minecraft    : running=$($R.MinecraftRunning)   package version=$($R.MinecraftPackageVersion)")
    [void]$t.Add('')
    [void]$t.Add('MINECRAFT LAUNCH TIMELINE (from running processes, Prefetch and Windows history; "not recorded" means Windows kept no record)')
    $tlA = @()
    if ($R.PSObject.Properties['MinecraftLaunchTimeline']) { $tlA = @($R.MinecraftLaunchTimeline) }
    if ($tlA.Count -eq 0) { [void]$t.Add('  No Minecraft launch was found.') }
    foreach ($s in $tlA) {
        if ($null -eq $s) { continue }
        [void]$t.Add("  $($s.Edition)")
        $cl = 'not running'; if ($s.Running) { $cl = [string]$s.CurrentLaunch + '  (PID ' + [string]$s.ProcessId + ')' }
        [void]$t.Add("    Current launch      : $cl")
        $ll = 'not available'; if ($s.LastLaunch) { $ll = [string]$s.LastLaunch + '  (' + [string]$s.LastLaunchSource + ')' }
        [void]$t.Add("    Last launch         : $ll")
        $lc = 'not recorded'; if ($s.LastSessionClosed) { $lc = [string]$s.LastSessionClosed }
        [void]$t.Add("    Last session closed : $lc")
        if ($s.LaunchBefore) { [void]$t.Add("    Launch before that  : $($s.LaunchBefore)  ($($s.LaunchBeforeSource))") }
        if ($s.Note) { [void]$t.Add("    Note                : $($s.Note)") }
    }
    [void]$t.Add('')
    [void]$t.Add('SCOPE (what was inspected)')
    foreach ($s in $R.Scope) { [void]$t.Add("  - $s") }
    [void]$t.Add('')
    [void]$t.Add('SUMMARY')
    [void]$t.Add("  High confidence: $($R.Summary.HighConfidence)   Suspicious: $($R.Summary.Suspicious)   Clean observations: $($R.Summary.CleanObservations)")
    [void]$t.Add("  Files inspected: $($R.Summary.FilesInspected)   Modules inspected: $($R.Summary.ModulesInspected)")
    [void]$t.Add('')
    [void]$t.Add('MODULES')
    foreach ($m in $R.Modules) {
        [void]$t.Add(('  {0,-28} items={1,-5} findings={2,-3} errors={3,-3} {4,6}s  {5}' -f $m.Name, $m.Items, $m.Findings, $m.Errors, $m.Seconds, $m.Status))
    }
    [void]$t.Add('')
    [void]$t.Add($bar); [void]$t.Add(' FINDINGS   (observed facts are separated from automated interpretation)'); [void]$t.Add($bar)
    $shown = @($R.Findings | Where-Object { $_.Class -ne 'CLEAN' })
    if ($shown.Count -eq 0) { [void]$t.Add('No suspicious indicators were found within the inspected scope.') }
    foreach ($f in $shown) {
        [void]$t.Add('')
        [void]$t.Add("[$($f.Class)] #$($f.Id) $($f.Detection)")
        [void]$t.Add('  OBSERVED FACTS')
        [void]$t.Add("    Name      : $($f.Name)")
        [void]$t.Add("    Path      : $($f.Path)")
        [void]$t.Add("    SHA-256   : $($f.Sha256)")
        [void]$t.Add("    Signature : $($f.Signature) $($f.Signer)")
        [void]$t.Add("    Detected  : $($f.Detected)   Found by: $(@($f.Modules) -join ', ')   Reviewed: $($f.Reviewed)")
        if ($f.PSObject.Properties['RunInfo'] -and $f.RunInfo) { [void]$t.Add("    Run info  : $($f.RunInfo.Summary)") }
        foreach ($o in @($f.ObservedFacts)) { [void]$t.Add("    $o") }
        [void]$t.Add('  INDICATORS')
        foreach ($i in @($f.Indicators)) { [void]$t.Add("    - $($i.Kind) (weight $($i.Weight)): $($i.Text)") }
        [void]$t.Add('  AUTOMATED INTERPRETATION')
        [void]$t.Add("    $($f.AutomatedInterpretation)   (score $($f.Score))")
        [void]$t.Add('  RECOMMENDED STEPS')
        foreach ($s in @($f.RecommendedSteps)) { [void]$t.Add("    - $s") }
    }
    [void]$t.Add('')
    [void]$t.Add('OBSERVATIONS (informational, not findings)')
    foreach ($o in @($R.Observations | Select-Object -First 80)) { [void]$t.Add("  - [$($o.Module)] $($o.Text) $($o.Path)") }
    [void]$t.Add('')
    [void]$t.Add('ERRORS AND WARNINGS')
    if (@($R.Errors).Count -eq 0) { [void]$t.Add('  none') }
    foreach ($e in @($R.Errors)) { [void]$t.Add("  - $($e.Time) [$($e.Kind)] $($e.Module) / $($e.Target): $($e.Message)") }
    [void]$t.Add('')
    [void]$t.Add('LIMITATIONS')
    foreach ($l in $R.Limitations) { [void]$t.Add("  - $l") }
    [void]$t.Add('')
    [void]$t.Add('ACTIVITY LOG')
    foreach ($l in @($R.Log)) { [void]$t.Add("  $($l.Time) $($l.Level.PadRight(5)) $($l.Message)") }
    return @($t)
}

function Save-Report {
    if (-not (Assert-Permission 'Report.Current')) { throw 'Saving reports is not permitted.' }
    $dir = Get-ReportDir
    if ($script:Auth.Role -eq 'OWNER') { Initialize-PrivateDir $script:OwnerDir } else { Initialize-PrivateDir $script:StaffRepDir }
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $base = Join-Path $dir ('BedrockSS_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
    $obj = New-ReportObject
    $obj | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath ($base + '.json') -Encoding UTF8
    (ConvertTo-ReportText $obj) | Set-Content -LiteralPath ($base + '.txt') -Encoding UTF8
    Write-Log 'INFO' "Report saved: $base"
    [void]$script:SessionReports.Add(($base + '.json'))
    Write-Audit 'REPORT_SAVED' (Split-Path -Leaf $base)
    return $base
}

function Get-ReportFiles {
    # OWNER: every saved report. STAFF: only the reports saved by THIS session (their current scan).
    if (-not (Test-Permission 'Reports.History')) {
        if (-not (Test-Permission 'Report.Current')) { return @() }
        return @($script:SessionReports | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { Get-Item -LiteralPath $_ } | Sort-Object LastWriteTime -Descending)
    }
    $dir = Get-ReportDir
    if (-not (Test-Path -LiteralPath $dir)) { return @() }
    return @(Get-ChildItem -LiteralPath $dir -Filter 'BedrockSS_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
}

function Show-ReportList {
    param($Files)
    if (-not (Assert-Permission 'Reports.History')) { return }
    $rows = @(); $i = 0
    foreach ($f in $Files) {
        $i++
        $sum = ''
        try { $j = Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8 | ConvertFrom-Json; $sum = "high $($j.Summary.HighConfidence) / suspicious $($j.Summary.Suspicious)" } catch { $sum = '(unreadable)' }
        $rows += [pscustomobject]@{ N = [string]$i; When = $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'); Name = $f.Name; Sum = $sum }
    }
    Write-Table $rows @(
        @{ Key = 'N'; Title = '#'; Width = 3 }, @{ Key = 'When'; Title = 'Saved'; Width = 19 },
        @{ Key = 'Name'; Title = 'Report'; Width = 30 }, @{ Key = 'Sum'; Title = 'Summary'; Width = 36 }
    )
}

function Show-ReportViewer {
    param($File)
    if (-not (Test-Permission 'Reports.History')) {
        if (-not (Assert-Permission 'Report.Current')) { return }
        if (@($script:SessionReports) -notcontains $File.FullName) { Write-Audit 'DENIED' 'Reports.History (viewer)'; Write-Status warn 'You can only open the report of your current scan.'; Wait-Enter; return }
    }
    $txt = [IO.Path]::ChangeExtension($File.FullName, '.txt')
    if (-not (Test-Path -LiteralPath $txt)) { Write-Status warn 'The readable .txt for this report is missing.'; Wait-Enter; return }
    $lines = @(Get-Content -LiteralPath $txt -Encoding UTF8)
    $page = 24
    try { $page = [Math]::Max(10, $Host.UI.RawUI.WindowSize.Height - 5) } catch { }
    $i = 0
    Show-Header ('Report ' + $File.Name)
    while ($i -lt $lines.Count) {
        $end = [Math]::Min($i + $page, $lines.Count)
        for ($k = $i; $k -lt $end; $k++) {
            $l = $lines[$k]
            $c = 'Gray'
            if ($l -match '^\[HIGH') { $c = 'Red' } elseif ($l -match '^\[SUSPICIOUS') { $c = 'Yellow' } elseif ($l -match '^=|^[A-Z][A-Z /()-]+$') { $c = 'Cyan' }
            Write-Seg (Format-Cut $l ($script:W - 2)) $c
        }
        $i = $end
        if ($i -lt $lines.Count) {
            $a = Read-Choice 'Enter = next page, Q = stop'
            if ($a -match '^[Qq]') { return }
        }
    }
    Wait-Enter
}

function Compare-Reports {
    param($A, $B)
    if (-not (Assert-Permission 'Reports.History')) { return }
    $ja = Get-Content -LiteralPath $A.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
    $jb = Get-Content -LiteralPath $B.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
    $fa = @($ja.Findings | Where-Object { $_.Class -ne 'CLEAN' })
    $fb = @($jb.Findings | Where-Object { $_.Class -ne 'CLEAN' })
    $ka = @($fa | ForEach-Object { $_.Key }); $kb = @($fb | ForEach-Object { $_.Key })
    $rows = @()
    foreach ($f in $fb) {
        if ($ka -notcontains $f.Key) { $rows += [pscustomobject]@{ Change = 'NEW'; Class = $f.Class; Name = $f.Name; Detail = $f.Detection } }
        else {
            $old = $fa | Where-Object { $_.Key -eq $f.Key } | Select-Object -First 1
            if ($old.Class -ne $f.Class) { $rows += [pscustomobject]@{ Change = 'CHANGED'; Class = ($old.Class + ' > ' + $f.Class); Name = $f.Name; Detail = $f.Detection } }
        }
    }
    foreach ($f in $fa) { if ($kb -notcontains $f.Key) { $rows += [pscustomobject]@{ Change = 'GONE'; Class = $f.Class; Name = $f.Name; Detail = $f.Detection } } }
    Show-Header 'Compare scans'
    Write-Seg ("  A (older): $($A.Name)   $($ja.Generated)   high $($ja.Summary.HighConfidence) / suspicious $($ja.Summary.Suspicious)") 'Gray'
    Write-Seg ("  B (newer): $($B.Name)   $($jb.Generated)   high $($jb.Summary.HighConfidence) / suspicious $($jb.Summary.Suspicious)") 'Gray'
    Write-Host ''
    if ($rows.Count -eq 0) { Write-Status ok 'No differences in non-clean findings between the two scans.' }
    else {
        Write-Table $rows @(
            @{ Key = 'Change'; Title = 'Change'; Width = 8; Color = { param($v) if ($v -eq 'NEW') { 'Red' } elseif ($v -eq 'GONE') { 'Green' } else { 'Yellow' } } },
            @{ Key = 'Class'; Title = 'Class'; Width = 22 }, @{ Key = 'Name'; Title = 'File / process'; Width = 30 }, @{ Key = 'Detail'; Title = 'Detection'; Width = 34 }
        )
    }
    Wait-Enter
}

function Show-ReportsMenu {
    while ($true) {
        if (-not (Assert-Permission 'Reports.History')) { return }
        Show-Header 'Evidence Reports'
        Write-Seg ('  Report folder: ' + (Get-ReportDir)) 'DarkGray'
        Write-Host ''
        Write-Seg '  [1] View a saved report' 'White'
        Write-Seg '  [2] Compare two saved reports' 'White'
        Write-Seg '  [3] Save the current session as a report now' 'White'
        Write-Seg '  [4] Clear current session results' 'White'
        Write-Seg '  [5] Back' 'White'
        Write-Host ''
        $c = Read-Choice 'Select (1-5)'
        switch ($c) {
            '1' {
                $files = @(Get-ReportFiles)
                if ($files.Count -eq 0) { Write-Status warn 'No saved reports yet. Run a Full System Scan first.'; Wait-Enter; continue }
                Write-Host ''; Show-ReportList $files
                $n = Read-Choice 'Report number (Enter to cancel)'
                $idx = 0
                if ([int]::TryParse($n, [ref]$idx) -and $idx -ge 1 -and $idx -le $files.Count) { Show-ReportViewer $files[$idx - 1] }
            }
            '2' {
                $files = @(Get-ReportFiles)
                if ($files.Count -lt 2) { Write-Status warn 'You need at least two saved reports to compare.'; Wait-Enter; continue }
                Write-Host ''; Show-ReportList $files
                $a = Read-Choice 'OLDER report number'; $b = Read-Choice 'NEWER report number'
                $ia = 0; $ib = 0
                if ([int]::TryParse($a, [ref]$ia) -and [int]::TryParse($b, [ref]$ib) -and $ia -ge 1 -and $ib -ge 1 -and $ia -le $files.Count -and $ib -le $files.Count -and $ia -ne $ib) {
                    try { Compare-Reports $files[$ia - 1] $files[$ib - 1] } catch { Write-Status bad ('Could not compare: ' + $_.Exception.Message); Wait-Enter }
                } else { Write-Status warn 'Invalid selection.'; Start-Sleep -Milliseconds 900 }
            }
            '3' {
                if ($script:ModResults.Count -eq 0) { Write-Status warn 'There are no results in this session yet.'; Wait-Enter; continue }
                try { $b = Save-Report; Write-Status ok ('Saved: ' + $b + '.json / .txt') } catch { Write-Status bad ('Could not save: ' + $_.Exception.Message) }
                Wait-Enter
            }
            '4' {
                $script:Findings.Clear(); $script:Observations.Clear(); $script:Errors.Clear(); $script:ModResults.Clear()
                $script:NextId = 1; $script:LastScan = $null
                Write-Status ok 'Session results cleared.'; Start-Sleep -Milliseconds 900
            }
            '5' { return }
            default { Write-Status warn 'Please enter a number from 1 to 5.'; Start-Sleep -Milliseconds 900 }
        }
    }
}

# ---------------------------------------------------------------------------
# Allowlist management
# ---------------------------------------------------------------------------
function Show-AllowlistMenu {
    $page = 0; $size = 14
    while ($true) {
        if (-not (Assert-Permission 'Allowlist.Manage')) { return }
        Show-Header 'Allowlist Management'
        $entries = @($script:Cfg.Allow)
        $pages = [Math]::Max(1, [int][Math]::Ceiling($entries.Count / $size))
        if ($page -ge $pages) { $page = $pages - 1 }
        $slice = @($entries | Select-Object -Skip ($page * $size) -First $size)
        $rows = @(); $i = $page * $size
        foreach ($e in $slice) {
            $i++
            $hs = ''; if ($e.Hash) { $hs = $e.Hash.Substring(0, [Math]::Min(12, $e.Hash.Length)) + '..' }
            $rows += [pscustomobject]@{ N = [string]$i; Type = $e.Type; Value = $e.Value; Hash = $hs; Note = $e.Note }
        }
        Write-Seg "  Allowlisted entries: $($entries.Count)   (page $($page + 1)/$pages)" 'DarkGray'
        Write-Seg '  Allowlisted items are skipped by the scanners, so only add software you have verified.' 'DarkGray'
        Write-Host ''
        Write-Table $rows @(
            @{ Key = 'N'; Title = '#'; Width = 3 }, @{ Key = 'Type'; Title = 'Type'; Width = 7 }, @{ Key = 'Value'; Title = 'Value'; Width = 24 },
            @{ Key = 'Hash'; Title = 'SHA-256'; Width = 14 }, @{ Key = 'Note'; Title = 'Note'; Width = [Math]::Max(10, $script:W - 4 - 3 - 7 - 24 - 14 - 10) }
        )
        Write-Host ''
        Write-Seg '  [A] add   [R] remove   [N] next page   [P] previous page   [B] back' 'Cyan'
        $c = (Read-Choice 'Select').ToUpper()
        switch ($c) {
            'N' { if ($page -lt $pages - 1) { $page++ } }
            'P' { if ($page -gt 0) { $page-- } }
            'B' { return }
            '' { return }
            'R' {
                $n = Read-Choice 'Entry number to remove'
                $idx = 0
                if ([int]::TryParse($n, [ref]$idx) -and $idx -ge 1 -and $idx -le $entries.Count) {
                    $script:Cfg.Allow = @($entries | Where-Object { $_ -ne $entries[$idx - 1] })
                    [void](Export-Config)
                } else { Write-Status warn 'No such entry.'; Start-Sleep -Milliseconds 900 }
            }
            'A' {
                Write-Seg '  Types: 1 Signer (valid signature publisher)  2 Name (file name part)  3 Hash (SHA-256)  4 Path (folder prefix)  5 Client (main DLL by name, optional hash)' 'Gray'
                $t = Read-Choice 'Type (1-5)'
                $type = @{ '1' = 'Signer'; '2' = 'Name'; '3' = 'Hash'; '4' = 'Path'; '5' = 'Client' }[$t]
                if (-not $type) { Write-Status warn 'Invalid type.'; Start-Sleep -Milliseconds 900; continue }
                $val = ''; $hash = ''
                if ($type -eq 'Hash') {
                    $hash = (Read-Choice 'SHA-256 (64 hex characters)').ToLower()
                    if ($hash -notmatch '^[0-9a-f]{64}$') { Write-Status warn 'That is not a valid SHA-256.'; Start-Sleep -Milliseconds 1200; continue }
                    $val = $hash
                } else {
                    $val = Read-Choice 'Value'
                    if (-not $val) { continue }
                    if ($type -eq 'Client') {
                        $hash = (Read-Choice 'Official SHA-256 of this client DLL (Enter to skip)').ToLower()
                        if ($hash -and $hash -notmatch '^[0-9a-f]{64}$') { Write-Status warn 'Invalid SHA-256, entry not added.'; Start-Sleep -Milliseconds 1200; continue }
                    }
                }
                $note = Read-Choice 'Note (what is this software?)'
                $script:Cfg.Allow = @($script:Cfg.Allow) + [pscustomobject]@{ Type = $type; Value = $val; Hash = $hash; Note = $note }
                [void](Export-Config)
            }
            default { Write-Status warn 'Unknown option.'; Start-Sleep -Milliseconds 700 }
        }
    }
}

# ---------------------------------------------------------------------------
# Settings + indicator database
# ---------------------------------------------------------------------------
function Show-IndicatorMenu {
    while ($true) {
        if (-not (Assert-Permission 'Db.Manage')) { return }
        Show-Header 'Known indicator database'
        Write-Seg ("  Database version $($script:DbVersion). Indicators are leads for review, never a verdict on their own.") 'DarkGray'
        Write-Section 'Name indicators'
        $i = 0
        foreach ($t in @($script:Cfg.Tokens)) { $i++; Write-Seg ("  [{0}] {1,-14} {2}" -f $i, $t.Token, $t.Desc) 'Gray' }
        Write-Section 'Known-bad SHA-256 hashes'
        $j = 0
        if (@($script:Cfg.Hashes).Count -eq 0) { Write-Seg '  (none registered)' 'DarkGray' }
        foreach ($h in @($script:Cfg.Hashes)) { $j++; Write-Seg ("  [{0}] {1}  {2}" -f $j, $h.Sha256, $h.Label) 'Gray' }
        Write-Section 'String signatures (F = feature, U = utility, C = client)'
        $k = 0; $row = ''
        foreach ($sg in @($script:Cfg.Strings)) {
            $k++
            $row += ('[{0}] {1}({2})' -f $k, $sg.Text, $sg.Group.Substring(0, 1)).PadRight(26)
            if ($k % 3 -eq 0) { Write-Seg ('  ' + $row) 'Gray'; $row = '' }
        }
        if ($row) { Write-Seg ('  ' + $row) 'Gray' }
        Write-Host ''
        Write-Seg '  [1] add name   [2] remove name   [3] add hash   [4] remove hash   [5] add string   [6] remove string   [B] back' 'Cyan'
        $c = (Read-Choice 'Select').ToUpper()
        switch ($c) {
            '1' {
                $tok = (Read-Choice 'Name fragment (use something specific, e.g. a client name)').ToLower()
                if ($tok.Length -lt 4) { Write-Status warn 'Use at least 4 characters to avoid false positives.'; Start-Sleep -Milliseconds 1300; continue }
                $d = Read-Choice 'Description'
                $script:Cfg.Tokens = @($script:Cfg.Tokens) + [pscustomobject]@{ Token = $tok; Desc = $d }; [void](Export-Config)
            }
            '2' {
                $n = Read-Choice 'Number to remove'; $idx = 0; $all = @($script:Cfg.Tokens)
                if ([int]::TryParse($n, [ref]$idx) -and $idx -ge 1 -and $idx -le $all.Count) { $script:Cfg.Tokens = @($all | Where-Object { $_ -ne $all[$idx - 1] }); [void](Export-Config) }
            }
            '3' {
                $hash = (Read-Choice 'SHA-256 (64 hex characters)').ToLower()
                if ($hash -notmatch '^[0-9a-f]{64}$') { Write-Status warn 'That is not a valid SHA-256.'; Start-Sleep -Milliseconds 1200; continue }
                $lab = Read-Choice 'Label (what is this file?)'
                $script:Cfg.Hashes = @($script:Cfg.Hashes) + [pscustomobject]@{ Sha256 = $hash; Label = $lab }; [void](Export-Config)
            }
            '4' {
                $n = Read-Choice 'Number to remove'; $idx = 0; $all = @($script:Cfg.Hashes)
                if ([int]::TryParse($n, [ref]$idx) -and $idx -ge 1 -and $idx -le $all.Count) { $script:Cfg.Hashes = @($all | Where-Object { $_ -ne $all[$idx - 1] }); [void](Export-Config) }
            }
            '5' {
                $txt = (Read-Choice 'String (4-48 printable ASCII characters)')
                if ($txt.Length -lt 4 -or $txt.Length -gt 48 -or $txt -notmatch '^[\x20-\x7E]+$') { Write-Status warn 'Invalid string.'; Start-Sleep -Milliseconds 1200; continue }
                $g = (Read-Choice 'Group: F = feature (counted in clusters), U = utility, C = client name').ToUpper()
                $grp = @{ 'F' = 'Feature'; 'U' = 'Utility'; 'C' = 'Client' }[$g]
                if (-not $grp) { Write-Status warn 'Choose F, U or C.'; Start-Sleep -Milliseconds 1000; continue }
                $script:Cfg.Strings = @($script:Cfg.Strings) + [pscustomobject]@{ Text = $txt; Group = $grp; Note = 'Added by staff' }; [void](Export-Config)
            }
            '6' {
                $n = Read-Choice 'Number to remove'; $idx = 0; $all = @($script:Cfg.Strings)
                if ([int]::TryParse($n, [ref]$idx) -and $idx -ge 1 -and $idx -le $all.Count) { $script:Cfg.Strings = @($all | Where-Object { $_ -ne $all[$idx - 1] }); [void](Export-Config) }
            }
            'B' { return }
            '' { return }
        }
    }
}

function Show-SettingsMenu {
    while ($true) {
        if (-not (Assert-Permission 'Settings.Change')) { return }
        Show-Header 'Settings'
        $s = $script:Cfg.Settings
        $onoff = { param($v) if ($v) { 'On' } else { 'Off' } }
        $items = @(
            @('1', 'Report directory', [string](Get-ReportDir)),
            @('2', 'Recent file window (days)', [string]$s.RecentDays),
            @('3', 'File scan depth (folders)', [string]$s.FileDepth),
            @('4', 'ANSI colors', ([string]$s.Ansi + ' (auto/on/off)')),
            @('5', 'Unicode borders and icons', (& $onoff $s.Unicode)),
            @('6', 'Animations', (& $onoff $s.Animations)),
            @('7', 'Logging verbosity', [string]$s.LogLevel),
            @('8', 'Scan category: memory integrity', (& $onoff $s.ScanMemory)),
            @('9', 'Scan category: files (Lua, data folders, recent files)', (& $onoff $s.ScanFiles)),
            @('10', 'Scan category: execution traces (BAM/Prefetch/processes)', (& $onoff $s.ScanTraces)),
            @('11', 'Known indicator database', ([string]@($script:Cfg.Tokens).Count + ' names, ' + [string]@($script:Cfg.Hashes).Count + ' hashes')),
            @('12', 'String scan memory depth (Standard/Deep)', [string]$s.StringScope),
            @('13', 'Reset all settings to defaults', '')
        )
        foreach ($it in $items) {
            Write-Seg ('  [' + $it[0].PadLeft(2) + '] ') 'Cyan' -NoNewline
            Write-Seg ($it[1].PadRight(58)) 'White' -NoNewline
            Write-Seg (Format-PathCut $it[2] ([Math]::Max(10, $script:W - 70))) 'Gray'
        }
        Write-Seg '  [ B] Back' 'Cyan'
        Write-Host ''
        $c = (Read-Choice 'Select').ToUpper()
        switch ($c) {
            '1' {
                $v = Read-Choice 'New report directory'
                if ($v) {
                    try { if (-not (Test-Path -LiteralPath $v)) { New-Item -ItemType Directory -Path $v -Force | Out-Null }; $s.ReportDir = $v; [void](Export-Config) }
                    catch { Write-Status bad ('Cannot use that folder: ' + $_.Exception.Message); Start-Sleep -Milliseconds 1500 }
                }
            }
            '2' { $n = 0; if ([int]::TryParse((Read-Choice 'Days (1-90)'), [ref]$n) -and $n -ge 1 -and $n -le 90) { $s.RecentDays = $n; [void](Export-Config) } else { Write-Status warn 'Enter a number from 1 to 90.'; Start-Sleep -Milliseconds 1000 } }
            '3' { $n = 0; if ([int]::TryParse((Read-Choice 'Depth (1-6)'), [ref]$n) -and $n -ge 1 -and $n -le 6) { $s.FileDepth = $n; [void](Export-Config) } else { Write-Status warn 'Enter a number from 1 to 6.'; Start-Sleep -Milliseconds 1000 } }
            '4' {
                $v = (Read-Choice 'ANSI mode (auto/on/off)').ToLower()
                if (@('auto', 'on', 'off') -contains $v) { $s.Ansi = $v; [void](Export-Config); Initialize-Console } else { Write-Status warn 'Choose auto, on or off.'; Start-Sleep -Milliseconds 1000 }
            }
            '5' { $s.Unicode = -not $s.Unicode; [void](Export-Config); Set-Glyphs }
            '6' { $s.Animations = -not $s.Animations; [void](Export-Config) }
            '7' { if ($s.LogLevel -eq 'Normal') { $s.LogLevel = 'Verbose' } else { $s.LogLevel = 'Normal' }; [void](Export-Config) }
            '8' { $s.ScanMemory = -not $s.ScanMemory; [void](Export-Config) }
            '9' { $s.ScanFiles = -not $s.ScanFiles; [void](Export-Config) }
            '10' { $s.ScanTraces = -not $s.ScanTraces; [void](Export-Config) }
            '11' { Show-IndicatorMenu }
            '12' { if ($s.StringScope -eq 'Standard') { $s.StringScope = 'Deep' } else { $s.StringScope = 'Standard' }; [void](Export-Config) }
            '13' {
                $ok = Read-Choice 'Reset settings, allowlist and indicator database to defaults? (Y/N)'
                if ($ok -match '^[Yy]') { $script:Cfg = New-DefaultConfig; [void](Export-Config); Initialize-Console }
            }
            'B' { return }
            '' { return }
            default { Write-Status warn 'Unknown option.'; Start-Sleep -Milliseconds 700 }
        }
    }
}

# ---------------------------------------------------------------------------
# Main menu / startup
# ---------------------------------------------------------------------------
function Show-Dashboard {
    $procs = @(Get-BedrockProc)
    $c = Get-Counts
    $running = 'Not running'; $rc = 'Red'
    if ($procs.Count -gt 0) { $running = 'Running (PID ' + (($procs | ForEach-Object { $_.Id }) -join ', ') + ')'; $rc = 'Green' }
    $ver = ''
    if ($procs.Count -gt 0) { $ver = Get-McVersion }
    if (-not $ver) { $ver = 'unavailable' }
    $adm = 'No (some checks limited)'; $ac = 'Yellow'
    if (Test-IsAdmin) { $adm = 'Yes'; $ac = 'Green' }
    $last = 'never'; if ($script:LastScan) { $last = $script:LastScan.ToString('yyyy-MM-dd HH:mm:ss') }
    $hc = 'Gray'; if ($c.High -gt 0) { $hc = 'Red' } elseif ($c.Suspicious -gt 0) { $hc = 'Yellow' }
    Write-Rule 'top'
    Write-Row @( @('Minecraft Bedrock   ', 'DarkGray'), @($running, $rc))
    Write-Row @( @('Windows user        ', 'DarkGray'), @($env:USERNAME, 'White'), @('   Administrator: ', 'DarkGray'), @($adm, $ac))
    Write-Row @( @('Access level        ', 'DarkGray'), @($script:Auth.Role, 'Green'), @('   Signed in as: ', 'DarkGray'), @($script:Auth.Name, 'White'))
    Write-Row @( @('Minecraft version   ', 'DarkGray'), @($ver, 'White'))
    Write-Row @( @('Scan status         ', 'DarkGray'), @('Idle', 'Green'), @('   Last scan: ', 'DarkGray'), @($last, 'White'))
    Write-Row @( @('Inspected           ', 'DarkGray'), @("$($script:SeenFiles.Count) files, $($script:SeenModules.Count) modules", 'White'))
    Write-Row @( @('Findings            ', 'DarkGray'), @("$($c.High) high confidence, $($c.Suspicious) suspicious", $hc))
    Write-Row @( @('Scanner / database  ', 'DarkGray'), @("v$($script:Version) / $($script:DbVersion)", 'White'), @("   Publisher: $($script:Publisher)", 'DarkGray'))
    Write-Rule 'bot'
}

function Show-MainMenu {
    Show-Header -Full
    Show-Dashboard
    Write-Host ''
    Write-Seg '  OWNER PANEL' 'White'
    Write-Host ''
    $items = @(
        @(1, 'Evidence Reports', 'View, compare and save reports'),
        @(2, 'Allowlist Management', 'Legitimate software that should not be flagged'),
        @(3, 'Settings', 'Scan options, report folder, appearance, indicators'),
        @(4, 'Owner Console', 'Staff keys, audit log, signed policy, release helper, recovery'),
        @(5, 'Back', 'Return to the main menu')
    )
    foreach ($it in $items) {
        Write-Seg ('  [' + ([string]$it[0]).PadLeft(2) + '] ') 'Cyan' -NoNewline
        Write-Seg ($it[1].PadRight(30)) 'White' -NoNewline
        Write-Seg (Format-Cut $it[2] ($script:W - 42)) 'DarkGray'
    }
    Write-Host ''
}

function Start-AdvancedMenu {
    while ($true) {
        if (-not (Assert-Permission 'Advanced.Open')) { return }
        Show-MainMenu
        $choice = Read-Choice 'Select an option (1-5)'
        $num = 0
        if (-not [int]::TryParse($choice, [ref]$num) -or $num -lt 1 -or $num -gt 5) {
            Write-Status warn 'Please enter a number from 1 to 5.'
            Start-Sleep -Milliseconds 1000
            continue
        }
        try {
            switch ($num) {
                1 { Show-ReportsMenu }
                2 { Show-AllowlistMenu }
                3 { Show-SettingsMenu }
                4 { Show-OwnerConsole }
                5 { return }
            }
        } catch {
            Write-Status bad ('Unexpected error: ' + $_.Exception.Message)
            Write-Log 'ERROR' ('Menu action failed: ' + $_.Exception.Message)
            $script:Busy = $false
            Wait-Enter
        }
    }
}

function Show-SimpleMenu {
    Show-Header -Full
    if (@(Get-BedrockProc).Count -gt 0) { Write-Status ok 'Minecraft Bedrock is running.' }
    else { Write-Status warn 'Minecraft Bedrock is not running. Open it and join a world for the best results.' }
    Write-Seg ('  Signed in: ' + $script:Auth.Name + '  (' + $script:Auth.Role + ')') 'DarkGray'
    if (-not $script:NativeOk) { Write-Status warn 'Memory checks are unavailable on this PC. Everything else still works.' }
    Write-Host ''
    Write-Seg '  MAIN MENU' 'White'
    Write-Host ''
    $ownerLine = 'Owner only.'
    if ($script:Auth.Role -eq 'OWNER') { $ownerLine = 'Reports, allowlist, settings and owner tools.' }
    $items = @(
        @(1, 'Full System Scan', 'Run every module and save an evidence report'),
        @(2, 'DLL Scanner', 'Inspect DLLs loaded in Minecraft and its data folders'),
        @(3, 'Lua Scanner', 'Find and inspect Lua scripts'),
        @(4, 'Injection Investigation', 'Investigate injector traces, BAM, Prefetch, and running processes'),
        @(5, 'Minecraft Process Inspector', 'Inspect Minecraft processes and their loaded modules'),
        @(6, 'Memory Integrity Scanner', 'Detect manually mapped code and suspicious modifications in game memory'),
        @(7, 'Recent File Activity', 'Find recently created or modified DLLs, Lua scripts, executables, and archives'),
        @(8, 'Digital Signature Scanner', 'Check signature information for relevant non-system modules'),
        @(9, 'Hash Scanner', 'Compare SHA-256 hashes against the indicator database'),
        @(10, 'String Scanner', 'Find cheat strings in modules, memory and scripts, even when disguised'),
        @(11, 'Click Pattern Test', '15 second test of how the player clicks'),
        @(12, 'Execution History', 'Programs that ran before, even if deleted'),
        @(13, 'Auto Clicker Scanner', 'Known and unknown auto clickers, macros and scripts'),
        @(14, 'Quick Scan', 'DLL, signature, hash and Lua checks. About 1 minute'),
        @(15, 'Last Reports', 'Reports from recent scans'),
        @(16, 'Owner Panel', $ownerLine),
        @(17, 'Exit', '')
    )
    foreach ($it in $items) {
        Write-Seg ('  [' + ([string]$it[0]).PadLeft(2) + '] ') 'Cyan' -NoNewline
        Write-Seg ($it[1].PadRight(30)) 'White' -NoNewline
        Write-Seg (Format-Cut $it[2] ($script:W - 42)) 'DarkGray'
    }
    Write-Host ''
}

function Start-BedrockSS {
    $script:Cfg = New-DefaultConfig
    Initialize-Console
    $acc = @(Initialize-Access)
    if ($acc[$acc.Count - 1] -ne 'ok') { Wait-Enter 'Press Enter to close'; exit 2 }
    Import-Config
    Initialize-Native
    Initialize-Console
    try { $Host.UI.RawUI.WindowTitle = 'BEDROCK SS - by ' + $script:Publisher } catch { }
    if (-not $script:NativeOk) { Write-Log 'WARN' 'Native helper unavailable: memory and string-in-memory checks will be skipped.' }

    while ($true) {
        Show-SimpleMenu
        $choice = Read-Choice 'Select an option (1-17)'
        $num = 0
        if (-not [int]::TryParse($choice, [ref]$num) -or $num -lt 1 -or $num -gt 17) {
            Write-Status warn 'Please enter a number from 1 to 17.'
            Start-Sleep -Milliseconds 1000
            continue
        }
        try {
            switch ($num) {
                1  { Invoke-ScanAction 'Full System Scan' { Invoke-AutoBody } }
                2  { Invoke-ScanAction 'DLL Scanner' { Invoke-DllScan } }
                3  { Invoke-ScanAction 'Lua Scanner' { Invoke-LuaScan } }
                4  { Invoke-ScanAction 'Injection Investigation' { Invoke-InjectionStep; Invoke-HistoryScan; Invoke-ClickerScan; Invoke-Correlation } }
                5  { Show-ProcessInspector }
                6  { Invoke-ScanAction 'Memory Integrity Scanner' { Invoke-MemoryScan; Invoke-MemoryElevationIfNeeded } }
                7  { Invoke-ScanAction 'Recent File Activity' { Invoke-RecentFileScan } }
                8  { Invoke-ScanAction 'Digital Signature Scanner' { Invoke-SignatureScan } }
                9  { Invoke-ScanAction 'Hash Scanner' { Invoke-HashScan } }
                10 { Invoke-ScanAction 'String Scanner' { Invoke-StringScan; Invoke-MemoryElevationIfNeeded } }
                11 { Invoke-ScanAction 'Click Pattern Test' { Invoke-ClickTest } }
                12 { Invoke-ScanAction 'Execution History' { Invoke-InjectionStep; Invoke-HistoryScan; Invoke-Correlation } }
                13 { Invoke-ScanAction 'Auto Clicker Scanner' { Invoke-ClickerScan } }
                14 { Invoke-ScanAction 'Quick Scan' { Invoke-DllScan; Invoke-SignatureScan; Invoke-HashScan; Invoke-LuaScan } }
                15 { Show-LastReports }
                16 { Start-AdvancedMenu }
                17 {
                    Show-Header 'Goodbye'
                    Write-Status ok ('Closing BEDROCK SS. Reports are in: ' + (Get-ReportDir))
                    Write-Host ''
                    return
                }
            }
        } catch {
            Write-Status bad ('Something went wrong: ' + $_.Exception.Message)
            Write-Log 'ERROR' ('Menu action failed: ' + $_.Exception.Message)
            $script:Busy = $false
            Wait-Enter
        }
    }
}

# ==== ENTRY POINT ====
if ($OwnerSetup) { Invoke-OwnerSetup }
elseif ($OwnerRestore) { Invoke-OwnerRestore }
elseif ($Task) { Start-TaskChild }
elseif ($Auto) { Start-AutoRun }
else { Start-BedrockSS }
