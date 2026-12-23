/*
   SilverFox / ValleyRAT loader chain YARA rules (v0.1, 2026-12-22)

   Family: SilverFox / ValleyRAT (Chinese-language loaders, "白加黑" sideload chain)
   Scope:  host loader exe, side-loaded XPSPLOG.dll, image.dll, final RAT (Edge),
           persistence artifacts, BYOVD driver loader, drop marker, OSS slots.
   Notes:  These rules are for hunting / triage. They are not a substitute for
           behavioural detections; several strings are generic and may match
           partially unpacked or in-memory copies rather than pristine files.
   License: Apache-2.0
   Reference: https://github.com/lingxueji587-bot/silverfox
*/

rule SilverFox_Loader_HostExe
{
    meta:
        description = "Host loader exe (PhilipsSpeechDriverConfiguration) referencing XPSPLOG.dll and its PDB"
        family = "SilverFox/ValleyRAT"
        stage = "host exe (dpr8q2.exe / PhilipsSpeechDriverConfiguration)"
        author = "SilverFox analysis project"
        date = "2026-12-17"
        license = "Apache-2.0"
        reference = "https://github.com/lingxueji587-bot/silverfox"
    strings:
        $pdb = "PhilipsSpeechDriverConfiguration.pdb" ascii
        $dll = "XPSPLOG.dll" ascii
        $ver = "Philips Speech Driver Client Configuration" wide ascii
    condition:
        uint16(0) == 0x5A4D and $pdb and $dll and $ver
}

rule SilverFox_Loader_XPSPLOG_Exports
{
    meta:
        description = "Side-loaded XPSPLOG.dll exporting XPSPLOG_1..8 (loader ordinals 8,4,7,6,3,2)"
        family = "SilverFox/ValleyRAT"
        stage = "XPSPLOG.dll (side-loaded)"
        author = "SilverFox analysis project"
        date = "2026-12-17"
        license = "Apache-2.0"
        reference = "https://github.com/lingxueji587-bot/silverfox"
    strings:
        $e1 = "XPSPLOG_1" ascii
        $e2 = "XPSPLOG_2" ascii
        $e8 = "XPSPLOG_8" ascii
    condition:
        uint16(0) == 0x5A4D and $e1 and $e2 and $e8
}

rule SilverFox_Loader_ImageDll
{
    meta:
        description = "image.dll (decoded from image.png tail) exporting PhilipsCoInitialize"
        family = "SilverFox/ValleyRAT"
        stage = "image.dll (PhilipsCoInitialize)"
        author = "SilverFox analysis project"
        date = "2026-12-17"
        license = "Apache-2.0"
        reference = "https://github.com/lingxueji587-bot/silverfox"
    strings:
        $exp = "PhilipsCoInitialize" ascii
        $dll = "image.dll" ascii
    condition:
        uint16(0) == 0x5A4D and $exp and $dll
}

rule SilverFox_FinalRAT_Edge
{
    meta:
        description = "Final RAT Edge (rundll32.dat export), C2 8.218.106.149 and clean-up strings"
        family = "SilverFox/ValleyRAT"
        stage = "rundll32.dat!Edge (final RAT)"
        author = "SilverFox analysis project"
        date = "2026-12-17"
        license = "Apache-2.0"
        reference = "https://github.com/lingxueji587-bot/silverfox"
    strings:
        $ip = "8.218.106.149" ascii
        $dl = "http://%s/%d.dll" ascii
        $ip2 = "http://%s/ip.txt" ascii
        $tk = "taskkill /im rundll32.exe /f" ascii
        $cl = "InetCpl.cpl,ClearMyTracksByProcess 255" ascii
        $sc = "scvhost.exe" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of ($ip, $dl, $tk, $cl) and ($sc or $ip2 or $dl)
}

rule SilverFox_Persistence_Task1
{
    meta:
        description = "image.dll schtasks Task1 string: SYSTEM task adds a Windows Defender exclusion path"
        family = "SilverFox/ValleyRAT"
        stage = "image.dll schtasks Task1"
        author = "SilverFox analysis project"
        date = "2026-12-17"
        license = "Apache-2.0"
        reference = "https://github.com/lingxueji587-bot/silverfox"
    strings:
        $a = "SCHTASKS /Create /F /TN \"Task1\"" ascii
        $b = "Exclusions\\Paths" ascii
    condition:
        $a and $b
}

rule SilverFox_Persistence_EdgeTask
{
    meta:
        description = "image.dll MicrosoftEdgeUpdateTask* scheduled-task persistence (ITaskService COM)"
        family = "SilverFox/ValleyRAT"
        stage = "image.dll 0x1B91F70 MicrosoftEdgeUpdateTask"
        author = "SilverFox analysis project"
        date = "2026-12-17"
        license = "Apache-2.0"
        reference = "https://github.com/lingxueji587-bot/silverfox"
    strings:
        $a = "MicrosoftEdgeUpdateTask" ascii wide
        $b = "abcdefghijklmnopqrstuvwxyz0123456789" ascii
        $c = "Trigger1" ascii wide
        $d = "PT0S" ascii wide
    condition:
        $a and $b and 2 of ($c, $d)
}

rule SilverFox_Driver_TCLService
{
    meta:
        description = "image.dll service/driver strings: TCLService and ranchserv.jpg (BYOVD TrueSight.sys)"
        family = "SilverFox/ValleyRAT"
        stage = "image.dll TCLService / TrueSight"
        author = "SilverFox analysis project"
        date = "2026-12-17"
        license = "Apache-2.0"
        reference = "https://github.com/lingxueji587-bot/silverfox"
    strings:
        $a = "TCLService" ascii wide
        $b = "C:\\Windows\\Temp\\ranchserv.jpg" ascii
        $d = "\\\\.\\TrueSight" ascii wide
    condition:
        $a and ($b or $d)
}

rule SilverFox_DropMarker
{
    meta:
        description = "Host exe tail RC4 payload marker (stage-2 loader)"
        family = "SilverFox/ValleyRAT"
        stage = "XPSPLOG host tail RC4 marker"
        author = "SilverFox analysis project"
        date = "2026-12-17"
        license = "Apache-2.0"
        reference = "https://github.com/lingxueji587-bot/silverfox"
    strings:
        $m = { 2D C4 BA CE 4F 6A FC EB }
    condition:
        $m
}

rule SilverFox_Shellcode_JDBC
{
    meta:
        description = "drops.jpg tail x64 shellcode strings"
        family = "SilverFox/ValleyRAT"
        stage = "drops.jpg tail x64 shellcode"
        author = "SilverFox analysis project"
        date = "2026-12-17"
        license = "Apache-2.0"
        reference = "https://github.com/lingxueji587-bot/silverfox"
    strings:
        $a = "SOFTWARE\\JDBCC" ascii
        $b = "Gifxird Wzcvj" ascii
        $c = "GetData" ascii
    condition:
        2 of them
}

rule SilverFox_OssSlots
{
    meta:
        description = "OSS bucket hostnames used as SilverFox config payload slots"
        family = "SilverFox/ValleyRAT"
        stage = "OSS config slot hostnames"
        author = "SilverFox analysis project"
        date = "2026-12-17"
        license = "Apache-2.0"
        reference = "https://github.com/lingxueji587-bot/silverfox"
    strings:
        $a = "2027mz.oss-cn-hangzhou.aliyuncs.com" ascii
        $b = "xi12gd.oss-cn-beijing.aliyuncs.com" ascii
        $c = "ss-cn-hangzhou.aliyuncs.com" ascii
        $d = "Music\\destopbak." ascii
    condition:
        any of them
}

rule SilverFox_Mutex
{
    meta:
        description = "SilverFox mutex names (single instance / elevation)"
        family = "SilverFox/ValleyRAT"
        stage = "mutex"
        author = "SilverFox analysis project"
        date = "2026-12-17"
        license = "Apache-2.0"
        reference = "https://github.com/lingxueji587-bot/silverfox"
    strings:
        $a = "Global\\MyApp_ElevatedMutex" ascii wide
        $b = "Global\\MyApp_ElevatedReady" ascii wide
    condition:
        any of them
}

rule SilverFox_ImageDll_PathCandidates
{
    meta:
        description = "image.dll rdata strings: TrueSight device / ranchserv.jpg / TCLService"
        family = "SilverFox/ValleyRAT"
        stage = "image.dll rdata strings"
        note = "Broad strings - use as hunting rule, not for blocking"
        author = "SilverFox analysis project"
        date = "2026-12-17"
        license = "Apache-2.0"
        reference = "https://github.com/lingxueji587-bot/silverfox"
    strings:
        $a = "\\\\.\\TrueSight" wide
        $b = "C:\\Windows\\Temp\\ranchserv.jpg" ascii
        $c = "TCLService" wide
    condition:
        $a or $b or $c
}
