rule Android_Root_Detection_Indicators {
    meta:
        description = "Detects common Android root detection binary paths, packages, and build tag checks"
        author = "Starcy"
        severity = "info"
        category = "anti_analysis"
        masvs = "MASVS-RESILIENCE-1"

    strings:
        $su_bin_1 = "/system/bin/su" ascii wide
        $su_bin_2 = "/system/xbin/su" ascii wide
        $su_bin_3 = "/sbin/su" ascii wide
        $su_bin_4 = "/system/app/Superuser.apk" ascii wide
        $su_pkg_1 = "com.noshufou.android.su" ascii wide
        $su_pkg_2 = "com.topjohnwu.magisk" ascii wide
        $su_pkg_3 = "eu.chainfire.supersu" ascii wide
        $busybox  = "/system/xbin/busybox" ascii wide
        $prop_tag = "ro.build.tags" ascii wide
        $test_key = "test-keys" ascii wide

    condition:
        2 of ($su_*) or ($busybox and $prop_tag) or ($prop_tag and $test_key and 1 of ($su_*))
}

rule Android_Frida_AntiTamper_Detection {
    meta:
        description = "Detects Frida instrumentation and common anti-tamper/anti-debugging indicators"
        author = "Starcy"
        severity = "info"
        category = "anti_analysis"
        masvs = "MASVS-RESILIENCE-2"

    strings:
        $frida_1 = "frida-server" ascii wide nocase
        $frida_2 = "frida-agent" ascii wide nocase
        $frida_3 = "frida-gadget" ascii wide nocase
        $frida_4 = "LIBFRIDA" ascii wide
        $frida_5 = "re.frida.server" ascii wide
        $frida_6 = "gum-js-loop" ascii wide
        $dbg_1   = "/proc/self/maps" ascii wide
        $dbg_2   = "TracerPid" ascii wide
        $dbg_3   = "ptrace" ascii wide

    condition:
        1 of ($frida_*) or 2 of ($dbg_*)
}

rule Android_Packer_Markers {
    meta:
        description = "Detects common Android commercial packer/protector markers (Jiagu, Bangcle, DexProtector, Ijiami)"
        author = "Starcy"
        severity = "medium"
        category = "packer"
        masvs = "MASVS-RESILIENCE-3"

    strings:
        $jiagu_1 = "libjiagu.so" ascii wide nocase
        $jiagu_2 = "com.qihoo.util.StubApplication" ascii wide
        $jiagu_3 = "libjiagu_x86.so" ascii wide nocase
        $bangcle_1 = "libsecexe.so" ascii wide nocase
        $bangcle_2 = "libsecmain.so" ascii wide nocase
        $bangcle_3 = "com.secneo.apkwrapper" ascii wide
        $dexprot_1 = "libdexprotector.so" ascii wide nocase
        $dexprot_2 = "DexProtector" ascii wide
        $ijiami_1 = "libexec.so" ascii wide nocase
        $ijiami_2 = "libexecmain.so" ascii wide nocase
        $ijiami_3 = "s.h.e.l.l" ascii wide

    condition:
        any of ($jiagu_*, $bangcle_*, $dexprot_*) or all of ($ijiami_1, $ijiami_2) or $ijiami_3
}

rule Hardcoded_PEM_Private_Key : secret {
    meta:
        description = "Detects hardcoded PEM-encoded private key headers"
        author = "Starcy"
        severity = "high"
        category = "secret"
        masvs = "MASVS-STORAGE-1"

    strings:
        $pk_pkcs8     = "-----BEGIN PRIVATE KEY-----" ascii wide
        $pk_rsa       = "-----BEGIN RSA PRIVATE KEY-----" ascii wide
        $pk_ec        = "-----BEGIN EC PRIVATE KEY-----" ascii wide
        $pk_dsa       = "-----BEGIN DSA PRIVATE KEY-----" ascii wide
        $pk_openssh   = "-----BEGIN OPENSSH PRIVATE KEY-----" ascii wide
        $pk_encrypted = "-----BEGIN ENCRYPTED PRIVATE KEY-----" ascii wide

    condition:
        any of them
}

rule Android_Suspicious_Dynamic_Loading_Exec {
    meta:
        description = "Detects suspicious dynamic code loading and shell/command execution APIs in Android binaries or DEX"
        author = "Starcy"
        severity = "medium"
        category = "dynamic_loading"
        masvs = "MASVS-CODE-4"

    strings:
        $dex_loader_1 = "dalvik/system/DexClassLoader" ascii wide
        $dex_loader_2 = "dalvik/system/InMemoryDexClassLoader" ascii wide
        $dex_loader_3 = "dalvik/system/PathClassLoader" ascii wide
        $exec_1       = "Ljava/lang/Runtime;->exec" ascii wide
        $exec_2       = "Runtime.getRuntime().exec" ascii wide
        $exec_3       = "Ljava/lang/ProcessBuilder;" ascii wide
        $load_dex     = "loadDex" ascii wide
        $sys_load     = "System.load(" ascii wide

    condition:
        (1 of ($dex_loader_*) and 1 of ($exec_*, $load_dex, $sys_load)) or 2 of ($exec_*)
}
