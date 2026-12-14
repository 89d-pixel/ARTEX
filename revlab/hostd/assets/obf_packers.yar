rule RevLab_Packer_UPX {
    meta:
        category = "packer"
        family = "UPX"
        description = "UPX packed ELF/PE/Mach-O markers"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx_magic = "UPX!" ascii
    condition:
        $upx_magic or ($upx0 and $upx1)
}

rule RevLab_Protector_VMProtect {
    meta:
        category = "vm_protector"
        family = "VMProtect"
        description = "VMProtect section or runtime strings"
    strings:
        $s1 = ".vmp0" ascii nocase
        $s2 = ".vmp1" ascii nocase
        $s3 = ".vmp2" ascii nocase
        $s4 = "VMProtect" ascii
    condition:
        any of them
}

rule RevLab_Protector_Themida {
    meta:
        category = "vm_protector"
        family = "Themida"
        description = "Themida / WinLicense section markers"
    strings:
        $s1 = ".themida" ascii nocase
        $s2 = ".winlice" ascii nocase
        $s3 = "Oreans Technologies" ascii
    condition:
        any of them
}

rule RevLab_Obfuscator_OLLVM {
    meta:
        category = "obfuscator"
        family = "OLLVM"
        description = "OLLVM section/symbol/metadata indicators"
    strings:
        $s1 = ".ollvm" ascii nocase
        $s2 = "obfuscator-llvm" ascii nocase
        $s3 = "ollvm" ascii nocase
        $s4 = "hikari" ascii nocase
    condition:
        any of them
}

rule RevLab_Android_Packers {
    meta:
        category = "android_packer"
        family = "AndroidShell"
        description = "Common Android native shell/packer libraries"
    strings:
        $jiagu = "libjiagu" ascii nocase
        $legu = "libshella" ascii nocase
        $bangcle = "libsecmain" ascii nocase
        $secexe = "libsecexe" ascii nocase
        $ali = "libmobisec" ascii nocase
        $sg = "libsgmain" ascii nocase
        $baidu = "libbaiduprotect" ascii nocase
        $pairip = "libpairipcore" ascii nocase
    condition:
        any of them
}

rule RevLab_Crypto_Constants {
    meta:
        category = "crypto"
        family = "StandardCrypto"
        description = "AES / SM4 S-Box or SHA-256 constants"
    strings:
        $aes_sbox = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 }
        $sm4_sbox = { D6 90 E9 FE CC E1 3D B7 16 B6 14 C2 28 FB 2C 05 }
        $sha256_k_le = { 98 2F 8A 42 91 44 37 71 CF FB C0 B5 A5 DB B5 E9 }
        $chacha_sigma = "expand 32-byte k" ascii
    condition:
        any of them
}

rule RevLab_AntiDebug_Indicators {
    meta:
        category = "antidebug"
        family = "AntiDebug"
        description = "Common native anti-debugging and Frida detection strings"
    strings:
        $tracer = "TracerPid" ascii
        $maps = "/proc/self/maps" ascii
        $frida1 = "frida-agent" ascii
        $frida2 = "LIBFRIDA" ascii
        $gum = "gum-js-loop" ascii
    condition:
        2 of them
}
