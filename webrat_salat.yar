rule WebRAT_Salat_Rust_unpacked
{
    meta:
        description = "WebRAT / Salat Stealer (Rust), unpacked PE"
        date = "2026-12-13"
        sha256_packed = "2d6db6f22910e43b8395e074eae30c87368b0ed1250b5f6c7a396191e734d97a"
    strings:
        $ua    = "User-Agent: salat/2.0" ascii
        $mutex = "Global\\WEBR_" ascii wide
        $s1    = "src/makelog/invdump/" ascii
        $s2    = "connect p2_server" ascii
        $s3    = "[appb] stage2" ascii
    condition:
        uint16(0) == 0x5A4D and ($ua or $mutex) and 2 of ($s*)
}
