import "pe" 
import "math" 

rule Qilin_Affiliate_MPRESS_Loader_Chain { 
    meta: 
        author = "C" 
        description = "Detects MPRESS-packed Windows PE loaders (FRAGTOR/BLIHAN/ZUSY/MSPOSER) linked to Qilin campaign staging" 
        date = "2026-12-29" 
        mitre_attck = "T1027.002, T1553.002, T1055" 
        reference_hashes = "308e0730ba78e5a865c09a3dba7c89c0322726023d896b92053dc045a9dc7834, a5de30d8efc590efda18feb7e0ee5116cdd77c07714f6b9dea6ef3e97c2af831, abc5921a6fe5e4951dd139edb90c8be057f880b35823fdd6260742ea8bd1a67f"
        severity = "high" 

    strings: 
        $mpress_stub_1 = "MPRESS1" ascii
        $mpress_stub_2 = "MPRESS2" ascii
        $api_valloc    = "VirtualAlloc" ascii
        $api_gproc     = "GetProcAddress" ascii 

    condition: 
        uint16(0) == 0x5A4D and 
        uint32(uint32(0x3C)) == 0x00004550 and 
        ( 
            any of ($mpress_stub_*) or 
            for any i in (0 .. pe.number_of_sections - 1) : ( 
                pe.sections[i].name startswith ".MPRESS" 
            ) 
        ) and 
        all of ($api_*) and 
        // High entropy on packed code/data section (> 7.0) 
        for any i in (0 .. pe.number_of_sections - 1) : ( 
            pe.sections[i].raw_data_size > 0 and
            math.entropy(pe.sections[i].raw_data_offset, pe.sections[i].raw_data_size) >= 7.0
        ) and 
        // Checks presence of data Authenticode signature directory (T1553.002) 
        pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_SECURITY].size > 0 
} 
