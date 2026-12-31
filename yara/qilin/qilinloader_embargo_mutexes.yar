import "pe"

rule Qilin_Embargo_QilinLoader_Mutexes {
    meta:
        author = "C"
        description = "Detects QILINLOADER / Embargo Windows PE samples via RefreshRA and ADAP_WMI mutexes and execution APIs"
        date = "2026-12-30"
        mitre_attck = "T1574.002, T1569.002, T1055, T1562.001"
        reference_hash = "6316417fcd979c39a4da672ba3521f62081ff4dfebb868ef65a1f2dff9a738ea"
        yarahub_reference_md5 = "0d68a310f4265821900249bec89364c2"
        yarahub_uuid = "e4b82d19-7c35-4a62-8f10-39d4b6e1c82a"
        yarahub_license = "CC0 1.0"
        yarahub_rule_matching_tlp = "TLP:WHITE"
        yarahub_rule_sharing_tlp = "TLP:WHITE"
        severity = "critical"

    strings:
        $mtx_adap   = "Global\\ADAP_WMI_ENTRY" ascii wide
        $mtx_ref1   = "Global\\RefreshRA_Mutex" ascii wide
        $mtx_ref2   = "Global\\RefreshRA_Mutex_Flag" ascii wide
        $mtx_ref3   = "Global\\RefreshRA_Mutex_Lib" ascii wide
        $api_lib    = "LoadLibrary" ascii
        $api_svc    = "OpenSCManager" ascii
        $api_wmi    = "IWbemLocator" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        uint32(uint32(0x3C)) == 0x00004550 and
        (
            2 of ($mtx_*) or
            (1 of ($mtx_*) and 2 of ($api_*))
        )
}
