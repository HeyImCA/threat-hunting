rule Qilin_Embargo_WMI_ReverseAdapter_Masquerade {
    meta:
        author = "C"
        description = "Detects QILINLOADER / Embargo Windows PE Samples using WMI Reverse Adapter mutexes, shared memory objects, and WmiApRes.dll masquerading"
        date = "2026-12-31"
        mitre_attck = "T1036, T1574.002, T1569.002, T1055"
        reference_hash = "c302f0fa525814bbb61bf19d170b8a6dde9a11c871febff96c4a77d1403c5bba"
        yarahub_reference_md5 = "0ff8fdf2eaecbe26cefe4a0223cba15c"
        yarahub_uuid = "7d93c41a-8f20-4c95-b1e7-54a28d90f36b"
        yarahub_license = "CC0 1.0"
        yarahub_rule_matching_tlp = "TLP:WHITE"
        yarahub_rule_sharing_tlp = "TLP:WHITE"
        severity = "critical"

    strings:
        $wmi_mtx1 = "Global\\WMI_RevAdap_Set" ascii wide
        $wmi_mem1 = "Global\\WmiReverseAdapterMemory" ascii wide
        $wmi_adap = "Global\\ADAP_WMI_ENTRY" ascii wide
        $masq_dll = "WmiApRes.dll" ascii wide nocase
        $api_lib  = "LoadLibrary" ascii
        $api_svc  = "OpenSCManager" ascii

    condition:
        uint16(0) == 0x5A4D and
        uint32(uint32(0x3C)) == 0x00004550 and
        (
            2 of ($wmi_*) or
            (1 of ($wmi_*) and $masq_dll and 1 of ($api_*))
        )
}
