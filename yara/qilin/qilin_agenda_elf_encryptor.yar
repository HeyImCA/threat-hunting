rule Qilin_Agenda_ELF_Encryptor {
    meta:
        author = "C"
        description = "Detects Qilin/Agenda ELF ransomware binaries targeting Linux and VMware ESXi"
        date = "2026-12-29"
        mitre_attck = "T1486, T1489, T1518.001"
        reference_hash = "15249d8fcd6c59755622790123259c8a06a0a10d8ce4de66e394609cef2abb2b"
        yarahub_reference_md5 = "37aeb403ec4979626e2ec85380296439"
        yarahub_uuid = "a7f4c912-3e81-4b29-9d04-81c5e2f70a1b"
        yarahub_license = "CC0 1.0"
        yarahub_rule_matching_tlp = "TLP:WHITE"
        yarahub_rule_sharing_tlp = "TLP:WHITE"
        severity = "critical"

    strings:
        $cfg_start  = "--- Configuration start ---" ascii
        $job_queue  = "Cannot queue job %08x: queue is full" ascii
        $esxi_kill  = "esxcli vm process kill -t force -w" ascii
        $enc_prompt = "Are you sure to start encryption" ascii
        $rename_err = "Failed to rename encrypted file to" ascii
        $pub_key    = "-----BEGIN PUBLIC KEY-----" ascii

    condition:
        // ELF Magic Bytes (\x7fELF)
        uint32(0) == 0x464C457F and
        $pub_key and
        3 of ($cfg_start, $job_queue, $esxi_kill, $enc_prompt, $rename_err)
}
