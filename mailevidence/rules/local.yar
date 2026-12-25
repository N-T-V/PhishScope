/* Illustrative, conservative local rules. Add reviewed community rules separately. */
rule MailEvidence_EICAR_Test_Indicator {
  meta:
    description = "Harmless antivirus test marker (not proof of malware)"
  strings:
    $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii
  condition:
    $eicar
}
rule MailEvidence_PDF_Active_Markers {
  strings:
    $pdf = "%PDF-" ascii
    $js = "/JavaScript" ascii
    $launch = "/Launch" ascii
  condition:
    $pdf at 0 and ($js or $launch)
}

rule MailEvidence_Office_VBA_Container {
 strings:
  $part = "vbaProject.bin" nocase
 condition:
  uint16(0) == 0x4b50 and $part
}
rule MailEvidence_Archive_Script {
 strings:
  $a = ".vbs" nocase
  $b = ".ps1" nocase
 condition:
  uint16(0) == 0x4b50 and any of them
}
rule MailEvidence_HTML_Form {
 strings:
  $a = "<form" nocase
  $b = "password" nocase
 condition:
  all of them
}
