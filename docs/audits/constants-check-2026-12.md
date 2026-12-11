# constants-check of the AD code (2026-12-11)

Every value below but the last row was compared with Microsoft's own pages on 2026-12-11 (fetched, not recalled).
"Pinned by" names the test that asserts the literal. The pins of this audit's rows carry a comment naming their
source; the access-mask pins (last row) do not.

| Constant | Code | Source (read 2026-12-11) | Verdict | Pinned by |
|---|---|---|---|---|
| member bf9679c0-0de6-11d0-a285-00aa003049e2 | `values.PROPERTY_GUIDS` | adschema a-member System-Id-Guid | matches | `test_checks_acl.py` constants |
| servicePrincipalName f3a64788-5306-11d1-a9c5-0000f80367c1 | same | a-serviceprincipalname | matches | same |
| msDS-KeyCredentialLink 5b47d60f-6090-40b2-9f37-2a4de88f3063 | same | [MS-ADA2] msDS-KeyCredentialLink schemaIdGuid | matches | same |
| msDS-AllowedToActOnBehalfOfOtherIdentity 3f78c3e5-f79a-46bd-a0b8-9d18116ddc79 | same | a-msds-allowedtoactonbehalfofotheridentity | matches | same |
| scriptPath bf9679a8-0de6-11d0-a285-00aa003049e2 | same | a-scriptpath | matches | same |
| Get-Changes 1131f6aa-…, Get-Changes-All 1131f6ad-…, In-Filtered-Set 89e95b76-… | `values.EXTENDED_RIGHT_*` | r-ds-replication-get-changes(-all, -in-filtered-set) Rights-GUID | matches | same |
| gPCFileSysPath, gPCMachineExtensionNames, gPCUserExtensionNames, versionNumber | `checks/acl.GPO_PROPERTIES` | a-gpcfilesyspath etc. System-Id-Guid | matches | same |
| Reset Password 00299570-246d-11d0-a768-00aa006e0529 | `setupgen_write.RESET_PASSWORD_GUID` | r-user-force-change-password Rights-GUID | matches | `test_setupgen_write.py` |
| computer class bf967a86-0de6-11d0-a285-00aa003049e2 | `mcp/newton_mcp/ad/build/helper/build.ps1:1857` | c-computer Schema-Id-Guid | matches | no dedicated pin (the literal is in 2 test modules, 1 test helper and 4 fixtures) |
| trustAttributes 0x1..0x80 (TANT..TARC) | `values.TRUST_ATTRIBUTE_*` | [MS-ADTS] 6.1.6.7.9 | matches; code comment cited 6.1.6.9, fixed | `test_checks_domain.py::test_constants` |
| dSHeuristics 3 fDoListObject, 7 fLDAPBlockAnonOps | `values.DS_HEURISTICS_*` | [MS-ADTS] 6.1.1.2.4.1.2 | matches; the code, its tests and the AD gap list cited 7.1.1.2.4.1.2, fixed | same |
| dSHeuristics 10 and 20 as AdminSDHolder masks | `values.DS_HEURISTICS_ADMINSD_MASK/EXCLUDE` (removed; now `DS_HEURISTICS_TENTH_CHAR`, `DS_HEURISTICS_TWENTIETH_CHAR` and `DS_HEURISTICS_ADMINSD_EXCLUSION_MASK`) | 6.1.1.2.4.1.2: tenthChar must be "1", twentiethChar must be "2"; the mask is 16 dwAdminSDExMask | **wrong**: false finding on every 20+ char string; fixed: position 16 is now judged | same, plus two AD-A-43 tests |
| write-property right 0x20 | `secdesc.ADS_RIGHT_DS_WRITE_PROP` and `values.ACCESS_MASK_WRITE_PROP` | not read again | already pinned before this audit; not re-checked | `test_secdesc.py` and `test_checks_acl.py::test_constants` |

Not read: the part of [MS-ADTS] 3.1.1.6.1 that says which group each dwAdminSDExMask bit names (the section's
overview page was read; it lists the protected groups' RIDs only). The finding says "not 0" and
names no group per bit until that section is read.
