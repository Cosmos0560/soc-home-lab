# Sysmon configuration (reference only)

The victim runs Sysinternals Sysmon with Olaf Hartong's **sysmon-modular** default
`sysmonconfig.xml` at a pinned commit (PLAN.md D13). Neither the Sysmon binary nor the
configuration is stored in this repository: Sysmon is under the Sysinternals licence, and the
configuration is only linked and attributed. Installation steps: `docs/lab/04-sysmon.md`.

| Item | Value |
|---|---|
| Sysmon download | https://learn.microsoft.com/sysinternals/downloads/sysmon |
| Sysmon version | recorded in `docs/lab/versions.md` |
| sysmon-modular repository | https://github.com/olafhartong/sysmon-modular |
| sysmon-modular commit | `16b1ca42cfb194cddcc2179085298428e432a29d` |
| `sysmonconfig.xml` sha256 | `C83396E5FE99DE62FB9CFD95E914F187B04294B83345895E81216C07250EA49E` |
| Licence at that commit, as read by the owner | MIT (file `license.md`) |
| Override file | none (only added if T1003.001 needs a ProcessAccess include the default lacks) |

## Sysmon events this project relies on

| Event ID | Name | Used by |
|---|---|---|
| 1 | Process creation | T1059.001, T1136.001, T1053.005, T1003.001, T1070.001 |
| 3 | Network connection | context in write-ups |
| 10 | Process access | T1003.001 (access to `lsass.exe`) |
| 11 | File create | context (for example the LSASS dump file) |
| 13 | Registry value set | T1547.001 |

Attribution: sysmon-modular by Olaf Hartong and contributors. Sysmon by Mark Russinovich and
Thomas Garnier, Microsoft Sysinternals.
