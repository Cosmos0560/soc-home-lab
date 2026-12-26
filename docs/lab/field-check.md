# Field check: the names each SIEM really uses

Taken from the sanitized Phase 2 field checks in `evidence/_fieldcheck/<siem>/events.jsonl` (PLAN.md
D6): 17 events in Wazuh, 13 in Splunk, 18 in Elastic. A test checks that every field name in the
table exists in that SIEM's evidence, on every event of the kind named in the second column. The
exports hold only Sysmon events 1 and 13 and Security event 4625; other events are not proven.

| Concept | Events | Wazuh | Splunk | Elastic |
|---|---|---|---|---|
| Event ID | all | `data.win.system.eventID` | `EventCode` | `event.code` |
| Channel | all | `data.win.system.channel` | `source` | `winlog.channel` |
| Dataset | all | none | `sourcetype` | `data_stream.dataset` |
| Image | 1, 13 | `data.win.eventdata.image` | `Image` | `process.executable` |
| Command line | 1 | `data.win.eventdata.commandLine` | `CommandLine` | `process.command_line` |
| Parent image | 1 | `data.win.eventdata.parentImage` | `ParentImage` | `process.parent.executable` |
| User of the process | 1, 13 | `data.win.eventdata.user` | `User` | `user.name` |
| Registry target | 13 | `data.win.eventdata.targetObject` | `TargetObject` | `registry.path` |
| Registry value data | 13 | `data.win.eventdata.details` | `Details` | `registry.data.strings` |
| Logon type | 4625 | `data.win.eventdata.logonType` | `LogonType` | `winlog.event_data.LogonType` |
| Status | 4625 | `data.win.eventdata.status` | `Status` | `winlog.event_data.Status` |
| Sub-status | 4625 | `data.win.eventdata.subStatus` | `SubStatus` | `winlog.event_data.SubStatus` |
| Target user | 4625 | `data.win.eventdata.targetUserName` | `TargetUserName` | `winlog.event_data.TargetUserName` |
| Source address | 4625 | `data.win.eventdata.ipAddress` | `IpAddress` | `source.ip` |

## Notes for Phase 3

- **Wazuh** uses camelCase under `data.win.eventdata.*`. Its text values keep their JSON escapes:
  a path has doubled backslashes and a quoted program is written `\"...\"`, so a pattern written
  for `C:\Windows\` does not match as it stands.
- **Splunk**: `source` is `XmlWinEventLog:<channel>` and `sourcetype` is `XmlWinEventLog`. The
  add-ons also create alias fields (`process_path`, `registry_path`, `src_user`, `Logon_Type`).
  `user_id` on a Sysmon event is `S-1-5-18`, the account of the Sysmon service, not the user of the
  process.
- **Elastic**: Sysmon fields are moved to ECS (`process.*`, `registry.*`, `user.*`), so most
  original names (`Image`, `CommandLine`, `TargetObject`) are absent from `winlog.event_data`.
  `user.id` and `winlog.user.*` on a Sysmon event describe the Sysmon service, not the user of the
  process. For event 4625 the original names stay in `winlog.event_data`, but the source
  address moves to `source.ip`.
- The 4625 of the field check comes from a local `runas`: logon type 2 and source address `::1`. It
  does not show what a network logon from Kali (logon type 3) looks like; T1110.001 does that.
- **Open for T1547.001 in Phase 3:** none of the field checks proves event 13 for a Run key. The
  Sysmon configuration does not log event 13 for `HKCU\Software\soclab-fieldcheck`; the exported
  event 13s are background activity.
- The Wazuh field check ran in an elevated PowerShell, the other two in a normal one (each
  `run.yaml` says so).
