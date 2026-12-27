# How the evidence is handled

Everything under `evidence/` was exported from a real run in an isolated lab. This page says what is
changed before it is published, what is never changed, and what the checks cannot see. The full threat
model is in [PLAN.md](../PLAN.md), section 2.

## The way of a file

1. The owner exports the events and alerts of one run from the SIEM, and takes the screenshots. The
   raw files stay in `inbox/`, which Git ignores.
2. `python -m soclab sanitize` reads one run folder and writes `evidence/<technique-key>/<siem>/`.
3. [evidence/MANIFEST.yaml](../evidence/MANIFEST.yaml) lists every written file with its sha256, the
   sha256 of the raw file it came from, and the number of redactions by kind.
4. `python -m soclab check` fails on a file that the manifest does not list or whose hash differs, so
   nothing can be edited or added by hand afterwards.

## What is replaced

| Data | In the evidence |
|---|---|
| Domain part of a Windows SID | `S-1-5-21-REDACTED-<rid>`; the RID stays, because it shows which account is meant |
| Machine part of a Sysmon process GUID | `REDACTED_M_<n>`; the rest stays, so parent and child still match |
| User name in a profile path | `REDACTED_USER` |
| Host and user names outside the lab's list | `REDACTED_HOST_<n>`, `REDACTED_USER_<n>` |
| Addresses outside `10.10.56.0/24`, loopback and unspecified | `REDACTED_IP_<n>` |
| MAC addresses, machine GUIDs, email addresses | `REDACTED_MAC`, `REDACTED_GUID`, `REDACTED_EMAIL` |
| Words of a private list that is not in the repository | `REDACTED_TERM` |
| Agent, host and index IDs | the field is removed |

A number stands for the same value everywhere in one run. The rules are in
[sanitize/policy.yaml](../sanitize/policy.yaml).

## What is never changed

- No event is added, removed or reordered, and no time stamp is altered. An export that is too large
  (100 events or 256 KiB per file) is refused; a
  narrower window is exported, or cut out of the export by a script that only compares times or event IDs.
  `notes` in `run.yaml` says so.
- The outcome is what the run showed. A rule that did not fire is reported as such.

## Screenshots

Screenshots show the SIEM's own content area only. `01-alert.png` and `02-query.png` can be two parts of one
picture; `run.yaml` says so. The sanitizer keeps the chunks a PNG file needs
for the picture and drops the rest (text, time, EXIF). A file that is not a PNG is refused.

## What stays a risk

- The pixels of a screenshot are checked by people, not by code.
- A private word that is missing from the private list is found only by review.
- The lab's own names and addresses are public on purpose: `win10-victim`, `labadmin`, `10.10.56.0/24`.
- The password in the command line of T1136.001 is the public default value of the Atomic test.
