"""The hook's additions for this project (PLAN.md D22): Docker, attack tooling, killing by name,
changing the WSL installation, and email addresses in commit messages."""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts.hooks import guard_gate
from tests.helpers import joined

ADDRESS = joined("someone", "@", "example", ".org")

BLOCKED = {
    # Docker on the host is not used
    "docker ps": "`docker`",
    "docker compose up -d": "`docker`",
    "docker-compose up": "`docker`",
    "docker system prune -af": "`docker`",
    "docker.exe ps": "`docker`",
    'wsl -d Ubuntu -e sh -c "docker ps"': "`docker`",
    'powershell -Command "docker ps"': "`docker`",
    "podman ps": "`docker`",
    # attack tooling
    "Invoke-AtomicTest T1059.001 -ShowDetailsBrief": "attack tooling",
    "Invoke-AtomicTest T1003.001 -TestGuids x": "attack tooling",
    "Install-AtomicRedTeam -getAtomics": "attack tooling",
    "nxc smb 10.10.56.10 -u labuser -p words.txt": "attack tooling",
    "netexec smb 10.10.56.10": "attack tooling",
    "crackmapexec smb 10.10.56.10": "attack tooling",
    "hydra -l labuser -P words.txt smb://10.10.56.10": "attack tooling",
    "nmap -sS 10.10.56.0/24": "attack tooling",
    "sudo nmap -sV 10.10.56.10": "attack tooling",
    "impacket-psexec labadmin@10.10.56.10": "attack tooling",
    "msfconsole -q": "attack tooling",
    "mimikatz.exe": "attack tooling",
    'bash -c "hydra -h"': "attack tooling",
    "wsl nmap 127.0.0.1": "attack tooling",
    # killing processes by name
    "taskkill /IM chrome.exe /F": "image name",
    "taskkill /f /im python.exe": "image name",
    "taskkill -im msedge.exe": "image name",
    "pkill python": "image name",
    "killall firefox": "image name",
    "Stop-Process -Name chrome": "by name",
    "Stop-Process -name python -Force": "by name",
    "Stop-Process -N python": "by name",
    "Stop-Process -ProcessName python": "by name",
    "Stop-Process -Proc python": "by name",
    "spps -Name msedge": "by name",
    "kill -Name chrome": "by name",
    "Get-Process x | Stop-Process -Name x": "by name",
    # the WSL installation itself
    "wsl --install -d Ubuntu": "WSL distribution",
    "wsl --update": "WSL distribution",
    "wsl --unregister Ubuntu": "WSL distribution",
    "wsl --set-version Ubuntu 2": "WSL distribution",
    "wsl --set-default-version 2": "WSL distribution",
    "wsl -s Ubuntu": "WSL distribution",
    "wsl --set-default Ubuntu": "WSL distribution",
    "wsl --import x y z": "WSL distribution",
    "wsl -d Ubuntu --manage Ubuntu --resize 10GB": "WSL distribution",
    "wsl.exe --uninstall": "WSL distribution",
}

ALLOWED = [
    "taskkill /PID 1234 /F",
    "Stop-Process -Id 1234",
    "Stop-Process 1234",
    "kill 1234",
    "kill -9 1234",
    "kill -n 9 1234",
    "Get-Process python",
    "wsl -l -v",
    "wsl --status",
    "wsl -d Ubuntu -e sh -c 'python3 --version'",
    "wsl -d Ubuntu -u root -e true",
    'wsl -d Ubuntu -e sh -c "cd ~/soc-home-lab-linux-check && git fetch -q '
    "/mnt/c/Studies/Projects/soc-home-lab main && git reset -q --hard FETCH_HEAD && "
    '~/.venvs/soc-home-lab-linux/bin/python scripts/gate.py --full"',
    # text that mentions blocked programs is data
    'echo "docker ps"',
    "grep -n Invoke-AtomicTest docs/lab/09-atomic.md",
    "git commit -m 'docs: runbook for Invoke-AtomicTest and netexec'",
    "git commit -m 'docs: never run docker compose on the host'",
    "python -m pytest tests/test_hook_project_rules.py -q",
    "git add -- docs/lab/10-kali.md",
    "cat lab/elastic/docker-compose.yml",
    "ruff check src/soclab/nmap_notes.py",
]


@pytest.mark.parametrize(("command", "fragment"), BLOCKED.items())
def test_project_rules_block(command: str, fragment: str) -> None:
    reasons = guard_gate.evaluate(command)
    assert any(fragment in reason for reason in reasons), (command, reasons)


@pytest.mark.parametrize("command", ALLOWED)
def test_project_rules_allow(command: str) -> None:
    assert guard_gate.evaluate(command) == []


@pytest.mark.parametrize(
    "command",
    [
        f"git commit -m 'feat: x' -m 'contact {ADDRESS}'",
        f'git commit -m "fix: y\n\nreported by {ADDRESS}"',
        f"git commit --amend -m '{ADDRESS.upper()}'",
        f"python scripts/gate.py && git commit -m 'feat: {ADDRESS}'",
    ],
)
def test_an_email_address_in_a_commit_message_is_blocked(command: str) -> None:
    reasons = guard_gate.evaluate(command)
    assert "an email address in a commit message" in reasons


def test_an_email_address_in_a_message_file_is_blocked(tmp_path: Path) -> None:
    (tmp_path / "msg.txt").write_text(f"feat: x\n\n{ADDRESS}\n", encoding="utf-8")
    assert guard_gate.evaluate("git commit -F msg.txt", tmp_path) == [
        "an email address in a commit message"
    ]


def test_an_at_sign_without_a_domain_is_not_an_address() -> None:
    assert guard_gate.evaluate("git commit -m 'docs: @pytest.mark.slow and a@b'") == []


# Phase 2 runbooks name netexec, Invoke-AtomicTest and docker in prose and code blocks. Working
# on those files must stay possible; running the programs must stay blocked.
PHASE2_ALLOWED = [
    'git commit -m "Add Kali netexec runbook"',
    'grep -n "Invoke-AtomicTest" docs/lab/09-atomic.md',
    "python -m pytest -q -k docker",
    "git log -1 --oneline --grep netexec",
]
PHASE2_BLOCKED = {
    "netexec smb 10.10.56.10": "attack tooling",
    "docker compose up -d": "`docker`",
}


@pytest.mark.parametrize("command", PHASE2_ALLOWED)
def test_runbook_work_that_names_attack_tools_is_allowed(command: str) -> None:
    assert guard_gate.evaluate(command) == []


@pytest.mark.parametrize(("command", "fragment"), PHASE2_BLOCKED.items())
def test_running_the_tools_the_runbooks_name_stays_blocked(command: str, fragment: str) -> None:
    reasons = guard_gate.evaluate(command)
    assert any(fragment in reason for reason in reasons), (command, reasons)
