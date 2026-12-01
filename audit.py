import json
import re
import subprocess


def run_command(command):
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout


def check_firewall():
    output = run_command([
        "powershell",
        "-NoProfile",
        "-Command",
        "Get-NetFirewallProfile | Select-Object Name, Enabled | ConvertTo-Json",
    ])

    profiles = json.loads(output)

    # PowerShell may return one object instead of a list if there is one result.
    if isinstance(profiles, dict):
        profiles = [profiles]

    all_enabled = all(profile["Enabled"] in (1, True) for profile in profiles)
    names = ", ".join(profile["Name"] for profile in profiles)

    return {
        "id": "FIREWALL-001",
        "title": "Windows Firewall enabled on all profiles",
        "status": "PASS" if all_enabled else "FAIL",
        "evidence": f"Profiles checked: {names}",
    }


def check_minimum_password_length():
    output = run_command(["net", "accounts"])
    match = re.search(r"Minimum password length:\s*(\d+)", output)

    if not match:
        return {
            "id": "PASSWORD-001",
            "title": "Minimum password length",
            "status": "NOT CHECKED",
            "evidence": "Could not find the minimum password length in command output.",
        }

    length = int(match.group(1))
    expected_minimum = 14

    return {
        "id": "PASSWORD-001",
        "title": "Minimum password length",
        "status": "PASS" if length >= expected_minimum else "FAIL",
        "evidence": f"Current minimum: {length}; project target: {expected_minimum}",
    }

def check_password_maximum_age():
    output = run_command(["net", "accounts"])
    match = re.search(r"Maximum password age \(days\):\s*(\d+)", output)

    if not match:
        return {
            "id": "PASSWORD-002",
            "title": "Maximum password age",
            "status": "NOT CHECKED",
            "evidence": "Could not find the maximum password age in command output.",
        }

    age = int(match.group(1))
    expected_maximum = 365  # Provisional project target, not a verified framework requirement.

    return {
        "id": "PASSWORD-002",
        "title": "Maximum password age",
        "status": "PASS" if age <= expected_maximum else "FAIL",
        "evidence": f"Current maximum: {age} days; project target: {expected_maximum} days",
    }


def check_account_lockout_threshold():
    output = run_command(["net", "accounts"])
    match = re.search(r"Lockout threshold:\s*(\d+)", output)

    if not match:
        return {
            "id": "ACCOUNT-001",
            "title": "Account lockout threshold",
            "status": "NOT CHECKED",
            "evidence": "Could not find the lockout threshold in command output.",
        }

    threshold = int(match.group(1))
    expected_maximum = 10  # Provisional project target, not a verified framework requirement.

    return {
        "id": "ACCOUNT-001",
        "title": "Account lockout threshold",
        "status": "PASS" if 1 <= threshold <= expected_maximum else "FAIL",
        "evidence": f"Current threshold: {threshold}; project target: 1–{expected_maximum} attempts",
    }


def main():
    checks = [
    check_firewall(),
    check_minimum_password_length(),
    check_password_maximum_age(),
    check_account_lockout_threshold(),
]

    for check in checks:
        print(f'{check["status"]}: {check["id"]} — {check["title"]}')
        print(f'  Evidence: {check["evidence"]}')

    passed = sum(check["status"] == "PASS" for check in checks)
    failed = sum(check["status"] == "FAIL" for check in checks)
    print(f"\nSummary: {passed} PASS, {failed} FAIL out of {len(checks)} checks")


if __name__ == "__main__":
    main()