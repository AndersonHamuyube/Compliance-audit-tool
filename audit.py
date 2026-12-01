import html
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def run_command(command):
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return result.stdout.strip()


def run_powershell_json(script):
    output = run_command([
        "powershell", "-NoProfile", "-NonInteractive",
        "-Command", script + " | ConvertTo-Json -Depth 4 -Compress",
    ])
    return json.loads(output) if output else None


def not_checked(check_id, title, expected, advice, evidence):
    return {
        "id": check_id,
        "title": title,
        "severity": "Medium",
        "expected": expected,
        "status": "NOT CHECKED",
        "evidence": evidence,
        "remediation": advice,
        "framework_reference": "Provisional mapping; verify before claiming compliance",
    }


def make_check(check_id, title, severity, expected, advice, passed, evidence):
    return {
        "id": check_id,
        "title": title,
        "severity": severity,
        "expected": expected,
        "status": "PASS" if passed else "FAIL",
        "evidence": evidence,
        "remediation": advice,
        "framework_reference": "CIS-style project check; exact benchmark mapping pending",
    }


def check_firewall():
    title = "Windows Firewall enabled on all profiles"
    try:
        profiles = run_powershell_json(
            "Get-NetFirewallProfile | Select-Object Name, Enabled"
        )
        if isinstance(profiles, dict):
            profiles = [profiles]
        if not profiles:
            raise ValueError("No firewall profiles returned")
        names = ", ".join(p["Name"] for p in profiles)
        passed = all(p.get("Enabled") in (1, True) for p in profiles)
        return make_check("FIREWALL-001", title, "High", "All profiles enabled",
                          "Enable Windows Firewall for Domain, Private, and Public profiles.",
                          passed, f"Profiles checked: {names}")
    except Exception as exc:
        return not_checked("FIREWALL-001", title, "All profiles enabled",
                           "Check firewall profiles with an administrator.",
                           f"Could not read firewall profiles: {exc}")


def check_net_accounts(label, check_id, title, pattern, expected, advice, predicate):
    try:
        output = run_command(["net", "accounts"])
        match = re.search(pattern, output)
        if not match:
            return not_checked(check_id, title, expected, advice,
                               f"Could not find {label} in 'net accounts' output.")
        value = int(match.group(1))
        return make_check(check_id, title, "Medium", expected, advice,
                          predicate(value), f"Current value: {value}")
    except Exception as exc:
        return not_checked(check_id, title, expected, advice,
                           f"Could not read account policy: {exc}")


def check_minimum_password_length():
    return check_net_accounts(
        "minimum password length", "PASSWORD-001", "Minimum password length",
        r"Minimum password length:\s*(\d+)", "At least 14 characters",
        "Set the minimum password length according to your organization’s approved policy.",
        lambda value: value >= 14,
    )


def check_password_maximum_age():
    return check_net_accounts(
        "maximum password age", "PASSWORD-002", "Maximum password age",
        r"Maximum password age \(days\):\s*(\d+)", "No more than 365 days",
        "Review password age against organizational policy.",
        lambda value: value <= 365,
    )


def check_account_lockout_threshold():
    return check_net_accounts(
        "lockout threshold", "ACCOUNT-001", "Account lockout threshold",
        r"Lockout threshold:\s*(\d+)", "Between 1 and 10 attempts",
        "Set a nonzero lockout threshold based on approved policy.",
        lambda value: 1 <= value <= 10,
    )


def check_guest_disabled():
    title = "Guest account disabled"
    try:
        users = run_powershell_json(
            "Get-LocalUser -Name Guest | Select-Object Name, Enabled"
        )
        if isinstance(users, dict):
            users = [users]
        if not users:
            raise ValueError("Guest account not returned")
        enabled = users[0].get("Enabled")
        passed = enabled in (0, False)
        return make_check("ACCOUNT-002", title, "High", "Guest account disabled",
                          "Disable the built-in Guest account if it is not required.",
                          passed, f"Guest Enabled value: {enabled}")
    except Exception as exc:
        return not_checked("ACCOUNT-002", title, "Guest account disabled",
                           "Review the built-in Guest account with an administrator.",
                           f"Could not read Guest account state: {exc}")


def check_smbv1_disabled():
    title = "SMBv1 disabled"
    try:
        state = run_powershell_json(
            "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol"
        )
        if isinstance(state, list):
            state = state[0]
        enabled = state["EnableSMB1Protocol"]
        passed = enabled in (0, False)
        return make_check("SMB-001", title, "High", "SMBv1 disabled",
                          "Disable SMBv1 where legacy compatibility does not require it.",
                          passed, f"EnableSMB1Protocol: {enabled}")
    except Exception as exc:
        return not_checked("SMB-001", title, "SMBv1 disabled",
                           "Review SMB server configuration with an administrator.",
                           f"Could not read SMBv1 state: {exc}")


def check_defender_realtime():
    title = "Defender real-time protection enabled"
    try:
        state = run_powershell_json(
            "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled"
        )
        if isinstance(state, list):
            state = state[0]
        enabled = state["RealTimeProtectionEnabled"]
        passed = enabled in (1, True)
        return make_check("DEFENDER-001", title, "High", "Real-time protection enabled",
                          "Enable Microsoft Defender real-time protection or review the approved endpoint protection.",
                          passed, f"RealTimeProtectionEnabled: {enabled}")
    except Exception as exc:
        return not_checked("DEFENDER-001", title, "Real-time protection enabled",
                           "Review endpoint protection status with an administrator.",
                           f"Could not read Defender status: {exc}")


def check_rdp():
    title = "RDP disabled or Network Level Authentication required"
    try:
        state = run_powershell_json(
            "$p=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server'; "
            "$n=Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp'; "
            "[pscustomobject]@{RdpDisabled=($p.fDenyTSConnections -eq 1); "
            "NlaRequired=($n.UserAuthentication -eq 1)}"
        )
        if isinstance(state, list):
            state = state[0]
        disabled = state["RdpDisabled"] in (1, True)
        nla = state["NlaRequired"] in (1, True)
        return make_check("RDP-001", title, "High", "RDP disabled or NLA required",
                          "Disable RDP if unused; otherwise require Network Level Authentication.",
                          disabled or nla, f"RDP disabled: {disabled}; NLA required: {nla}")
    except Exception as exc:
        return not_checked("RDP-001", title, "RDP disabled or NLA required",
                           "Review Remote Desktop settings with an administrator.",
                           f"Could not read RDP settings: {exc}")


def check_bitlocker():
    title = "BitLocker protection on system drive"
    try:
        state = run_powershell_json(
            "Get-BitLockerVolume -MountPoint $env:SystemDrive "
            "-ErrorAction Stop | Select-Object MountPoint, ProtectionStatus"
        )

        if not state:
            return not_checked(
                "BITLOCKER-001",
                title,
                "System drive protection on",
                "Review system drive encryption with an administrator.",
                "No BitLocker volume was returned for the system drive.",
            )

        if isinstance(state, list):
            state = state[0] if state else None

        if not state:
            return not_checked(
                "BITLOCKER-001",
                title,
                "System drive protection on",
                "Review system drive encryption with an administrator.",
                "No BitLocker volume was returned for the system drive.",
            )

        status = state.get("ProtectionStatus")
        passed = status in (1, "On")
        return make_check(
            "BITLOCKER-001",
            title,
            "High",
            "System drive protection on",
            "Enable BitLocker for the system drive according to device policy.",
            passed,
            f'{state.get("MountPoint")}: ProtectionStatus={status}',
        )
    except Exception as exc:
        return not_checked(
            "BITLOCKER-001",
            title,
            "System drive protection on",
            "Review system drive encryption with an administrator.",
            f"Could not read BitLocker status; administrator access may be required: {exc}",
        )


def check_screen_lock():
    title = "Screen lock timeout configured"
    try:
        state = run_powershell_json(
            "$policy=Get-ItemProperty "
            "'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
            "-Name InactivityTimeoutSecs -ErrorAction SilentlyContinue; "
            "$desktop=Get-ItemProperty 'HKCU:\\Control Panel\\Desktop' "
            "-Name ScreenSaveTimeOut,ScreenSaverIsSecure -ErrorAction SilentlyContinue; "
            "[pscustomobject]@{"
            "InactivityTimeoutSecs=$policy.InactivityTimeoutSecs;"
            "ScreenSaveTimeOut=$desktop.ScreenSaveTimeOut;"
            "ScreenSaverIsSecure=$desktop.ScreenSaverIsSecure}"
        )

        if isinstance(state, list):
            state = state[0] if state else {}

        inactivity = state.get("InactivityTimeoutSecs")
        saver_timeout = state.get("ScreenSaveTimeOut")
        saver_secure = state.get("ScreenSaverIsSecure")

        try:
            inactivity = int(inactivity) if inactivity not in (None, "") else 0
        except (TypeError, ValueError):
            inactivity = 0

        try:
            saver_timeout = int(saver_timeout) if saver_timeout not in (None, "") else 0
        except (TypeError, ValueError):
            saver_timeout = 0

        secure_saver = str(saver_secure).lower() in ("1", "true")

        if inactivity > 0:
            return make_check(
                "SCREEN-001",
                title,
                "Medium",
                "Timeout from 1 to 900 seconds",
                "Configure an inactivity lock timeout based on device policy.",
                inactivity <= 900,
                f"Windows inactivity timeout: {inactivity} seconds",
            )

        if saver_timeout > 0 and secure_saver:
            return make_check(
                "SCREEN-001",
                title,
                "Medium",
                "Secure screen saver timeout from 1 to 900 seconds",
                "Configure a secure screen saver timeout based on device policy.",
                saver_timeout <= 900,
                f"Secure screen saver timeout: {saver_timeout} seconds",
            )

        return not_checked(
            "SCREEN-001",
            title,
            "Configured inactivity lock timeout",
            "Configure an inactivity lock timeout based on device policy.",
            "No inactivity timeout or secure screen saver timeout was found in the checked Windows settings.",
        )
    except Exception as exc:
        return not_checked(
            "SCREEN-001",
            title,
            "Configured inactivity lock timeout",
            "Review screen lock policy.",
            f"Could not read screen lock settings: {exc}",
        )

def build_html(report):
    rows = []
    for check in report["checks"]:
        rows.append(
            "<tr>"
            f"<td>{html.escape(check['id'])}</td>"
            f"<td>{html.escape(check['title'])}</td>"
            f"<td>{html.escape(check['severity'])}</td>"
            f"<td>{html.escape(check['status'])}</td>"
            f"<td>{html.escape(check['expected'])}</td>"
            f"<td>{html.escape(check['evidence'])}</td>"
            f"<td>{html.escape(check['remediation'])}</td>"
            "</tr>"
        )
    summary = report["summary"]
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><title>Windows Security Audit</title>
<style>
body{{font:15px Arial,sans-serif; margin:2rem; color:#222}}
table{{border-collapse:collapse;width:100%}} th,td{{border:1px solid #bbb;padding:.5rem;text-align:left}}
th{{background:#eee}} .note{{background:#fff4cc;padding:1rem}}
</style>
<h1>Windows Security Audit</h1>
<h2>Executive summary</h2>
<p>Overall compliance: {summary['compliance_percent']}% —
{summary['pass']} PASS, {summary['fail']} FAIL, {summary['not_checked']} NOT CHECKED
out of {summary['total']} checks.</p>
<p>Generated: {html.escape(report['generated_at'])}</p>
<p class="note">Targets and framework references are provisional project mappings.
This report does not claim certification or Bank of Zambia compliance.</p>
<table><thead><tr><th>ID</th><th>Check</th><th>Severity</th><th>Status</th>
<th>Expected</th><th>Evidence</th><th>Remediation</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></html>"""


def main():
    checks = [
        check_firewall(),
        check_minimum_password_length(),
        check_password_maximum_age(),
        check_account_lockout_threshold(),
        check_guest_disabled(),
        check_smbv1_disabled(),
        check_defender_realtime(),
        check_rdp(),
        check_bitlocker(),
        check_screen_lock(),
    ]

    passed = sum(c["status"] == "PASS" for c in checks)
    failed = sum(c["status"] == "FAIL" for c in checks)
    not_checked_count = sum(c["status"] == "NOT CHECKED" for c in checks)
    compliance = round(100 * passed / len(checks)) if checks else 0

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "machine": __import__("platform").node(),
        "summary": {
            "total": len(checks),
            "pass": passed,
            "fail": failed,
            "not_checked": not_checked_count,
            "compliance_percent": compliance,
        },
        "checks": checks,
    }

    for check in checks:
        print(f'{check["status"]}: {check["id"]} — {check["title"]}')
        print(f'  Evidence: {check["evidence"]}')
        if check["status"] == "FAIL":
            print(f'  Remediation: {check["remediation"]}')

    print(f"\nSummary: {passed} PASS, {failed} FAIL, "
          f"{not_checked_count} NOT CHECKED out of {len(checks)} checks")
    print(f"Compliance: {compliance}%")

    Path("audit.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    Path("audit.html").write_text(build_html(report), encoding="utf-8")
    print("Reports written to audit.json and audit.html")


if __name__ == "__main__":
    main()