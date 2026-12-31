"""Builders for synthetic log rows. Column names are checked against lab/reference/tables.json on load."""

import json
import uuid
from datetime import datetime, timedelta

DOMAIN = "pennine.example"
OFFICE_IP = "203.0.113.10"
VPN_IP = "203.0.113.50"
TENANT_ID = "3b0c7f52-1a34-4d6e-8f0a-5c2d9e7b1f00"

# city, country, latitude, longitude
MANCHESTER = ("Manchester", "GB", 53.48, -2.24)
LEEDS = ("Leeds", "GB", 53.80, -1.55)
LONDON = ("London", "GB", 51.51, -0.13)
PARIS = ("Paris", "FR", 48.86, 2.35)
FRANKFURT = ("Frankfurt", "DE", 50.11, 8.68)
BUCHAREST = ("Bucharest", "RO", 44.43, 26.10)
SINGAPORE = ("Singapore", "SG", 1.35, 103.82)

USERS = [
    "a.patel",
    "b.jones",
    "c.murphy",
    "d.evans",
    "e.kowalski",
    "f.begum",
    "g.wright",
    "h.ali",
    "i.khan",
    "j.taylor",
    "k.osei",
    "l.chen",
    "m.oconnor",
    "n.shah",
    "o.hughes",
    "p.novak",
    "r.clarke",
    "s.ahmed",
    "t.brown",
    "u.eze",
    "v.singh",
    "w.green",
    "y.lopez",
    "z.hall",
]
CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36"
)
OUTLOOK = "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.18526; Pro)"
IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148"

SIGNIN_RESULTS = {
    "0": "",
    "50074": "Strong Authentication is required.",
    "50076": "Due to a configuration change made by your administrator, or because you moved to a new location, "
    "you must use multi-factor authentication to access the resource.",
    "50079": "User needs to enroll for multi-factor authentication.",
    "50126": "Error validating credentials due to invalid username or password.",
    "500121": "Authentication failed during strong authentication request.",
}


def upn(user):
    return user if "@" in user else f"{user}@{DOMAIN}"


def home_ip(user):
    return f"198.51.100.{USERS.index(user) + 10}"


def parse(text):
    return datetime.fromisoformat(text)


def stamp(time):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ")


def new_id(rng):
    # uuid4() reads the system random source, which would change the files on every run.
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def fixed_id(name):
    """The same ID for the same user or device in every file."""
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, name))


def jitter(rng, seconds):
    return timedelta(seconds=rng.randint(0, seconds))


def signin(
    rng, time, user, ip, place, result="0", app="Office 365 Exchange Online", client="Browser", agent=CHROME, mfa=False
):
    city, country, latitude, longitude = place
    return {
        "TimeGenerated": stamp(time),
        "CreatedDateTime": stamp(time),
        "Id": new_id(rng),
        "CorrelationId": new_id(rng),
        "OperationName": "Sign-in activity",
        "Category": "SignInLogs",
        "UserPrincipalName": upn(user),
        "UserId": fixed_id(upn(user)),
        "IPAddress": ip,
        "Location": country,
        "LocationDetails": {
            "city": city,
            "countryOrRegion": country,
            "geoCoordinates": {"latitude": latitude, "longitude": longitude},
        },
        "AppDisplayName": app,
        "ClientAppUsed": client,
        "UserAgent": agent,
        "ResultType": result,
        "ResultDescription": SIGNIN_RESULTS[result],
        "AuthenticationRequirement": "multiFactorAuthentication" if mfa else "singleFactorAuthentication",
        "IsInteractive": True,
        "Type": "SigninLogs",
    }


def audit(
    rng,
    time,
    operation,
    category,
    user=None,
    ip="",
    app=None,
    targets=(),
    result="success",
    details=(),
    correlation=None,
):
    if user:
        initiator = {"user": {"id": fixed_id(upn(user)), "userPrincipalName": upn(user), "ipAddress": ip, "roles": []}}
    else:
        initiator = {"app": {"displayName": app, "servicePrincipalId": fixed_id(app)}}
    return {
        "TimeGenerated": stamp(time),
        "ActivityDateTime": stamp(time),
        "Id": f"Directory_{new_id(rng)}",
        "CorrelationId": correlation or new_id(rng),
        "OperationName": operation,
        "ActivityDisplayName": operation,
        "Category": category,
        "LoggedByService": "Core Directory",
        "Result": result,
        "InitiatedBy": initiator,
        "TargetResources": list(targets),
        "AdditionalDetails": list(details),
        "Type": "AuditLogs",
    }


def changed(name, new, old=None):
    return {"displayName": name, "oldValue": old, "newValue": new}


def role_change(rng, time, target, role, user=None, ip=OFFICE_IP, app=None, operation="Add member to role"):
    target_resource = {
        "id": fixed_id(upn(target)),
        "type": "User",
        "userPrincipalName": upn(target),
        "modifiedProperties": [changed("Role.DisplayName", json.dumps(role))],
    }
    return audit(rng, time, operation, "RoleManagement", user, ip, app, [target_resource])


def consent(rng, time, user, ip, app_name, app_id, scopes, admin=False, correlation=None):
    permissions = (
        f"[] => [[Id: {new_id(rng)[:13]}, ClientId: {fixed_id(app_id)}, PrincipalId: {fixed_id(upn(user))}, "
        f"ResourceId: {fixed_id('Microsoft Graph')}, ConsentType: {'AllPrincipals' if admin else 'Principal'}, "
        f"Scope: {scopes}, CreatedDateTime: , LastModifiedDateTime: ]]; "
    )
    target = {
        "id": app_id,
        "displayName": app_name,
        "type": "ServicePrincipal",
        "modifiedProperties": [
            changed("ConsentContext.IsAdminConsent", json.dumps(str(admin))),
            changed("ConsentAction.Permissions", json.dumps(permissions)),
        ],
    }
    return audit(
        rng,
        time,
        "Consent to application",
        "ApplicationManagement",
        user,
        ip,
        targets=[target],
        details=[{"key": "User-Agent", "value": CHROME}],
        correlation=correlation,
    )


def office(rng, time, user, operation, ip, workload="Exchange", record="ExchangeItem", **extra):
    return {
        "TimeGenerated": stamp(time),
        "Start_Time": stamp(time),
        "OfficeId": new_id(rng),
        "Operation": operation,
        "OfficeWorkload": workload,
        "RecordType": record,
        "UserId": upn(user),
        "UserType": "Regular",
        "ClientIP": ip,
        "ResultStatus": "Succeeded",
        "Type": "OfficeActivity",
        **extra,
    }


def exchange_setting(rng, time, user, operation, ip, parameters):
    """An Exchange cmdlet. ClientIP carries a port for these, unlike the mailbox item events."""
    listed = json.dumps([{"Name": name, "Value": value} for name, value in parameters.items()])
    return office(
        rng,
        time,
        user,
        operation,
        f"{ip}:{rng.randint(49152, 65535)}",
        record="ExchangeAdmin",
        Parameters=listed,
        OfficeObjectId=upn(user),
        ResultStatus="True",
    )


def security(time, event_id, activity, computer, **extra):
    return {
        "TimeGenerated": stamp(time),
        "EventID": event_id,
        "Activity": f"{event_id} - {activity}",
        "Computer": f"{computer}.{DOMAIN}",
        "Channel": "Security",
        "EventSourceName": "Microsoft-Windows-Security-Auditing",
        "Type": "SecurityEvent",
        **extra,
    }


def process(
    rng,
    time,
    device,
    user,
    file_name,
    command,
    parent,
    folder=r"C:\Windows\System32",
    original=None,
    parent_command="",
    process_id=None,
    parent_id=None,
):
    system = user == "system"
    return {
        "TimeGenerated": stamp(time),
        "ActionType": "ProcessCreated",
        "DeviceId": fixed_id(device).replace("-", ""),
        "DeviceName": f"{device}.{DOMAIN}",
        "AccountName": user,
        "AccountDomain": "nt authority" if system else "pennine",
        "AccountUpn": "" if system else upn(user),
        "FileName": file_name,
        "FolderPath": f"{folder}\\{file_name}",
        "ProcessCommandLine": command,
        "ProcessId": process_id or rng.randint(1000, 30000),
        "ProcessVersionInfoOriginalFileName": original or file_name,
        "InitiatingProcessFileName": parent,
        "InitiatingProcessCommandLine": parent_command or parent,
        "InitiatingProcessId": parent_id or rng.randint(1000, 30000),
        "InitiatingProcessAccountName": user,
        "ReportId": rng.randint(1000, 99999),
        "Type": "DeviceProcessEvents",
    }


def usual_signins(rng, day, users=USERS, until=None):
    """A working day: each user signs in from home or the office, with a few single typing mistakes."""
    rows = []
    for user in users:
        at_office = rng.random() < 0.6
        ip, place = (OFFICE_IP, MANCHESTER) if at_office else (home_ip(user), rng.choice([MANCHESTER, LEEDS]))
        time = day + timedelta(hours=7, minutes=30) + jitter(rng, 5400)
        if rng.random() < 0.15:
            rows.append(signin(rng, time - timedelta(seconds=40), user, ip, place, "50126"))
        rows.append(signin(rng, time, user, ip, place, mfa=True))
        rows.append(
            signin(
                rng,
                time + jitter(rng, 1800),
                user,
                ip,
                place,
                app="Microsoft Teams",
                client="Mobile Apps and Desktop clients",
                agent=OUTLOOK,
                mfa=True,
            )
        )
    return [row for row in rows if until is None or parse(row["TimeGenerated"]) < until]


def usual_processes(rng, start, minutes=60):
    commands = [
        ("OUTLOOK.EXE", '"OUTLOOK.EXE"', "explorer.exe", r"C:\Program Files\Microsoft Office\root\Office16"),
        (
            "WINWORD.EXE",
            '"WINWORD.EXE" /n "Minutes.docx"',
            "explorer.exe",
            r"C:\Program Files\Microsoft Office\root\Office16",
        ),
        ("chrome.exe", '"chrome.exe" --type=renderer', "chrome.exe", r"C:\Program Files\Google\Chrome\Application"),
        ("cmd.exe", "cmd.exe /c ipconfig /all", "explorer.exe", r"C:\Windows\System32"),
        ("svchost.exe", "svchost.exe -k netsvcs -p", "services.exe", r"C:\Windows\System32"),
    ]
    rows = []
    for number, user in enumerate(USERS[:12]):
        for name, command, parent, folder in rng.sample(commands, 3):
            time = start + jitter(rng, minutes * 60)
            owner = "system" if name == "svchost.exe" else user
            rows.append(process(rng, time, f"LT-{number + 101}", owner, name, command, parent, folder))
    return rows
