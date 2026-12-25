# Playbook: password spray, possible account takeover

For a tier 1 analyst on a night shift. Worked example: [investigation](../investigations/password-spray-takeover/README.md).

**Starts from:** a legacy protocol, brute force, or password spray alert.

**The one question that matters:** did any account get past the password check?

| Step | Check | If yes |
|---|---|---|
| 1 | List every account tried from the alert's address, with result codes. Is every result 50126 or 50053? | No password is known to be accepted. Go to step 6. |
| 2 | Is there a result of 0, 50074, 50076 or 50079? | The password is known to the attacker. Treat the account as exposed and go on. |
| 3 | Was there a completed sign-in (0) for that account from an address it has not used before? | Takeover. Call tier 2 now, then go on. |
| 4 | In AuditLogs, was security info registered or changed since the first attempt? | The attacker may own the MFA method. Tell tier 2: a password reset is not enough. |
| 5 | In OfficeActivity, was there mail access, a new inbox rule or a file download from that address? | Write down the times and file names for the note. |
| 6 | Did another address try the same accounts tonight? | Repeat from step 1 for that address. |

**Result codes:** 0 success. 50126 wrong password. 50053 locked, or blocked address. 50074 and 50076 password right, MFA
needed. 50079 password right, **no MFA set up yet**, which is the most urgent of these. 500121 MFA failed.

**You may do without asking:** collect evidence and add it to the incident. **Ask tier 2 before:** blocking a user,
revoking sessions, removing an MFA method.

**Do not:** email the user, because the attacker may be reading. Phone them, using the number in the staff directory.

**Close as a false positive only if** the address belongs to the company or is the user's known home address, and the
user confirms by phone.

**Handover note:** account, attacker addresses, first and last time (UTC), was the password accepted, was a sign-in
completed, was MFA changed, what was touched, what you do not know.
