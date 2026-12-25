# Playbook: consent to a suspicious app

For a tier 1 analyst on a night shift. Worked example: [investigation](../investigations/oauth-consent-abuse/README.md).

**Starts from:** the alert "Consent to an app that can read mail or files".

**The one thing to remember:** the app has its own token. Resetting the user's password does not remove its access.

| Step | Check | If yes |
|---|---|---|
| 1 | Copy the app ID from the alert. Is that ID on the approved list? | Close it, and note the ticket that approved the app. |
| 2 | Is only the *name* familiar? | Carry on. Anyone can choose a name, so it proves nothing. |
| 3 | Do the scopes include mail or files, together with `offline_access`? | The app can keep reading after the user signs out. |
| 4 | In AuditLogs, did other users consent to the same app ID? | List them all. More than one points to a campaign. |
| 5 | In OfficeActivity, is there anything with this ID in `ClientAppId`? | Data was read. Call tier 2 now. |
| 6 | Is the ConsentType `AllPrincipals`? | An admin agreed for the whole company. Call tier 2 now. |
| 7 | Are there failed or unusual sign-ins for the users? | Passwords may be stolen too. Also use the password spray playbook. |

**You may do without asking:** collect evidence, and phone the user to ask how they got the link. **Ask tier 2 before:**
disabling the app, removing grants, revoking sessions.

**Ask for the app to be disabled and not deleted.** A deleted app can come back when the next user consents
([Microsoft guidance](https://learn.microsoft.com/security/operations/incident-response-playbook-app-consent)).

**Do not:** open the link or the app yourself.

**Handover note:** app name and ID, users who consented with times (UTC), scopes, address the app used, what it read,
how the link arrived, what you do not know.
