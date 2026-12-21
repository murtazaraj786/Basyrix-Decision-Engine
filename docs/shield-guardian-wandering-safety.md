# Guardian-managed wandering safety: discovery and launch gates

**Later release; disabled and unimplemented.** Adult opt-in sharing ships separately.
This is a product discovery plan, not a claim that any specific guardian may lawfully
enrol a wearer. Do not use adult-family or staff enrollment, consent, roles, access
grants, data stores, or map APIs as an alternate path.

## Who is authorized?

- Verify guardian identity and decision-making authority for this specific wearer,
  use and jurisdiction. Relationship, account ownership, school/employer role and
  possession of a device are not verification. Use a reviewed verification process
  for disputed, time-limited or shared authority. Fail closed while authority is
  unverified, expired or contested; let authorized support resolve disputes without
  showing coordinates. Recheck at expiry and after relevant changes, including age
  transitions. Minimize documentation collected, restrict reviewer access, and delete
  evidence on a documented schedule.
- Require an independent, accessible account for each invited caregiver, with
  strong sign-in and named grants for one wearer; no shared login or public links.
  Viewing the current location should not permit adding people, extending authority
  or exporting location. Invitations expire, and existing guardians are alerted to
  changes where safe. Make removals immediate, enforce them server-side and avoid
  cached readings after revocation. Never allow covert access as an emergency shortcut.
- Design wearer-facing notice with the wearer and accessibility specialists:
  plain language, icons and optional audio, customizable to communication needs.
  Show when location sharing is active, who can see it, and how to seek help.
  Make pause or objection easy to express and design a human review path that can
  respond to it. Do not infer agreement from silence or from communication needs.
  No stealth mode or remote GPS activation.

## What the service may show

Show a recent fix only to currently authorized viewers. Show its age, accuracy and
offline/stale state; never imply it is live when it is not. Use a short, documented
retention limit with deletion on revocation and offboarding. Default to no history,
bulk export or advertising/analytics access. Do not put coordinates in notifications,
URLs, crash reports, analytics, or audit logs. Log and review access metadata and
changes to guardian or caregiver authority without storing coordinates there.

Discovery must test what happens with stolen/reassigned devices, conflicts between
guardians, coercion, account takeover, accidental disclosure, stale positions,
lost signal, dead batteries and false alerts. Build accessible reporting, timely
human escalation and a way for authorized support to suspend sharing safely.
Demonstrate cross-household isolation and prompt revocation of active sessions and
cached data; test all cases with synthetic fixtures, not real family locations.

## Emergency and release gates

This is a supplemental safety tool, not emergency dispatch, continuous supervision
or guaranteed recovery. Families need a separate response plan that still works
when the phone, network or service fails. Never promise arrival guarantees or
automatic emergency-service contact. Confirm local emergency guidance before
release in any market.

Launch only after product, accessibility, safeguarding, security/privacy and
jurisdiction-specific legal review sign off on authority verification, supported
decision-making, wearer experience, abuse handling, incident response, retention,
deletion and the exact rollout scope. Use independent usability validation before
a limited pilot; record stop conditions for monitoring failures or misuse.
