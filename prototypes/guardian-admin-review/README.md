# Guardian-admin review workflow — proposal only

This separate design complements the existing [adult Family Shield](../../docs/family-shield.md) and must never be used for guardian control of adults. No production registration, GPS, device or network operations, trackers, notifications, or persistence are implemented. The local policy exercise uses fictional IDs only; flags do not prove identity, age or authority. Thirty days is an illustrative review window, not statutory guidance or a live authorization lifetime.

## Proposed guardian admin view

The verified guardian would have a single administration view for individually authorized children, with an entry for each child/device pair rather than a blanket Family grant. Show synthetic labels in usability testing. Default every new record to **Not enrolled / sharing off**. No coordinates, maps or remote start appear in the design.

1. **Start individual review.** Guardian requests review for one child and named device. Independent reviewer checks verified identity, parental responsibility or other legally valid authority, custody limitations and relevant jurisdiction; don't rely on self-attestation. No collecting documents until a privacy-reviewed secure verification channel exists. A guardian can repeat for another child, not enroll everyone at once.
2. **Explain and check understanding.** Use age- and development-appropriate plain words, high-contrast icons and alternative accessible means chosen with the wearer and specialist support. Explain who would have access, why, when, how to object and how to ask a trusted person for help. Record affirmative assent where appropriate; if the wearer cannot express ordinary assent, pause for individual safeguarding review rather than assume a diagnosis, disability or silence constitutes permission.
3. **Secondary guardian and dispute review.** Independent reviewer resolves any relevant second-guardian or custody conflicts. If eligibility is uncertain, authority changes, a child objects, withdrawal is requested, or there is a safeguarding concern, put the individual record on hold; no guardian override. Establish a separate contact channel and independent resolution process, including routes for children without a safe guardian.
4. **Review summary only.** Guardian sees per-device review status, purpose, intended audience, access scope, review expiry and last review date. Explicitly separate permission to administer review from any future device sharing authorization. No visibility of other households or unassigned devices. Show **Needs review**, **On hold**, **Review expired**, **Review prepared / sharing still off**. Never display an ambiguous active state in this prototype.
5. **Renewal and removal.** A review request can be prepared per assigned device while authority is current; an expired or disputed review requires fresh independent verification, not an automatic renewal. Changes in guardians, household, custody, purpose, audience or age eligibility suspend the relevant record until reviewed. At transition to adult eligibility the guardian role cannot carry over; future adult enrollment requires adult self-consent. Removal and objection must remain available through an independent service even where guardian permissions expire.

## Synthetic contract

`node --test review.test.mjs` uses no external dependencies or services. `review.mjs` allows only review preparation/status or a hold-only outcome, not real authorization. Synthetic fields must never be accepted directly from a client or used as a security boundary. A real service requires server-side verified authority, session authentication, scoped grants, immutable review audit and atomic revocation; a guardian role alone cannot confer authority over a child.

## Release gates (not met)

- Independent child safeguarding and privacy review, documented best-interests assessment, DPIA and jurisdiction-specific determination of age/parental responsibility and lawful basis.
- Verify per-child/device authority, objective reviewer separation, actual accessible notice and assent/support process; secondary guardian dispute and independent revocation workflow.
- High-privacy default/off. Visible on-device indicator if a later approved sharing capability exists, with local stop/objection accessible to the wearer; no silent or remote activation. Test with actual hardware, accessible input and failure cases. No emergency-response promises.
- Separate least-privilege accounts and grants; no inherited adult/enterprise access; audit, retention, deletion and anti-abuse policy. Test cross-tenant/device boundaries and adverse scenarios, including family violence, lost device and custody changes.
- Separate release approval for any tracking or new device integration. This document and mock test do not establish legal compliance.
- Official guidance: [ICO Children's Code geolocation](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/childrens-information/childrens-code-guidance-and-resources/age-appropriate-design-a-code-of-practice-for-online-services/10-geolocation/), [parental controls](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/childrens-information/childrens-code-guidance-and-resources/age-appropriate-design-a-code-of-practice-for-online-services/11-parental-controls/).

