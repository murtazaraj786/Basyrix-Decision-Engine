//! Connector registry and setup wizard content. `verification` says what has actually been
//! checked: no connector has been run against a live tenant from this repository.
use serde_json::{json, Value};

pub fn registry() -> Value {
    json!([
        {"id":"microsoft-graph","name":"Microsoft 365 and Entra ID","mode":"live read","connection_kind":"microsoft-graph","verification":"Graph response shapes under test; not run against a live tenant",
         "feeds":["users","directory roles (permanent and eligible)","MFA registration","Conditional Access","GDAP relationships","app registrations"],
         "permissions":["User.Read.All","RoleManagement.Read.Directory","Policy.Read.All","Application.Read.All","AuditLog.Read.All","UserAuthenticationMethod.Read.All","DelegatedAdminRelationship.Read.All"],
         "steps":["In the tenant, register an application and grant the application permissions listed, then grant admin consent.","Create a client secret with the shortest lifetime you can rotate.","Run: wrangler secret put ACCESS_SECRET_<NAME> (paste the secret there, never into Basyrix).","Add the connection with the tenant ID, client ID and the secret's name, then press Test."]},
        {"id":"azure-lighthouse","name":"Azure Lighthouse delegations","mode":"live read","connection_kind":"azure-lighthouse","verification":"ARM response shape under test; not run against a live tenant",
         "feeds":["registration assignments and the roles they grant, per managed subscription"],
         "permissions":["Reader on each managed subscription for the app's service principal"],
         "steps":["Use an app registration in the managing tenant and grant it Reader on each delegated subscription.","Store the secret with wrangler secret put ACCESS_SECRET_<NAME>.","Add the connection with the subscription IDs and the customer each belongs to."]},
        {"id":"cipp","name":"CIPP","mode":"live read","connection_kind":"cipp","verification":"Request shape taken from CIPP documentation; unverified against a live CIPP",
         "feeds":["tenants CIPP manages (checked against the blueprint's customers)"],"permissions":["An API client with read access to ListTenants"],
         "steps":["Create a CIPP API client with read-only access.","Store its token with wrangler secret put ACCESS_SECRET_<NAME>.","Add the connection with your CIPP base URL (https, public DNS name only)."],
         "note":"Role templates and group mappings stay a plan to apply in CIPP. Basyrix never writes to CIPP."},
        {"id":"okta","name":"Okta","mode":"live read","connection_kind":"okta","verification":"Request shape taken from Okta documentation; unverified against a live org",
         "feeds":["users and last login","administrators (roles not itemised)"],"permissions":["okta.users.read","okta.roles.read"],
         "steps":["Create a read-only API token or OAuth app.","Store it with wrangler secret put ACCESS_SECRET_<NAME>.","Add the connection with your Okta base URL."],
         "note":"MFA status is not read, so MFA findings are not raised for Okta users."},
        {"id":"snapshot","name":"Pushed snapshot","mode":"push","feeds":["any source you can export as JSON"],"verification":"Under test","steps":["POST the snapshot to /access/v1/posture/snapshots."]},
        {"id":"azure-lighthouse-template","name":"Azure Lighthouse template","mode":"export","feeds":["blueprint"],"verification":"Under test","note":"Subscription template for customer review and deployment."},
        {"id":"secops","name":"Basyrix SecOps","mode":"deliver","feeds":["alerts"],"verification":"Under test against the ingest contract",
         "note":"Findings are sent to SecOps with your own sign-in, so you need SecOps write access. Events carry stable IDs, so a re-run does not duplicate them."},
        {"id":"operate","name":"Basyrix Business Operations","mode":"proposal","feeds":["joiner-mover-leaver"],"verification":"Under test","note":"Returns proposed access for an HR case. Nothing is provisioned."}
    ])
}
