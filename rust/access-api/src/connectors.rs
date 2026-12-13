//! Connector registry: what each identity source can feed, which API permissions it needs, and
//! whether Basyrix reads it live. Nothing here claims a live connection that does not exist.
use serde_json::{json, Value};

pub fn registry() -> Value {
    json!([
        {"id":"entra","name":"Microsoft Entra ID","feeds":["users","roles","conditionalAccess","apps"],"mode":"snapshot",
         "graph_permissions":["User.Read.All","RoleManagement.Read.Directory","Policy.Read.All","Application.Read.All","AuditLog.Read.All"],
         "note":"Read-only Graph permissions. Push the JSON a collector builds to POST /access/v1/posture/snapshots."},
        {"id":"partner-center-gdap","name":"Partner Center GDAP","feeds":["gdap"],"mode":"snapshot",
         "graph_permissions":["DelegatedAdminRelationship.Read.All"],"note":"Relationships, roles, expiry and auto-extend."},
        {"id":"cipp","name":"CIPP","feeds":["blueprint"],"mode":"export-only",
         "note":"Role templates and group mappings are produced as a plan to apply in CIPP. Basyrix does not write to a CIPP instance."},
        {"id":"azure-lighthouse","name":"Azure Lighthouse","feeds":["blueprint"],"mode":"export-only",
         "note":"Subscription ARM template for customer review and deployment."},
        {"id":"okta","name":"Okta","feeds":["users","roles"],"mode":"snapshot","note":"Map users and admin roles into the snapshot shape."},
        {"id":"secops","name":"Basyrix SecOps","feeds":["alerts"],"mode":"export",
         "note":"GET /access/v1/posture/events returns generic-ingest events for POST /siem/v1/ingest/generic."},
        {"id":"operate","name":"Basyrix Business Operations","feeds":["joiner-mover-leaver","change-control"],"mode":"proposal",
         "note":"POST /access/v1/iam/jml returns proposed access for an HR case. Nothing is provisioned."}
    ])
}
