use super::*;
pub const KINDS: &[&str] = &["integration", "detection", "playbook", "dashboard", "parser", "hunt", "policy", "pack", "runbook"];
fn manifest(input: &Value) -> Result<Value, &'static str> {
    let m = input.get("manifest").filter(|m| m.is_object()).ok_or("manifest must be an object")?;
    if m.to_string().len() > 131072 {
        return Err("manifest exceeds 128 KiB");
    }
    if field(m, "name", 120).is_none() || field(m, "license", 80).is_none() {
        return Err("manifest name and license are required");
    }
    if !m.get("schema_version").is_some_and(|v| v == "1.0") {
        return Err("manifest schema_version must be 1.0");
    }
    fn contains_secret(v: &Value) -> bool {
        match v {
            Value::Object(o) => o.iter().any(|(k, v)| {
                let key = k.to_ascii_lowercase().replace(['_', '-'], "");
                let credential =
                    matches!(key.as_str(), "clientsecret" | "privatekey" | "accesstoken" | "apikey" | "password" | "secretkey");
                (credential && v.as_str().is_some_and(|s| !s.is_empty() && !s.starts_with("${secret:") && !s.starts_with("${config:")))
                    || contains_secret(v)
            }),
            Value::Array(a) => a.iter().any(contains_secret),
            _ => false,
        }
    }
    if contains_secret(m) {
        return Err("replace credential values with secret references before publishing");
    }
    Ok(m.clone())
}
fn version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 48
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
        && s.as_bytes()[0].is_ascii_digit()
}
fn item_meta(v: &basyrix_http::Object) -> Value {
    value(v)
}
const SUMMARY:&str="i.id,i.kind,(SELECT name FROM hub_versions WHERE item_id=i.id AND version=i.latest_version) AS name,(SELECT summary FROM hub_versions WHERE item_id=i.id AND version=i.latest_version) AS summary,i.visibility,i.status,i.latest_version,i.updated_ms,i.revision,i.fork_of,p.handle AS creator,p.display_name AS creator_name,(SELECT count(*) FROM hub_stars s WHERE s.item_id=i.id) AS stars";
impl<D: Db, A: Db, C: Crypto, R: Runtime, S: Services> Hub<'_, D, A, C, R, S> {
    pub async fn public(&self, parts: &[&str], query: &str) -> Result<Reply, Fault> {
        match parts {
            ["marketplace"] => {
                let search = parameter(query, "q").chars().take(100).collect::<String>();
                let kind = parameter(query, "kind");
                let offset = parameter(query, "offset").parse::<i64>().unwrap_or(0).clamp(0, 10000);
                let rows=self.app.db.all(&format!("SELECT {SUMMARY} FROM hub_items i JOIN hub_profiles p ON p.subject=i.author WHERE i.visibility='public' AND i.status IN ('community','reviewed') AND i.latest_version IS NOT NULL AND (?='' OR i.kind=?) AND ((SELECT name FROM hub_versions WHERE item_id=i.id AND version=i.latest_version) LIKE ? OR (SELECT summary FROM hub_versions WHERE item_id=i.id AND version=i.latest_version) LIKE ?) ORDER BY i.updated_ms DESC LIMIT 25 OFFSET ?"),&[Bind::text(&kind),Bind::text(&kind),Bind::text(format!("%{search}%")),Bind::text(format!("%{search}%")),Bind::int(offset)]).await?;
                Ok(output(
                    200,
                    json!({"items":rows.iter().map(item_meta).collect::<Vec<_>>(),"next_offset":if rows.len()==25{Some(offset+25)}else{None},"catalog_count":catalog::catalog()["items"].as_array().map_or(0,Vec::len),"kinds":KINDS}),
                ))
            }
            ["creators", handle] => {
                let Some(profile) = self
                    .app
                    .db
                    .first("SELECT handle,display_name,bio,website FROM hub_profiles WHERE handle=?", &[Bind::text(*handle)])
                    .await?
                else {
                    return Ok(Reply::not_found());
                };
                let items=self.app.db.all(&format!("SELECT {SUMMARY} FROM hub_items i JOIN hub_profiles p ON p.subject=i.author WHERE p.handle=? AND i.visibility='public' AND i.status IN ('community','reviewed') AND i.latest_version IS NOT NULL ORDER BY i.updated_ms DESC LIMIT 100"),&[Bind::text(*handle)]).await?;
                Ok(output(200, json!({"profile":value(&profile),"items":items.iter().map(item_meta).collect::<Vec<_>>()})))
            }
            ["items", id] => {
                let Some(item)=self.app.db.first(&format!("SELECT {SUMMARY} FROM hub_items i JOIN hub_profiles p ON p.subject=i.author WHERE i.id=? AND i.visibility='public' AND i.status IN ('community','reviewed') AND i.latest_version IS NOT NULL"),&[Bind::text(*id)]).await?else{return Ok(Reply::not_found())};
                // Public metadata always refers to immutable release content, never a draft edit.
                let versions = self
                    .app
                    .db
                    .all(
                        "SELECT version,digest,changelog,created_ms FROM hub_versions WHERE item_id=? ORDER BY created_ms DESC LIMIT 100",
                        &[Bind::text(*id)],
                    )
                    .await?;
                Ok(output(200, json!({"item":value(&item),"versions":versions.iter().map(value).collect::<Vec<_>>()})))
            }
            ["items", id, "versions", v] => {
                let row=self.app.db.first("SELECT v.version,v.digest,v.manifest,v.changelog,v.created_ms FROM hub_versions v JOIN hub_items i ON i.id=v.item_id WHERE v.item_id=? AND v.version=? AND i.visibility='public' AND i.status IN ('community','reviewed')",&[Bind::text(*id),Bind::text(*v)]).await?;
                Ok(match row {
                    Some(r) => {
                        let mut v = value(&r);
                        v["manifest"] = serde_json::from_str(v["manifest"].as_str().unwrap_or("{}")).unwrap_or(json!({}));
                        output(200, v)
                    }
                    None => Reply::not_found(),
                })
            }
            _ => Ok(Reply::not_found()),
        }
    }
    pub async fn community(&self, a: &AuthContext, method: &str, parts: &[&str], input: &Value) -> Result<Reply, Fault> {
        let now = self.app.rt.now_ms() as i64;
        match (method, parts) {
            ("PUT", ["profile"]) => {
                let Some(handle) = field(input, "handle", 80).filter(|h| slug(h)) else {
                    return Ok(Reply::detail(400, "choose a handle of 3-80 lowercase letters, numbers and hyphens"));
                };
                if matches!(handle, "basyrix" | "official" | "admin" | "support" | "security") && !a.roles.iter().any(|r| r == "admin") {
                    return Ok(Reply::detail(403, "this handle is reserved"));
                }
                let Some(display) = field(input, "display_name", 80) else { return Ok(Reply::detail(400, "display name is required")) };
                let bio = input["bio"].as_str().unwrap_or("");
                let site = input["website"].as_str().unwrap_or("");
                if bio.len() > 2000 || (!site.is_empty() && (!site.starts_with("https://") || site.len() > 240)) {
                    return Ok(Reply::detail(400, "bio or HTTPS website is invalid"));
                }
                let collision = self
                    .app
                    .db
                    .first("SELECT subject FROM hub_profiles WHERE handle=? AND subject!=?", &[Bind::text(handle), Bind::text(&a.subject)])
                    .await?;
                if collision.is_some() {
                    return Ok(Reply::detail(409, "handle is already in use"));
                }
                self.app.db.run("INSERT INTO hub_profiles(subject,handle,display_name,bio,website,created_ms,updated_ms) VALUES(?,?,?,?,?,?,?) ON CONFLICT(subject) DO UPDATE SET handle=excluded.handle,display_name=excluded.display_name,bio=excluded.bio,website=excluded.website,updated_ms=excluded.updated_ms",&[Bind::text(&a.subject),Bind::text(handle),Bind::text(display),Bind::text(bio),Bind::text(site),Bind::int(now),Bind::int(now)]).await?;
                self.audit(a, "profile.updated", handle).await?;
                Ok(output(200, json!({"handle":handle,"url":format!("https://basyrix.com/community/{handle}")})))
            }
            ("GET", ["drafts"]) => {
                let rows=self.app.db.all("SELECT id,kind,name,summary,manifest,visibility,status,latest_version,revision,fork_of,updated_ms FROM hub_items WHERE author=? AND tenant_id=? ORDER BY updated_ms DESC LIMIT 200",&[Bind::text(&a.subject),Bind::text(&a.tenant_id)]).await?;
                Ok(output(200, json!({"items":rows.iter().map(value).collect::<Vec<_>>()})))
            }
            ("GET", ["drafts", id, "versions"]) | ("GET", ["drafts", id, "versions", _]) => {
                if self
                    .app
                    .db
                    .first(
                        "SELECT id FROM hub_items WHERE id=? AND author=? AND tenant_id=?",
                        &[Bind::text(*id), Bind::text(&a.subject), Bind::text(&a.tenant_id)],
                    )
                    .await?
                    .is_none()
                {
                    return Ok(Reply::not_found());
                }
                if let Some(version) = parts.get(3) {
                    let Some(row) = self
                        .app
                        .db
                        .first(
                            "SELECT version,digest,manifest,changelog,created_ms FROM hub_versions WHERE item_id=? AND version=?",
                            &[Bind::text(*id), Bind::text(*version)],
                        )
                        .await?
                    else {
                        return Ok(Reply::not_found());
                    };
                    let mut row = value(&row);
                    row["manifest"] = serde_json::from_str(row["manifest"].as_str().unwrap_or("{}")).unwrap_or(json!({}));
                    return Ok(output(200, row));
                }
                let rows = self
                    .app
                    .db
                    .all(
                        "SELECT version,digest,changelog,created_ms FROM hub_versions WHERE item_id=? ORDER BY created_ms DESC LIMIT 100",
                        &[Bind::text(*id)],
                    )
                    .await?;
                Ok(output(200, json!({"versions":rows.iter().map(value).collect::<Vec<_>>()})))
            }
            ("POST", ["drafts", id, "withdraw"]) => {
                let row=self.app.db.first("UPDATE hub_items SET visibility='private',status='community',updated_ms=?,revision=revision+1 WHERE id=? AND author=? AND tenant_id=? AND status!='removed' RETURNING revision",&[Bind::int(now),Bind::text(*id),Bind::text(&a.subject),Bind::text(&a.tenant_id)]).await?;
                if row.is_none() {
                    return Ok(Reply::not_found());
                }
                self.audit(a, "release.withdrawn", id).await?;
                Ok(output(200, json!({"withdrawn":true,"revision":value(&row.unwrap())["revision"]})))
            }
            ("GET", ["favourites"]) => {
                let rows=self.app.db.all(&format!("SELECT {SUMMARY} FROM hub_items i JOIN hub_profiles p ON p.subject=i.author JOIN hub_stars saved ON saved.item_id=i.id WHERE saved.subject=? AND i.visibility='public' AND i.status IN ('community','reviewed') AND i.latest_version IS NOT NULL ORDER BY saved.created_ms DESC LIMIT 200"),&[Bind::text(&a.subject)]).await?;
                Ok(output(200, json!({"items":rows.iter().map(value).collect::<Vec<_>>()})))
            }
            ("POST", ["drafts"]) => {
                if self.app.db.first("SELECT subject FROM hub_profiles WHERE subject=?", &[Bind::text(&a.subject)]).await?.is_none() {
                    return Ok(Reply::detail(409, "create your community profile first"));
                }
                let Some(kind) = field(input, "kind", 32).filter(|k| KINDS.contains(k)) else {
                    return Ok(Reply::detail(400, "unsupported content kind"));
                };
                let m = match manifest(input) {
                    Ok(m) => m,
                    Err(e) => return Ok(Reply::detail(400, e)),
                };
                let id = self.app.rt.random_uuid();
                let summary = input["summary"].as_str().unwrap_or("").chars().take(500).collect::<String>();
                let visibility = if input["visibility"] == "private" { "private" } else { "draft" };
                let fork = input["fork_of"].as_str().unwrap_or("");
                if !fork.is_empty()
                    && self
                        .app
                        .db
                        .first(
                            "SELECT id FROM hub_items WHERE id=? AND visibility='public' AND status IN ('community','reviewed')",
                            &[Bind::text(fork)],
                        )
                        .await?
                        .is_none()
                {
                    return Ok(Reply::not_found());
                }
                self.app.db.run("INSERT INTO hub_items(id,tenant_id,author,kind,name,summary,manifest,visibility,status,created_ms,updated_ms,fork_of) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",&[Bind::text(&id),Bind::text(&a.tenant_id),Bind::text(&a.subject),Bind::text(kind),Bind::text(m["name"].as_str().unwrap()),Bind::text(summary),Bind::text(m.to_string()),Bind::text(visibility),Bind::text("community"),Bind::int(now),Bind::int(now),Bind::text(fork)]).await?;
                self.audit(a, "draft.created", &id).await?;
                Ok(output(201, json!({"id":id,"revision":1})))
            }
            ("PUT", ["drafts", id]) => {
                let m = match manifest(input) {
                    Ok(m) => m,
                    Err(e) => return Ok(Reply::detail(400, e)),
                };
                let Some(rev) = input["revision"].as_i64() else { return Ok(Reply::detail(400, "current revision is required")) };
                let summary = input["summary"].as_str().unwrap_or("").chars().take(500).collect::<String>();
                let row=self.app.db.first("UPDATE hub_items SET manifest=?,name=?,summary=?,updated_ms=?,revision=revision+1 WHERE id=? AND author=? AND tenant_id=? AND revision=? AND status!='removed' RETURNING revision",&[Bind::text(m.to_string()),Bind::text(m["name"].as_str().unwrap()),Bind::text(summary),Bind::int(now),Bind::text(*id),Bind::text(&a.subject),Bind::text(&a.tenant_id),Bind::int(rev)]).await?;
                Ok(match row {
                    Some(r) => output(200, value(&r)),
                    None => Reply::detail(409, "draft changed or is unavailable"),
                })
            }
            ("POST", ["drafts", id, "publish"]) => {
                let Some(v) = field(input, "version", 48).filter(|v| version(v)) else {
                    return Ok(Reply::detail(400, "a release version is required"));
                };
                let Some(row) = self
                    .app
                    .db
                    .first(
                        "SELECT manifest,revision FROM hub_items WHERE id=? AND author=? AND tenant_id=? AND status!='removed'",
                        &[Bind::text(*id), Bind::text(&a.subject), Bind::text(&a.tenant_id)],
                    )
                    .await?
                else {
                    return Ok(Reply::not_found());
                };
                let row = value(&row);
                let Some(rev) = input["revision"].as_i64().filter(|r| Some(*r) == row["revision"].as_i64()) else {
                    return Ok(Reply::detail(409, "reload the current draft revision before publishing"));
                };
                let raw = row["manifest"].as_str().unwrap_or("{}");
                let digest = self.app.crypto.sha256_hex(raw).await?;
                if self
                    .app
                    .db
                    .first("SELECT version FROM hub_versions WHERE item_id=? AND version=?", &[Bind::text(*id), Bind::text(v)])
                    .await?
                    .is_some()
                {
                    return Ok(Reply::detail(409, "release versions are immutable; choose a new version"));
                }
                let changes = input["changelog"].as_str().unwrap_or("").chars().take(2000).collect::<String>();
                // Release capture is conditional on the draft revision. The pointer changes only
                // when that exact immutable release exists, so concurrent edits cannot publish it.
                self.app.db.run("INSERT OR IGNORE INTO hub_versions(item_id,version,digest,manifest,name,summary,changelog,created_ms) SELECT id,?,?,manifest,name,summary,?,? FROM hub_items WHERE id=? AND author=? AND tenant_id=? AND revision=? AND status!='removed'",&[Bind::text(v),Bind::text(&digest),Bind::text(changes),Bind::int(now),Bind::text(*id),Bind::text(&a.subject),Bind::text(&a.tenant_id),Bind::int(rev)]).await?;
                let visibility = if input["visibility"] == "private" { "private" } else { "public" };
                let row=self.app.db.first("UPDATE hub_items SET latest_version=?,visibility=?,status='community',updated_ms=?,revision=revision+1 WHERE id=? AND author=? AND tenant_id=? AND revision=? AND EXISTS(SELECT 1 FROM hub_versions v WHERE v.item_id=hub_items.id AND v.version=? AND v.digest=?) RETURNING revision",&[Bind::text(v),Bind::text(visibility),Bind::int(now),Bind::text(*id),Bind::text(&a.subject),Bind::text(&a.tenant_id),Bind::int(rev),Bind::text(v),Bind::text(&digest)]).await?;
                if row.is_none() {
                    return Ok(Reply::detail(409, "draft changed during release; reload it"));
                }
                self.audit(a, "release.published", id).await?;
                Ok(output(
                    201,
                    json!({"id":id,"version":v,"digest":digest,"trust":"community","visibility":visibility,"revision":value(&row.unwrap())["revision"]}),
                ))
            }
            ("POST", ["items", id, "star"]) => {
                if self.app.db.first("SELECT id FROM hub_items WHERE id=? AND visibility='public' AND status IN ('community','reviewed') AND latest_version IS NOT NULL",&[Bind::text(*id)]).await?.is_none(){return Ok(Reply::not_found());}
                if input["starred"] == false {
                    self.app
                        .db
                        .run("DELETE FROM hub_stars WHERE item_id=? AND subject=?", &[Bind::text(*id), Bind::text(&a.subject)])
                        .await?;
                } else {
                    self.app
                        .db
                        .run(
                            "INSERT OR IGNORE INTO hub_stars(item_id,subject,created_ms) VALUES(?,?,?)",
                            &[Bind::text(*id), Bind::text(&a.subject), Bind::int(now)],
                        )
                        .await?;
                }
                Ok(output(200, json!({"saved":true})))
            }
            ("GET", ["installed"]) => {
                let rows=self.app.db.all("SELECT item_id,version,digest,installed_by,created_ms FROM hub_installs WHERE tenant_id=? ORDER BY created_ms DESC LIMIT 200",&[Bind::text(&a.tenant_id)]).await?;
                Ok(output(200, json!({"items":rows.iter().map(value).collect::<Vec<_>>()})))
            }
            ("POST", ["items", id, "install"]) => {
                if !paid(a) {
                    return Ok(Reply::detail(403, "workspace installation requires a paid entitlement"));
                }
                let Some(v) = field(input, "version", 48) else { return Ok(Reply::detail(400, "choose an exact version")) };
                let Some(row)=self.app.db.first("SELECT v.digest,i.kind FROM hub_versions v JOIN hub_items i ON i.id=v.item_id WHERE v.item_id=? AND v.version=? AND i.status IN ('community','reviewed') AND (i.visibility='public' OR (i.tenant_id=? AND i.author=?))",&[Bind::text(*id),Bind::text(v),Bind::text(&a.tenant_id),Bind::text(&a.subject)]).await?else{return Ok(Reply::not_found())};
                let row = value(&row);
                if input["digest"] != row["digest"] || input["confirm_permissions"] != true {
                    return Ok(Reply::detail(409, "review this exact release digest and its permissions before installing"));
                }
                self.app.db.run("INSERT INTO hub_installs(tenant_id,item_id,version,digest,installed_by,created_ms) VALUES(?,?,?,?,?,?) ON CONFLICT(tenant_id,item_id) DO UPDATE SET version=excluded.version,digest=excluded.digest,installed_by=excluded.installed_by,created_ms=excluded.created_ms",&[Bind::text(&a.tenant_id),Bind::text(*id),Bind::text(v),Bind::text(row["digest"].as_str().unwrap()),Bind::text(&a.subject),Bind::int(now)]).await?;
                self.audit(a, "release.installed", id).await?;
                Ok(output(201, json!({"installed":true,"execution":"content reference only; no downloaded code is executed","version":v})))
            }
            ("DELETE", ["installed", id]) => {
                if !paid(a) {
                    return Ok(Reply::detail(403, "workspace installation requires a paid entitlement"));
                }
                self.app
                    .db
                    .run(
                        "DELETE FROM hub_installs WHERE tenant_id=? AND item_id=? AND (installed_by=? OR ?=1)",
                        &[Bind::text(&a.tenant_id), Bind::text(*id), Bind::text(&a.subject), Bind::int(i64::from(admin(a)))],
                    )
                    .await?;
                self.audit(a, "release.uninstalled", id).await?;
                Ok(output(200, json!({"removed":true})))
            }
            ("POST", ["items", id, "report"]) => {
                let Some(reason) = field(input, "reason", 1000) else { return Ok(Reply::detail(400, "report reason is required")) };
                self.app
                    .db
                    .run(
                        "INSERT INTO hub_reports(id,item_id,reporter,reason,status,created_ms) VALUES(?,?,?,?,?,?)",
                        &[
                            Bind::text(self.app.rt.random_uuid()),
                            Bind::text(*id),
                            Bind::text(&a.subject),
                            Bind::text(reason),
                            Bind::text("open"),
                            Bind::int(now),
                        ],
                    )
                    .await?;
                Ok(output(202, json!({"reported":true})))
            }
            ("GET", ["moderation"]) if a.roles.iter().any(|r| r == "admin") => {
                let rows=self.app.db.all("SELECT i.id,i.name,i.kind,i.status,i.latest_version,p.handle AS creator,v.digest,(SELECT count(*) FROM hub_reports r WHERE r.item_id=i.id AND r.status='open') AS reports FROM hub_items i JOIN hub_profiles p ON p.subject=i.author JOIN hub_versions v ON v.item_id=i.id AND v.version=i.latest_version WHERE i.visibility='public' ORDER BY reports DESC,i.updated_ms DESC LIMIT 100",&[]).await?;
                Ok(output(200, json!({"items":rows.iter().map(value).collect::<Vec<_>>()})))
            }
            ("GET", ["moderation", id]) if a.roles.iter().any(|r| r == "admin") => {
                let Some(item)=self.app.db.first("SELECT i.id,i.name,i.summary,i.status,i.latest_version,v.digest,v.manifest FROM hub_items i JOIN hub_versions v ON v.item_id=i.id AND v.version=i.latest_version WHERE i.id=? AND i.visibility='public'",&[Bind::text(*id)]).await? else{return Ok(Reply::not_found())};
                let reports = self
                    .app
                    .db
                    .all(
                        "SELECT id,reason,created_ms FROM hub_reports WHERE item_id=? AND status='open' ORDER BY created_ms DESC LIMIT 100",
                        &[Bind::text(*id)],
                    )
                    .await?;
                let history=self.app.db.all("SELECT version,digest,status,reason,applied,at_ms FROM hub_moderation WHERE item_id=? ORDER BY at_ms DESC LIMIT 100",&[Bind::text(*id)]).await?;
                let mut item = value(&item);
                item["manifest"] = serde_json::from_str(item["manifest"].as_str().unwrap_or("{}")).unwrap_or(json!({}));
                Ok(output(
                    200,
                    json!({"item":item,"reports":reports.iter().map(value).collect::<Vec<_>>(),"history":history.iter().map(value).collect::<Vec<_>>()}),
                ))
            }
            ("POST", ["moderation", id]) if a.roles.iter().any(|r| r == "admin") => {
                let status = match input["status"].as_str() {
                    Some("reviewed") => "reviewed",
                    Some("removed") => "removed",
                    Some("community") => "community",
                    _ => return Ok(Reply::detail(400, "choose reviewed, community or removed")),
                };
                let Some(reason) = field(input, "reason", 1000) else { return Ok(Reply::detail(400, "moderation reason is required")) };
                let (Some(version), Some(digest)) = (field(input, "version", 48), field(input, "digest", 64)) else {
                    return Ok(Reply::detail(400, "review an exact release version and digest"));
                };
                if self.app.db.first("SELECT i.id FROM hub_items i JOIN hub_versions v ON v.item_id=i.id AND v.version=i.latest_version WHERE i.id=? AND i.visibility='public' AND v.version=? AND v.digest=?",&[Bind::text(*id),Bind::text(version),Bind::text(digest)]).await?.is_none(){return Ok(Reply::detail(409,"public release changed; reload it before reviewing"));}
                let decision = self.app.rt.random_uuid();
                self.app
                    .db
                    .run(
                        "INSERT INTO hub_moderation(id,item_id,version,digest,actor,status,reason,at_ms) VALUES(?,?,?,?,?,?,?,?)",
                        &[
                            Bind::text(&decision),
                            Bind::text(*id),
                            Bind::text(version),
                            Bind::text(digest),
                            Bind::text(&a.subject),
                            Bind::text(status),
                            Bind::text(reason),
                            Bind::int(now),
                        ],
                    )
                    .await?;
                let changed=self.app.db.first("UPDATE hub_items SET status=?,updated_ms=?,revision=revision+1 WHERE id=? AND visibility='public' AND latest_version=? AND EXISTS(SELECT 1 FROM hub_versions v WHERE v.item_id=hub_items.id AND v.version=? AND v.digest=?) RETURNING id",&[Bind::text(status),Bind::int(now),Bind::text(*id),Bind::text(version),Bind::text(version),Bind::text(digest)]).await?;
                if changed.is_none() {
                    return Ok(Reply::detail(409, "release changed during review; decision was not applied"));
                }
                self.app.db.run("UPDATE hub_moderation SET applied=1 WHERE id=?", &[Bind::text(&decision)]).await?;
                self.app.db.run("UPDATE hub_reports SET status='closed' WHERE item_id=?", &[Bind::text(*id)]).await?;
                self.audit(a, &format!("moderation.{status}"), id).await?;
                Ok(output(200, json!({"status":status,"version":version,"digest":digest})))
            }
            _ => Ok(Reply::not_found()),
        }
    }
}
