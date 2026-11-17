//! Native KQL stays on the customer's Azure Monitor workspace, under its own app permissions.
//! This does not reinterpret Kusto using the local D1 subset or ingest cloud results implicitly.
use super::*;
impl<D: Db, A: Db, C: Crypto, R: Runtime, S: Services> Hub<'_, D, A, C, R, S> {
    pub async fn azure_query(&self, a: &AuthContext, input: &Value) -> Result<Reply, Fault> {
        let Some(id) = field(input, "connection_id", 80) else { return Ok(Reply::detail(400, "choose an Azure connection")) };
        let Some(row) = self.connection(a, id).await?.filter(|r| r["provider"] == "azure-sentinel") else { return Ok(Reply::not_found()) };
        if !matches!(row["status"].as_str(), Some("ready" | "enabled")) || !self.owner_active(&row, true).await? {
            return Ok(Reply::detail(409, "test an active Azure connection first"));
        }
        let config: Value = serde_json::from_str(row["config"].as_str().unwrap_or("{}")).unwrap_or(json!({}));
        let workspace = config["workspace_id"].as_str().unwrap_or("");
        if !connectors::uuid(workspace) {
            return Ok(Reply::detail(409, "create an Azure connection with the Log Analytics workspace GUID and query read permissions"));
        }
        let Some(query) = input["query"].as_str().filter(|q| !q.trim().is_empty() && q.len() <= 16384 && !q.trim_start().starts_with('.'))
        else {
            return Ok(Reply::detail(400, "use a KQL query of at most 16 KiB; management commands are not accepted"));
        };
        let now = self.app.rt.now_ms() as i64;
        let (Some(start), Some(end)) = (input["start_ms"].as_i64(), input["end_ms"].as_i64()) else {
            return Ok(Reply::detail(400, "provide the UTC search window"));
        };
        if start < now - 604800000 || end > now + 60000 || end.min(now) <= start {
            return Ok(Reply::detail(400, "choose a window within the past seven days"));
        }
        if !crate::store::budget(self.app.db, &a.tenant_id, "azure-query", now / 60000, 1, 60).await? {
            return Ok(Reply::detail(429, "Azure query limit reached"));
        }
        let secrets = self.secrets(&row).await?;
        let token = self.microsoft_token(&config, &secrets, "https://api.loganalytics.io/.default").await?;
        let date = |ms| self.services.operation("date", json!({"ms":ms}));
        let start_iso = date(start).await?;
        let end_iso = date(end.min(now)).await?;
        let span = format!("{}/{}", start_iso.as_str().unwrap_or(""), end_iso.as_str().unwrap_or(""));
        let response = match self
            .http(
                "POST",
                &format!("https://api.loganalytics.azure.com/v1/workspaces/{workspace}/query"),
                vec![("authorization".into(), format!("Bearer {token}")), ("prefer".into(), "wait=10".into())],
                json!({"query":query,"timespan":span}),
            )
            .await
        {
            Ok(r) => r,
            Err(_) => {
                return Ok(Reply::detail(
                    422,
                    "Azure query failed, timed out or exceeded the response budget. Check query permissions and narrow the query.",
                ))
            }
        };
        let body: Value = serde_json::from_str(&response.body).map_err(|_| Fault::new("Azure query response invalid"))?;
        let Some(table) =
            body["tables"].as_array().and_then(|tables| tables.iter().find(|t| t["name"] == "PrimaryResult").or(tables.first()))
        else {
            return Ok(Reply::detail(422, "Azure did not return a result table"));
        };
        let Some(columns) = table["columns"].as_array().filter(|c| c.len() <= 100) else {
            return Ok(Reply::detail(422, "Azure result exceeds 100 columns"));
        };
        let names = columns.iter().map(|c| c["name"].as_str().unwrap_or("").chars().take(128).collect::<String>()).collect::<Vec<_>>();
        let Some(records) = table["rows"].as_array() else { return Ok(Reply::detail(422, "Azure result rows invalid")) };
        let mut rows = vec![];
        let mut bytes = 0;
        let mut truncated = records.len() > 1000 || !body["error"].is_null();
        for record in records.iter().take(1000) {
            let Some(values) = record.as_array() else { return Ok(Reply::detail(422, "Azure row format invalid")) };
            let object: serde_json::Map<String, Value> =
                names.iter().enumerate().map(|(i, name)| (name.clone(), values.get(i).cloned().unwrap_or(Value::Null))).collect();
            let row = Value::Object(object);
            bytes += row.to_string().len();
            if bytes > 1_900_000 {
                truncated = true;
                break;
            }
            rows.push(row);
        }
        self.audit(a, "query.azure", id).await?;
        Ok(output(
            200,
            json!({"columns":names,"rows":rows,"truncated":truncated,"elapsed_ms":self.app.rt.now_ms()-now as f64,"dialect":"azure-native-kql","connection_id":id,"window":{"start_ms":start,"end_ms":end.min(now)},"note":"Query executed by Azure under the customer application's Azure permissions. Results are not ingested or promoted automatically."}),
        ))
    }
}
