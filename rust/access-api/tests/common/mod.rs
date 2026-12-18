#![allow(dead_code)]
use access_api::net::{Net, Outbound, Resp, Secrets};
use basyrix_http::Fault;
use std::cell::RefCell;
use std::collections::BTreeMap;

type Logged = (String, String, Vec<(String, String)>, Option<String>);

/// Canned responses matched by URL prefix (longest wins). Records every request.
#[derive(Default)]
pub struct FakeNet {
    pub routes: RefCell<Vec<(String, u16, String)>>,
    pub log: RefCell<Vec<Logged>>,
}
impl FakeNet {
    pub fn on(&self, prefix: &str, status: u16, body: &str) -> &Self {
        self.routes.borrow_mut().push((prefix.to_owned(), status, body.to_owned()));
        self
    }
    pub fn requests(&self) -> Vec<String> {
        self.log.borrow().iter().map(|(m, u, _, _)| format!("{m} {u}")).collect()
    }
}
impl Net for FakeNet {
    async fn send(&self, o: &Outbound) -> Result<Resp, Fault> {
        self.log.borrow_mut().push((o.method.to_owned(), o.url.clone(), o.headers.clone(), o.body.clone()));
        let routes = self.routes.borrow();
        let best = routes.iter().filter(|(p, _, _)| o.url.starts_with(p.as_str())).max_by_key(|(p, _, _)| p.len());
        match best {
            Some((_, status, body)) => Ok(Resp { status: *status, body: body.clone() }),
            None => Ok(Resp { status: 404, body: "{}".into() }),
        }
    }
}
#[derive(Default)]
pub struct FakeSecrets(pub BTreeMap<String, String>);
impl Secrets for FakeSecrets {
    fn get(&self, name: &str) -> Option<String> {
        self.0.get(name).cloned()
    }
}
