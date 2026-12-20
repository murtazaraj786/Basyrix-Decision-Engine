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
/// Worker secrets by name, plus the optional 32-byte `ACCESS_TOKEN_KEY`. `seal` and `open` use real AES-256-GCM
/// with the same layout as the Worker (nonce, then ciphertext and tag, base64url), so the format is exercised.
#[derive(Default)]
pub struct FakeSecrets(pub BTreeMap<String, String>, pub Option<[u8; 32]>, pub std::cell::Cell<u64>);
impl Secrets for FakeSecrets {
    fn get(&self, name: &str) -> Option<String> {
        self.0.get(name).cloned()
    }
    fn can_seal(&self) -> bool {
        self.1.is_some()
    }
    async fn seal(&self, aad: &str, plain: &str) -> Result<String, Fault> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let key = self.1.ok_or_else(|| Fault::new("no key"))?;
        let n = self.2.get() + 1;
        self.2.set(n);
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&n.to_be_bytes());
        let ct = aes_gcm::Aes256Gcm::new_from_slice(&key)
            .unwrap()
            .encrypt(aes_gcm::Nonce::from_slice(&nonce), Payload { msg: plain.as_bytes(), aad: aad.as_bytes() })
            .map_err(|_| Fault::new("seal"))?;
        let mut out = nonce.to_vec();
        out.extend(ct);
        Ok(access_api::net::b64url(&out))
    }
    async fn open(&self, aad: &str, sealed: &str) -> Result<access_api::net::Opened, Fault> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let bytes = access_api::net::b64_decode(sealed).filter(|b| b.len() > 28).ok_or_else(|| Fault::new("malformed"))?;
        let previous =
            self.0.get("ACCESS_TOKEN_KEY_PREVIOUS").and_then(|k| access_api::net::b64_decode(k)).and_then(|k| <[u8; 32]>::try_from(k).ok());
        for (key, stale) in [(self.1, false), (previous, true)] {
            let Some(key) = key else { continue };
            if let Ok(pt) = aes_gcm::Aes256Gcm::new_from_slice(&key)
                .unwrap()
                .decrypt(aes_gcm::Nonce::from_slice(&bytes[..12]), Payload { msg: &bytes[12..], aad: aad.as_bytes() })
            {
                return Ok(access_api::net::Opened { plain: String::from_utf8(pt).map_err(|_| Fault::new("utf8"))?, stale });
            }
        }
        Err(Fault::new("open"))
    }
}
