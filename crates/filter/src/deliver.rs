//! Delivery once a message is accepted: forward as an MTA, stage it for an API, or both.
//! Design: `docs/design/concepts/delivery/README.md`.

use crate::store::{Directory, Domain};
use edge_mail_core::handoff::{Delivery, STORE_COPY_HEADER};
use edge_mail_core::identity::Keys;
use worker::{Date, Env, ForwardableEmailMessage, Headers, Result};

/// `X-` headers recording the verdict, added on the forward path.
pub type VerdictHeaders = Vec<(&'static str, String)>;

/// What the mail store needs to send feedback for a message (API mode).
pub struct Facts<'a> {
    /// The recipient as received.
    pub rcpt: &'a str,
    pub message_id: &'a str,
    pub keys: Keys,
    /// The gate score, when the message was scored.
    pub score: Option<f64>,
    /// The filter's analysis, passed along for display and debugging.
    pub verdict: &'a serde_json::Value,
}

/// Part of what `forward()` says when a message passes neither SPF nor DKIM.
const UNAUTHENTICATED: &str = "non-authenticated emails cannot be forwarded";

pub async fn deliver(
    message: &ForwardableEmailMessage,
    env: &Env,
    domain: &Domain,
    dir: &Directory,
    raw: &[u8],
    headers: &VerdictHeaders,
    facts: Facts<'_>,
) -> Result<String> {
    match domain.delivery_mode.as_str() {
        "forward" => {
            let copy = if domain.copies_to_store() {
                store_copy(message, env, raw, facts).await
            } else {
                None
            };
            let mut headers = headers.clone();
            if let Some(key) = &copy {
                headers.push((STORE_COPY_HEADER, key.clone()));
            }
            let done = forward(message, domain, &dir.resolved, dir.via_alias, &headers).await;
            settle(done, copy.as_deref())
        }
        "api" => {
            let key = stage(message, env, &dir.resolved, raw, facts).await?;
            Ok(format!("staged {key}"))
        }
        other => Err(worker::Error::RustError(format!(
            "domain {} has unknown delivery mode {other}",
            domain.name
        ))),
    }
}

/// What comes of a message that was forwarded, or not, with the store's copy named by `copy`.
///
/// Cloudflare never forwards mail that passes neither SPF nor DKIM, however often it is
/// tried. Once the store has such a message it is delivered: an error would make the sender
/// retry for days and then report it lost. Any other failure may pass or is ours to put
/// right, so the sender still retries.
fn settle(forwarded: Result<String>, copy: Option<&str>) -> Result<String> {
    match (forwarded, copy) {
        (Ok(done), Some(key)) => Ok(format!("{done}, copy staged {key}")),
        (Err(e), Some(key)) if e.to_string().contains(UNAUTHENTICATED) => Ok(format!(
            "not forwarded (unauthenticated), copy staged {key}"
        )),
        (done, _) => done,
    }
}

/// Where mail for `resolved` goes. In API mode that's the mailbox itself: the domain's
/// `delivery_target` names the store, not an address. In forward mode an alias names its
/// destination outright, and anything else goes through the domain's template
/// (`{local}`, `{domain}`), which may also be a fixed catch-all address.
pub fn destination(domain: &Domain, resolved: &str, via_alias: bool) -> String {
    if via_alias || domain.delivery_mode == "api" {
        return resolved.to_string();
    }
    let (local, dom) = resolved.rsplit_once('@').unwrap_or((resolved, ""));
    domain
        .delivery_target
        .replace("{local}", local)
        .replace("{domain}", dom)
}

/// Forwards to the domain's verified destination. `forward()` doesn't retry a downstream
/// 4xx, so a failure is returned as an error and the caller throws (the sender retries).
async fn forward(
    message: &ForwardableEmailMessage,
    domain: &Domain,
    resolved: &str,
    via_alias: bool,
    headers: &VerdictHeaders,
) -> Result<String> {
    let dest = destination(domain, resolved, via_alias);
    let h = Headers::new();
    for (name, value) in headers {
        let clean: String = value.chars().filter(|c| !c.is_control()).collect();
        h.set(name, &clean)?;
    }
    message
        .forward_with_headers(&dest, &h.0)
        .await
        .map_err(|e| worker::Error::RustError(format!("forward failed: {e:?}")))?;
    Ok(format!("forwarded to {dest}"))
}

/// The mail store's copy of a message that is also forwarded, and its key. It comes first, so
/// the forwarded message can name it: if forwarding then fails and the sender tries again, the
/// store gets a second copy, which it recognises. The other order would forward twice.
///
/// Trouble here never stops the mail. A copy the store misses is found by the later import.
async fn store_copy(
    message: &ForwardableEmailMessage,
    env: &Env,
    raw: &[u8],
    facts: Facts<'_>,
) -> Option<String> {
    // An alias here names where to forward, which the store doesn't know. It has its own
    // aliases, so it gets the address as received.
    let rcpt = facts.rcpt;
    match stage(message, env, rcpt, raw, facts).await {
        Ok(key) => Some(key),
        Err(e) => {
            worker::console_error!("store copy failed for {rcpt}, forwarding anyway: {e}");
            None
        }
    }
}

/// Writes the raw message to R2 `stage/`, queues the API message, and returns the key. The
/// consumer belongs to the storage project.
async fn stage(
    message: &ForwardableEmailMessage,
    env: &Env,
    resolved: &str,
    raw: &[u8],
    facts: Facts<'_>,
) -> Result<String> {
    let now = Date::now().as_millis();
    let key = stage_key(now, facts.verdict["token"].as_str(), facts.rcpt, raw);
    env.bucket("MESSAGES")?
        .put(&key, raw.to_vec())
        .execute()
        .await?;
    let body = Delivery {
        v: 1,
        from: message.from().trim().to_ascii_lowercase(),
        to: resolved.to_string(),
        rcpt: facts.rcpt.to_string(),
        message_id: facts.message_id.to_string(),
        raw_size: raw.len() as u64,
        raw_key: key.clone(),
        received_at: now / 1000,
        keys: facts.keys,
        released: false,
        score: facts.score,
        verdict: facts.verdict.clone(),
    };
    env.queue("DELIVER_QUEUE")?.send(body).await?;
    Ok(key)
}

/// The staged copy's key: the time, the token prefix, and a hash of the recipient and the
/// message. The token is the same for every message from one sender to one recipient, and
/// is absent when there is no challenge, so without the hash two messages in the same
/// millisecond would overwrite each other. The recipient is hashed in because one message
/// to two of our recipients is two Deliveries, each owning its staged copy.
fn stage_key(now_ms: u64, token: Option<&str>, rcpt: &str, raw: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let t = token.map_or("x", |t| &t[..t.len().min(16)]);
    let mut d = Sha256::new();
    d.update(rcpt.as_bytes());
    d.update([0u8]);
    d.update(raw);
    let h = hex::encode(&d.finalize()[..8]);
    format!("stage/{now_ms}-{t}-{h}.eml")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_keys_differ_for_different_messages_in_the_same_millisecond() {
        let a = stage_key(1, Some("abcdef0123456789zz"), "a@x.org", b"one");
        let b = stage_key(1, Some("abcdef0123456789zz"), "a@x.org", b"two");
        assert_ne!(a, b);
        assert!(
            a.starts_with("stage/1-abcdef0123456789-") && a.ends_with(".eml"),
            "{a}"
        );
        assert_eq!(
            a,
            stage_key(1, Some("abcdef0123456789zz"), "a@x.org", b"one"),
            "same message, same key"
        );
    }

    #[test]
    fn one_message_to_two_recipients_gets_two_stage_keys() {
        let a = stage_key(1, None, "a@x.org", b"one");
        let b = stage_key(1, None, "b@x.org", b"one");
        assert_ne!(a, b);
    }

    fn domain(mode: &str, target: &str) -> Domain {
        Domain {
            name: "example.org".into(),
            delivery_mode: mode.into(),
            delivery_target: target.into(),
            filter_mode: "enforce".into(),
            catch_all: 0.0,
            store_copy: 0.0,
        }
    }

    #[test]
    fn api_mode_delivers_to_the_mailbox_not_the_target_name() {
        let d = domain("api", "storage");
        assert_eq!(
            destination(&d, "dan+receipts@example.org", false),
            "dan+receipts@example.org"
        );
        assert_eq!(destination(&d, "dan@example.org", true), "dan@example.org");
    }

    #[test]
    fn only_a_forwarding_domain_with_the_switch_on_copies_to_the_store() {
        let on = |mode: &str, store_copy| {
            Domain {
                store_copy,
                ..domain(mode, "x")
            }
            .copies_to_store()
        };
        assert!(on("forward", 1.0));
        assert!(!on("forward", 0.0));
        assert!(!on("api", 1.0), "the store has it already");
    }

    #[test]
    fn mail_that_can_never_be_forwarded_is_delivered_once_the_store_has_it() {
        let failed = |why: &str| {
            // As `forward` words it.
            Err(worker::Error::RustError(format!(
                "forward failed: Error {{ obj: JsValue(Error: {why}) }}"
            )))
        };
        let refused = "non-authenticated emails cannot be forwarded";
        assert_eq!(
            settle(failed(refused), Some("stage/1")).unwrap(),
            "not forwarded (unauthenticated), copy staged stage/1"
        );
        assert!(settle(failed(refused), None).is_err(), "nobody has it");
        for why in [
            "cannot forward email to same worker",
            "destination address not verified",
            "upstream 451",
        ] {
            assert!(settle(failed(why), Some("stage/1")).is_err(), "{why}");
        }
        let ok = || Ok("forwarded to a@x.org".to_string());
        assert_eq!(
            settle(ok(), Some("stage/1")).unwrap(),
            "forwarded to a@x.org, copy staged stage/1"
        );
        assert_eq!(settle(ok(), None).unwrap(), "forwarded to a@x.org");
    }

    #[test]
    fn forward_mode_uses_the_template_unless_aliased() {
        let d = domain("forward", "{local}@legacy.example.net");
        assert_eq!(
            destination(&d, "dan@example.org", false),
            "dan@legacy.example.net"
        );
        assert_eq!(
            destination(&d, "someone@elsewhere.example", true),
            "someone@elsewhere.example"
        );
    }
}
