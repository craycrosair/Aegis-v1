// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Aelo through the real engine, against a local model server that speaks the
//! OpenAI chat API: model settings and keys, the cloud gate, tools reading the
//! project, an action card that sends nothing until approved, approval bound
//! to the digest shown, and the result going back to the model.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods
)]

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use aegis_ca::{Keyring, MemoryKeyring};
use aegis_core::Aegis;
use aegis_model::{
    AiActionKind, AiActionState, AiModelInput, AiProviderKind, AiRoute, ChatContext, ChatRole,
    ErrorCode, HostKind, ProjectId, RuleAction, ScopeRuleInput, UpstreamCredentialChange,
    UpstreamHostMatch, UpstreamKind, UpstreamProxyInput, UpstreamRuleInput,
};
use aegis_net::{Egress, Resolver, RootCertStore};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug)]
struct Loopback;

impl Resolver for Loopback {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async { Ok(vec![IpAddr::from([127, 0, 0, 1])]) })
    }
}

/// A server that records each request and answers with the next scripted
/// status and body.
struct Scripted {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

async fn read_request(stream: &mut tokio::net::TcpStream) -> String {
    let mut data = Vec::new();
    let mut buf = [0_u8; 8192];
    let head_end = loop {
        let n = stream.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            return String::from_utf8_lossy(&data).into_owned();
        }
        data.extend_from_slice(&buf[..n]);
        if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&data[..head_end]).to_ascii_lowercase();
    let length: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .map_or(0, |v| v.trim().parse().unwrap());
    while data.len() < head_end + length {
        let n = stream.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&data).into_owned()
}

async fn scripted(answers: Vec<(u16, String, &'static str)>) -> Scripted {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    let answers = Arc::new(Mutex::new(answers.into_iter()));
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let record = record.clone();
            let answers = answers.clone();
            tokio::spawn(async move {
                let request = read_request(&mut stream).await;
                record.lock().unwrap().push(request);
                let (status, body, kind) = answers.lock().unwrap().next().unwrap_or((
                    500,
                    "{}".to_owned(),
                    "application/json",
                ));
                let answer = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
            });
        }
    });
    Scripted { port, seen }
}

impl Scripted {
    fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }

    fn bodies(&self) -> Vec<Value> {
        self.requests()
            .iter()
            .map(|r| serde_json::from_str(r.split_once("\r\n\r\n").unwrap().1).unwrap())
            .collect()
    }
}

fn text(content: &str) -> (u16, String, &'static str) {
    (
        200,
        json!({"choices": [{"message": {"role": "assistant", "content": content}}]}).to_string(),
        "application/json",
    )
}

fn tool(id: &str, name: &str, arguments: &Value) -> (u16, String, &'static str) {
    (
        200,
        json!({"choices": [{"message": {"role": "assistant", "content": null, "tool_calls": [
            {"id": id, "type": "function", "function": {"name": name, "arguments": arguments.to_string()}}
        ]}}]})
        .to_string(),
        "application/json",
    )
}

fn engine(dir: &std::path::Path, keyring: Arc<MemoryKeyring>) -> Aegis {
    let egress = Egress::new(Arc::new(Loopback), RootCertStore::empty(), Vec::new()).unwrap();
    Aegis::open_with(dir, keyring, Ok(Arc::new(egress)))
}

fn lab(host: &str) -> ScopeRuleInput {
    ScopeRuleInput {
        action: RuleAction::Include,
        scheme: None,
        host_kind: HostKind::Exact,
        host: host.to_owned(),
        port: None,
        path_prefix: None,
        allow_private: true,
        note: None,
    }
}

fn model(name: &str, kind: AiProviderKind, base_url: String, key: Option<&str>) -> AiModelInput {
    AiModelInput {
        id: None,
        name: name.to_owned(),
        kind,
        base_url,
        model: "test-model".to_owned(),
        api_key: key.map(str::to_owned),
        clear_key: false,
    }
}

fn project(aegis: &Aegis) -> ProjectId {
    aegis.create_project("Aelo test").unwrap().id
}

#[tokio::test]
async fn with_no_model_aelo_says_how_to_add_one() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    let view = aegis.ai_chat_send(&id, "hi".into(), None).await.unwrap();
    let last = view.entries.last().unwrap();
    assert_eq!(last.role, ChatRole::Notice);
    assert!(last.text.contains("Models and access"));
}

#[tokio::test]
async fn keys_stay_in_the_keyring_and_cloud_models_need_the_project_to_allow_them() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let aegis = engine(dir.path(), keyring.clone());
    let id = project(&aegis);

    // Plain http to a public name is refused; https to it is a cloud model.
    let refused = aegis
        .ai_model_save(model(
            "x",
            AiProviderKind::OpenaiCompatible,
            "http://models.example/v1".into(),
            None,
        ))
        .await
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::InvalidInput);

    let settings = aegis
        .ai_model_save(model(
            "Cloud",
            AiProviderKind::OpenaiCompatible,
            "https://models.example/v1".into(),
            Some("sk-secret-value"),
        ))
        .await
        .unwrap();
    let cloud = &settings.models[0];
    assert!(cloud.has_key && !cloud.local);
    assert_eq!(settings.active.as_deref(), Some(cloud.id.as_str()));
    let stored = std::fs::read_to_string(dir.path().join("ai.json")).unwrap();
    assert!(!stored.contains("sk-secret-value"));
    assert_eq!(
        &*keyring.fetch(&cloud.id).await.unwrap(),
        b"sk-secret-value"
    );

    // Not allowed for this project: nothing is sent, the chat says why.
    let view = aegis.ai_chat_send(&id, "hello".into(), None).await.unwrap();
    let last = view.entries.last().unwrap();
    assert_eq!(last.role, ChatRole::Notice);
    assert!(last.text.contains("cloud model"));
    assert!(!view.cloud_allowed);
    assert!(aegis.ai_set_cloud_allowed(&id, true).unwrap().cloud_allowed);

    // A model on the network is not on this machine: the same rule (T-15).
    let near = aegis
        .ai_model_save(model(
            "Near",
            AiProviderKind::OpenaiCompatible,
            "http://192.168.77.9:8000/v1".into(),
            None,
        ))
        .await
        .unwrap();
    let near = near.models.iter().find(|m| m.name == "Near").unwrap();
    assert!(!near.local);
    aegis.ai_set_cloud_allowed(&id, false).unwrap();
    aegis.ai_set_active(&near.id).unwrap();
    let view = aegis.ai_chat_send(&id, "hello".into(), None).await.unwrap();
    assert!(
        view.entries
            .last()
            .unwrap()
            .text
            .contains("Near is a cloud model")
    );
    aegis.ai_model_delete(&near.id).await.unwrap();
    aegis.ai_set_active(&cloud.id).unwrap();

    // Clearing the key removes it from the keyring.
    let mut change = model(
        "Cloud",
        AiProviderKind::OpenaiCompatible,
        "https://models.example/v1".into(),
        None,
    );
    change.id = Some(cloud.id.clone());
    change.clear_key = true;
    let settings = aegis.ai_model_save(change).await.unwrap();
    assert!(!settings.models[0].has_key);
    assert!(keyring.fetch(&cloud.id).await.is_err());

    // Deleting the active model leaves none.
    let settings = aegis.ai_model_delete(&cloud.id).await.unwrap();
    assert!(settings.models.is_empty() && settings.active.is_none());

    // A key with no keyring running is refused, not written to a file.
    let dir2 = tempfile::tempdir().unwrap();
    let aegis2 = engine(dir2.path(), Arc::new(MemoryKeyring::unavailable()));
    let refused = aegis2
        .ai_model_save(model(
            "Cloud",
            AiProviderKind::OpenaiCompatible,
            "https://models.example/v1".into(),
            Some("sk-x"),
        ))
        .await
        .unwrap_err();
    assert!(refused.message.contains("keyring"));
}

#[tokio::test]
async fn aelo_reads_the_project_and_sends_only_what_the_operator_approves() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    aegis.add_rule(&id, &lab("app.test")).unwrap();

    let target = scripted(vec![(200, "admin panel".to_owned(), "text/plain")]).await;
    let target_url = format!("http://app.test:{}", target.port);
    let request = "GET /admin HTTP/1.1\nHost: app.test\n";
    let model_server = scripted(vec![
        tool("c1", "get_project", &json!({})),
        tool(
            "c2",
            "propose_request",
            &json!({"target": target_url, "request": request, "why": "Check whether /admin is open"}),
        ),
        text("The /admin page answered 200 without a login: access control is missing."),
    ])
    .await;
    let settings = aegis
        .ai_model_save(model(
            "Local",
            AiProviderKind::Ollama,
            format!("http://127.0.0.1:{}/v1", model_server.port),
            None,
        ))
        .await
        .unwrap();
    assert!(settings.models[0].local);

    let context = ChatContext {
        tool: "repeater".into(),
        exchange_id: None,
        request_text: Some("GET / HTTP/1.1\r\nHost: app.test\r\nCookie: sid=s3cr3t\r\n\r\n".into()),
        target: Some(target_url.clone()),
    };
    let view = aegis
        .ai_chat_send(&id, "Is the admin page protected?".into(), Some(context))
        .await
        .unwrap();
    assert!(!view.busy);
    // The model got the project through its tool, and the editor's request.
    // It is not asked again while the card waits (UR-2).
    let bodies = model_server.bodies();
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0]["model"], "test-model");
    let tools: Vec<&str> = bodies[0]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["function"]["name"].as_str().unwrap())
        .collect();
    assert!(tools.contains(&"propose_request") && tools.contains(&"search_history"));
    let seen_by_model = bodies[1].to_string();
    assert!(seen_by_model.contains("app.test"));
    // Even a local model sees a reference, never the cookie.
    assert!(!bodies[0].to_string().contains("s3cr3t"));
    assert!(bodies[0].to_string().contains("sid={{secret:"));

    // Nothing reached the target yet; there is a card.
    assert!(target.requests().is_empty());
    let card = view
        .entries
        .iter()
        .find_map(|e| e.action.clone())
        .expect("an action card");
    assert_eq!(card.kind, AiActionKind::SendRequest);
    assert_eq!(card.state, AiActionState::Pending);
    assert!(
        card.detail
            .starts_with("GET /admin HTTP/1.1\r\nHost: app.test\r\n")
    );
    assert_eq!(
        view.entries.last().unwrap().text,
        "Aelo is waiting for your decision on the card above, then goes on."
    );

    // An approval naming other content is refused and sends nothing.
    let wrong = aegis
        .ai_action_decide(&id, card.id, "0".repeat(64).as_str(), true)
        .await
        .unwrap_err();
    assert_eq!(wrong.code, ErrorCode::ApprovalRequired);
    assert!(target.requests().is_empty());

    // Approved: sent once, recorded, and Aelo reads the result.
    let view = aegis
        .ai_action_decide(&id, card.id, &card.digest, true)
        .await
        .unwrap();
    let sent = target.requests();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].starts_with("GET /admin HTTP/1.1\r\n"));
    let done = view
        .entries
        .iter()
        .find_map(|e| e.action.clone().filter(|a| a.id == card.id))
        .unwrap();
    assert_eq!(done.state, AiActionState::Done);
    assert!(done.outcome.unwrap().starts_with("HTTP 200"));
    let exchange = done.exchange_id.unwrap();
    assert_eq!(aegis.exchange(&id, exchange).unwrap().row.status, Some(200));
    assert!(model_server.bodies()[2].to_string().contains("admin panel"));
    assert!(view.entries.last().unwrap().text.contains("access control"));

    // Deciding twice does nothing.
    let again = aegis
        .ai_action_decide(&id, card.id, &card.digest, true)
        .await
        .unwrap_err();
    assert_eq!(again.code, ErrorCode::InvalidInput);
    assert_eq!(target.requests().len(), 1);
}

/// UR-2: Aelo queues requests, waits, and goes on when the last card is
/// decided, with every decision; waiting uses no steps and holds nothing up.
#[tokio::test]
async fn aelo_waits_for_every_card_and_then_goes_on() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    aegis.add_rule(&id, &lab("app.test")).unwrap();
    let target = scripted(vec![
        (200, "first page".to_owned(), "text/plain"),
        (200, "second page".to_owned(), "text/plain"),
    ])
    .await;
    let propose = |call: &str, path: &str| {
        tool(
            call,
            "propose_request",
            &json!({"target": format!("http://app.test:{}", target.port),
                    "request": format!("GET {path} HTTP/1.1\nHost: app.test\n")}),
        )
    };
    // More rounds than the step limit: each decision starts a fresh count.
    let mut answers: Vec<_> = (0..9).map(|n| propose(&format!("c{n}"), "/a")).collect();
    answers.push(text("Finished."));
    let model_server = scripted(answers).await;
    aegis
        .ai_model_save(model(
            "Local",
            AiProviderKind::Ollama,
            format!("http://127.0.0.1:{}/v1", model_server.port),
            None,
        ))
        .await
        .unwrap();
    let pending = || {
        let view = aegis.ai_chat(&id).unwrap();
        view.entries
            .iter()
            .filter_map(|e| e.action.clone())
            .filter(|a| a.state == AiActionState::Pending)
            .collect::<Vec<_>>()
    };
    let view = aegis.ai_chat_send(&id, "try".into(), None).await.unwrap();
    assert!(!view.busy, "the operator can write while Aelo waits");
    assert_eq!(model_server.bodies().len(), 1);
    assert!(target.requests().is_empty(), "nothing is sent unasked");
    // A question meanwhile brings a second card; the first still waits.
    aegis.ai_chat_send(&id, "and?".into(), None).await.unwrap();
    let cards = pending();
    assert_eq!(cards.len(), 2);
    let view = aegis
        .ai_action_decide(&id, cards[0].id, &cards[0].digest, true)
        .await
        .unwrap();
    assert_eq!(model_server.bodies().len(), 2, "one card is still open");
    assert_eq!(target.requests().len(), 1);
    assert!(!view.busy);
    // The last decision, a rejection, lets it go on with both results.
    aegis
        .ai_action_decide(&id, cards[1].id, &cards[1].digest, false)
        .await
        .unwrap();
    let bodies = model_server.bodies();
    assert_eq!(bodies.len(), 3);
    let told = bodies[2].to_string();
    assert!(told.contains("first page"), "{told}");
    assert!(told.contains("the operator rejected action"), "{told}");
    for _ in 0..7 {
        let card = pending().remove(0);
        aegis
            .ai_action_decide(&id, card.id, &card.digest, false)
            .await
            .unwrap();
    }
    let view = aegis.ai_chat(&id).unwrap();
    assert_eq!(view.entries.last().unwrap().text, "Finished.");
    assert!(!view.entries.iter().any(|e| e.text.contains("steps")));
    assert_eq!(target.requests().len(), 1);
}

#[tokio::test]
async fn an_approved_send_outside_the_scope_is_still_refused() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    let model_server = scripted(vec![
        tool(
            "c1",
            "propose_request",
            &json!({"target": "http://elsewhere.test", "request": "GET / HTTP/1.1\nHost: elsewhere.test\n"}),
        ),
        text("Queued."),
    ])
    .await;
    // Plain http to a name that is not this machine is refused.
    let refused = aegis
        .ai_model_save(model(
            "Remote",
            AiProviderKind::OpenaiCompatible,
            format!("http://models.lan:{}/v1", model_server.port),
            None,
        ))
        .await
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::InvalidInput);
    aegis
        .ai_model_save(model(
            "Lab",
            AiProviderKind::OpenaiCompatible,
            format!("http://127.0.0.1:{}/v1", model_server.port),
            None,
        ))
        .await
        .unwrap();
    let view = aegis.ai_chat_send(&id, "look".into(), None).await.unwrap();
    let card = view.entries.iter().find_map(|e| e.action.clone()).unwrap();
    assert!(card.detail.contains("not in scope"));
    let view = aegis
        .ai_action_decide(&id, card.id, &card.digest, true)
        .await
        .unwrap();
    let decided = view
        .entries
        .iter()
        .find_map(|e| e.action.clone().filter(|a| a.id == card.id))
        .unwrap();
    assert_eq!(decided.state, AiActionState::Failed);

    aegis.ai_chat_clear(&id).unwrap();
    assert!(aegis.ai_chat(&id).unwrap().entries.is_empty());
}

#[tokio::test]
async fn agents_see_only_the_shared_project_redacted_and_can_only_propose() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    let other = aegis.create_project("Not shared").unwrap().id;
    aegis.add_rule(&id, &lab("app.test")).unwrap();
    let target = scripted(vec![(200, "hello".to_owned(), "text/plain")]).await;
    let target_url = format!("http://app.test:{}", target.port);

    // Nothing is shared yet.
    let none = aegis.agent(None).project().await.unwrap_err();
    assert_eq!(none.code, ErrorCode::NoSharedProject);
    assert_eq!(aegis.agent(None).status().shared_project, None);

    aegis.agent_share(Some(id.clone())).unwrap();
    assert_eq!(
        aegis.agent(None).status().shared_project.as_deref(),
        Some("Aelo test")
    );
    assert!(
        aegis
            .agent(None)
            .project()
            .await
            .unwrap()
            .contains("app.test")
    );
    assert!(
        aegis
            .agent(None)
            .check_scope(format!("{target_url}/x"))
            .await
            .unwrap()
            .starts_with("In scope")
    );

    // A proposal is a card; nothing is sent until the operator approves.
    let request = "GET /p HTTP/1.1\nHost: app.test\nCookie: sid=agent\n";
    let reply = aegis
        .agent(None)
        .propose(
            target_url.clone(),
            request.into(),
            Some("probe".into()),
            false,
        )
        .await
        .unwrap();
    assert!(reply.contains("waiting for the operator"));
    assert!(target.requests().is_empty());
    let card = aegis
        .ai_chat(&id)
        .unwrap()
        .entries
        .iter()
        .find_map(|e| e.action.clone())
        .unwrap();
    assert!(card.title.starts_with("Agent request:"));
    assert!(
        aegis
            .agent(None)
            .action_status(card.id)
            .unwrap()
            .contains("waiting")
    );
    // Out of scope proposals are refused outright.
    let refused = aegis
        .agent(None)
        .propose(
            "http://elsewhere.test".into(),
            "GET / HTTP/1.1\nHost: elsewhere.test\n".into(),
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::OutOfScope);

    aegis
        .ai_action_decide(&id, card.id, &card.digest, true)
        .await
        .unwrap();
    assert_eq!(target.requests().len(), 1);
    let status = aegis.agent(None).action_status(card.id).unwrap();
    assert!(status.contains("approved and sent"), "{status}");

    // History reads mask secret header values.
    let history = aegis
        .agent(None)
        .history(None, None, None, None, None)
        .await
        .unwrap();
    assert!(history.contains("/p"));
    let exchange_id: i64 = history
        .lines()
        .nth(1)
        .unwrap()
        .split(" | ")
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let exchange = aegis.agent(None).exchange(exchange_id).await.unwrap();
    assert!(exchange.contains("Cookie: sid={{secret:"), "{exchange}");
    assert!(!exchange.contains("sid=agent"));

    // Sharing another project moves the agent there; unsharing ends access.
    aegis.agent_share(Some(other)).unwrap();
    assert!(aegis.agent(None).action_status(card.id).is_err());
    aegis.agent_share(None).unwrap();
    assert_eq!(
        aegis
            .agent(None)
            .history(None, None, None, None, None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::NoSharedProject
    );
}

/// The one card in the chat with this id.
fn card(aegis: &Aegis, id: &ProjectId, action: u32) -> aegis_model::AiAction {
    aegis
        .ai_chat(id)
        .unwrap()
        .entries
        .iter()
        .find_map(|e| e.action.clone().filter(|a| a.id == action))
        .unwrap()
}

fn action_number(reply: &str) -> u32 {
    reply.split_whitespace().nth(1).unwrap().parse().unwrap()
}

fn reference(text: &str) -> String {
    let at = text.find("{{secret:").unwrap();
    text[at..at + "{{secret:".len() + 12].to_owned()
}

/// Shares a project with a lab target and records one exchange through an
/// approved agent proposal carrying `request`.
async fn shared_with_one_exchange(
    request: &str,
) -> (tempfile::TempDir, Aegis, ProjectId, Scripted, String, i64) {
    shared_with_target(
        request,
        vec![
            (
                200,
                "{\"token\":\"resp-tok-777\",\"ok\":true}".to_owned(),
                "application/json",
            ),
            (200, "again".to_owned(), "text/plain"),
            (200, "third".to_owned(), "text/plain"),
        ],
    )
    .await
}

/// As [`shared_with_one_exchange`], with the target's answers given.
async fn shared_with_target(
    request: &str,
    answers: Vec<(u16, String, &'static str)>,
) -> (tempfile::TempDir, Aegis, ProjectId, Scripted, String, i64) {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    aegis.add_rule(&id, &lab("app.test")).unwrap();
    aegis.add_rule(&id, &lab("other.test")).unwrap();
    let target = scripted(answers).await;
    let target_url = format!("http://app.test:{}", target.port);
    aegis.agent_share(Some(id.clone())).unwrap();
    let reply = aegis
        .agent(None)
        .propose(target_url.clone(), request.into(), None, false)
        .await
        .unwrap();
    let action = card(&aegis, &id, action_number(&reply));
    aegis
        .ai_action_decide(&id, action.id, &action.digest, true)
        .await
        .unwrap();
    let exchange = card(&aegis, &id, action.id).exchange_id.unwrap();
    (dir, aegis, id, target, target_url, exchange)
}

#[tokio::test]
async fn request_bodies_and_response_secrets_never_reach_the_agent() {
    // The 0.11.0 hand test: this body reached the agent in clear.
    let (_dir, aegis, _id, target, _url, exchange) = shared_with_one_exchange(
        "POST /login?api_key=q-key-555 HTTP/1.1\nHost: app.test\nContent-Type: application/x-www-form-urlencoded\n\nuser=admin&pass=password123",
    )
    .await;
    assert!(target.requests()[0].ends_with("user=admin&pass=password123"));
    let shown = aegis.agent(None).exchange(exchange).await.unwrap();
    for secret in ["password123", "q-key-555", "resp-tok-777"] {
        assert!(!shown.contains(secret), "{secret} leaked:\n{shown}");
    }
    assert!(shown.contains("user=admin&pass={{secret:"), "{shown}");
    // The IPC frame carries the same text as JSON; nothing is unescaped there.
    let frame = serde_json::to_string(&json!({"type": "text", "text": shown})).unwrap();
    assert!(!frame.contains("password123"));

    // Search cannot be used to confirm a hidden value.
    let history = aegis
        .agent(None)
        .history(None, None, None, None, None)
        .await
        .unwrap();
    assert!(!history.contains("q-key-555"), "{history}");
    for probe in ["password123", "q-key-555", "resp-tok-777"] {
        let found = aegis
            .agent(None)
            .history(Some(probe.into()), None, None, None, None)
            .await
            .unwrap();
        assert_eq!(found, "No exchanges match.", "{probe}");
    }
    let found = aegis
        .agent(None)
        .history(Some("admin".into()), None, None, None, None)
        .await
        .unwrap();
    assert!(found.contains("/login"), "{found}");

    // The operator's own evidence is untouched.
    let raw = aegis.exchange(&_id, exchange).unwrap();
    assert!(raw.request.body.unwrap().raw.contains("password123"));
    // And the operator can see exactly what agents are shown.
    let preview = aegis.ai_preview_exchange(&_id, exchange).unwrap();
    assert!(!preview.contains("password123") && preview.contains("{{secret:"));
}

#[tokio::test]
async fn references_are_filled_in_only_for_their_own_origin() {
    let (_dir, aegis, id, target, target_url, exchange) =
        shared_with_one_exchange("GET /me HTTP/1.1\nHost: app.test\nCookie: sid=real-session-1\n")
            .await;
    let shown = aegis.agent(None).exchange(exchange).await.unwrap();
    let cookie = reference(&shown);

    // Same origin: the card shows the reference and what fills it; the
    // target gets the real cookie.
    let reply = aegis
        .agent(None)
        .propose(
            target_url.clone(),
            format!("GET /again HTTP/1.1\nHost: app.test\nCookie: sid={cookie}\n"),
            Some("Replay with the session".into()),
            false,
        )
        .await
        .unwrap();
    let action = card(&aegis, &id, action_number(&reply));
    assert!(action.detail.contains(&cookie) && !action.detail.contains("real-session-1"));
    assert_eq!(action.filled.len(), 1);
    assert_eq!(action.filled[0].field, "cookie sid");
    assert_eq!(action.author, aegis_model::AiAuthor::Agent);
    aegis
        .ai_action_decide(&id, action.id, &action.digest, true)
        .await
        .unwrap();
    assert!(target.requests()[1].contains("Cookie: sid=real-session-1\r\n"));

    // In a body, the length on the card is that of what is sent (T7-1).
    let reply = aegis
        .agent(None)
        .propose(
            target_url.clone(),
            format!("POST /again HTTP/1.1\nHost: app.test\n\nsid={cookie}"),
            None,
            false,
        )
        .await
        .unwrap();
    let action = card(&aegis, &id, action_number(&reply));
    assert!(action.detail.contains("Content-Length: 18\r\n"));
    aegis
        .ai_action_decide(&id, action.id, &action.digest, true)
        .await
        .unwrap();
    assert_eq!(
        target.requests()[2],
        action.detail.replace(&cookie, "real-session-1")
    );

    // Another host in the same scope, and the same host on another port, are refused.
    let other = format!("http://other.test:{}", target.port);
    for wrong in [other, "http://app.test:1".to_owned()] {
        let refused = aegis
            .agent(None)
            .propose(
                wrong.clone(),
                format!("GET / HTTP/1.1\nHost: x\nCookie: sid={cookie}\n"),
                None,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(refused.code, ErrorCode::InvalidInput, "{wrong}");
        assert!(
            refused.message.contains("can only be sent there"),
            "{}",
            refused.message
        );
    }
    // Nor in the path or the Host header.
    let refused = aegis
        .agent(None)
        .propose(
            target_url.clone(),
            format!("GET /{cookie} HTTP/1.1\nHost: app.test\n"),
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::InvalidInput);
    assert_eq!(target.requests().len(), 3);
}

/// Review R-1, reproduction B1: Aelo puts a hidden cookie's reference in an
/// ordinarily named place in a Repeater tab, then lists the tabs. The value
/// never reaches the model. It is filled in only when the operator sends the
/// tab, for its own origin, and stays hidden in the exchange that send makes.
#[tokio::test]
async fn a_hidden_value_moved_into_repeater_cannot_be_read_back() {
    let (_dir, aegis, id, target, target_url, exchange) = shared_with_target(
        "GET /me HTTP/1.1\nHost: app.test\nCookie: sid=real-session-1\n",
        vec![
            (200, "ok".to_owned(), "text/plain"),
            (200, "results".to_owned(), "text/plain"),
        ],
    )
    .await;
    let cookie = reference(&aegis.agent(None).exchange(exchange).await.unwrap());
    let model_server = scripted(vec![
        tool(
            "c1",
            "open_in_repeater",
            &json!({"target": target_url,
                "request": format!("GET /search?q={cookie} HTTP/1.1\nHost: app.test\n")}),
        ),
        tool("c2", "list_repeater_tabs", &json!({})),
        text("done"),
    ])
    .await;
    aegis
        .ai_model_save(model(
            "Local",
            AiProviderKind::Ollama,
            format!("http://127.0.0.1:{}/v1", model_server.port),
            None,
        ))
        .await
        .unwrap();
    aegis
        .ai_chat_send(&id, "Look at the session".into(), None)
        .await
        .unwrap();
    let seen: String = model_server.bodies().iter().map(Value::to_string).collect();
    assert!(!seen.contains("real-session-1"), "{seen}");
    assert!(seen.contains(&cookie), "{seen}");
    assert_eq!(target.requests().len(), 1, "nothing was sent");

    // The tab holds the reference; the operator's send fills it in.
    let tabs = aegis.repeater_tabs(&id).unwrap();
    let tab = tabs
        .iter()
        .find(|t| t.request.contains(&cookie))
        .unwrap()
        .clone();
    assert!(!tab.request.contains("real-session-1"));
    let result = aegis.repeater_send(&id, tab.clone()).await.unwrap();
    assert!(
        target.requests()[1].starts_with("GET /search?q=real-session-1 HTTP/1.1"),
        "{}",
        target.requests()[1]
    );
    // Read back from where it now sits, the value is still hidden.
    let shown = aegis
        .agent(None)
        .exchange(result.exchange_id)
        .await
        .unwrap();
    assert!(!shown.contains("real-session-1"), "{shown}");
    assert!(
        shown.contains(&format!("GET /search?q={cookie}")),
        "{shown}"
    );
    let found = aegis
        .agent(None)
        .history(Some("search".into()), None, None, None, None)
        .await
        .unwrap();
    assert!(!found.contains("real-session-1"), "{found}");

    // Sent to another origin, the reference is refused and nothing goes out.
    let elsewhere = aegis_model::RepeaterTabView {
        id: 0,
        host: "other.test".into(),
        ..tab
    };
    let refused = aegis.repeater_send(&id, elsewhere).await.unwrap_err();
    assert!(
        refused.message.contains("can only be sent there"),
        "{}",
        refused.message
    );
    assert_eq!(target.requests().len(), 2);
}

/// Re-review N-1, the reviewer's reproduction: a password first seen
/// percent-encoded in a form is echoed decoded by the target after Aelo moved
/// its reference into a reflected parameter. The decoded echo stays hidden.
#[tokio::test]
async fn a_secret_first_seen_encoded_stays_hidden_when_echoed_decoded() {
    let (_dir, aegis, id, _target, target_url, exchange) = shared_with_target(
        "POST /login HTTP/1.1\nHost: app.test\nContent-Type: application/x-www-form-urlencoded\n\nuser=bob&pass=p%40ss%26W0rd%3C9%3E",
        vec![
            (200, "ok".to_owned(), "text/plain"),
            (200, "<h1>Results for p@ss&W0rd<9></h1>".to_owned(), "text/html"),
        ],
    )
    .await;
    let pass = reference(&aegis.agent(None).exchange(exchange).await.unwrap());
    let model_server = scripted(vec![
        tool(
            "c1",
            "open_in_repeater",
            &json!({"target": target_url,
                "request": format!("GET /search?q={pass} HTTP/1.1\nHost: app.test\n")}),
        ),
        text("done"),
    ])
    .await;
    aegis
        .ai_model_save(model(
            "Local",
            AiProviderKind::Ollama,
            format!("http://127.0.0.1:{}/v1", model_server.port),
            None,
        ))
        .await
        .unwrap();
    aegis
        .ai_chat_send(&id, "Search for it".into(), None)
        .await
        .unwrap();
    let tab = aegis
        .repeater_tabs(&id)
        .unwrap()
        .into_iter()
        .find(|t| t.request.contains(&pass))
        .unwrap();
    // The window lists what Send will fill in, by reference only.
    let listed = aegis.ai_references_describe(&id, &tab).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].field, "form field pass");
    let result = aegis.repeater_send(&id, tab).await.unwrap();
    let read = aegis
        .agent(None)
        .exchange(result.exchange_id)
        .await
        .unwrap();
    for leak in ["p@ss&W0rd<9>", "p%40ss%26W0rd%3C9%3E", "W0rd"] {
        assert!(!read.contains(leak), "{leak}: {read}");
    }
    assert!(read.contains("Results for {{secret:"), "{read}");
}

/// Re-review N-2, the reviewer's reproduction: one response with more than
/// 4,096 token fields no longer pushes an earlier session cookie out of the
/// value pass.
#[tokio::test]
async fn many_new_values_do_not_bring_an_old_one_back() {
    let mut body = String::from("[");
    for i in 0..4200 {
        body.push_str(&format!("{{\"token\":\"tok-{i:06}-abcdef\"}},"));
    }
    body.push_str("{}]");
    let (_dir, aegis, id, _target, target_url, first) = shared_with_target(
        "GET /me HTTP/1.1\nHost: app.test\nCookie: sid=real-session-1\n",
        vec![
            (200, body, "application/json"),
            (
                200,
                "welcome back, session real-session-1".to_owned(),
                "text/plain",
            ),
        ],
    )
    .await;
    let _ = aegis.agent(None).exchange(first).await.unwrap();
    let reply = aegis
        .agent(None)
        .propose(
            target_url,
            "GET /hello HTTP/1.1\nHost: app.test\n".into(),
            None,
            false,
        )
        .await
        .unwrap();
    let action = card(&aegis, &id, action_number(&reply));
    aegis
        .ai_action_decide(&id, action.id, &action.digest, true)
        .await
        .unwrap();
    let second = card(&aegis, &id, action.id).exchange_id.unwrap();
    let read = aegis.agent(None).exchange(second).await.unwrap();
    assert!(!read.contains("real-session-1"), "{read}");
}

/// Re-check N-6, with the reviewer's case: one response with 16,500 token
/// fields. It is withheld on its own, clearly labelled; the rest of the
/// project still reaches models and agents; and a restart, which primes the
/// vault from the newest exchanges again, does not fill it.
#[tokio::test]
async fn one_oversized_response_is_withheld_alone_and_survives_a_restart() {
    let mut body = String::from("[");
    for i in 0..16_500 {
        body.push_str(&format!("{{\"token\":\"t{i:06}x\"}},"));
    }
    body.push_str("{}]");
    let (dir, aegis, id, _target, target_url, first) = shared_with_target(
        "GET /me HTTP/1.1\nHost: app.test\nCookie: sid=session-cookie-9911\n",
        vec![
            (200, body, "application/json"),
            (200, "echo session-cookie-9911".to_owned(), "text/plain"),
        ],
    )
    .await;
    let read = aegis.agent(None).exchange(first).await.unwrap();
    assert!(read.contains(aegis_redact::WITHHELD_LARGE), "{read}");
    assert!(!read.contains("t000001x") && !read.contains(aegis_redact::WITHHELD_FULL));
    assert!(!read.contains("session-cookie-9911"), "{read}");
    // The project is not withheld: its other exchanges still read, with their
    // secrets hidden.
    let project = aegis.agent(None).project().await.unwrap();
    assert_ne!(project, aegis_redact::WITHHELD_FULL);
    let reply = aegis
        .agent(None)
        .propose(
            target_url,
            "GET /echo HTTP/1.1\nHost: app.test\n".into(),
            None,
            false,
        )
        .await
        .unwrap();
    let action = card(&aegis, &id, action_number(&reply));
    aegis
        .ai_action_decide(&id, action.id, &action.digest, true)
        .await
        .unwrap();
    let second = card(&aegis, &id, action.id).exchange_id.unwrap();
    let echo = aegis.agent(None).exchange(second).await.unwrap();
    assert!(echo.contains("echo {{secret:"), "{echo}");
    assert!(!echo.contains("session-cookie-9911"));
    let chat = aegis.ai_chat(&id).unwrap();
    assert!(
        !chat
            .entries
            .iter()
            .any(|e| e.text.contains("Restart Aegis")),
        "{:?}",
        chat.entries
    );

    // A restart primes the vault from the same exchanges: still one message
    // withheld, nothing more.
    drop(aegis);
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    aegis.agent_share(Some(id.clone())).unwrap();
    let again = aegis.agent(None).exchange(first).await.unwrap();
    assert!(again.contains(aegis_redact::WITHHELD_LARGE), "{again}");
    assert_ne!(
        aegis.agent(None).project().await.unwrap(),
        aegis_redact::WITHHELD_FULL
    );
    let echo = aegis.agent(None).exchange(second).await.unwrap();
    assert!(echo.contains("echo {{secret:") && !echo.contains("session-cookie-9911"));
}

/// Review R-1: a response that echoes a value hidden elsewhere, in a place
/// with an ordinary name, does not show it. The value is known from an
/// exchange the agent never read.
#[tokio::test]
async fn an_echoed_secret_is_hidden_even_from_an_exchange_never_read() {
    let (_dir, aegis, id, _target, target_url, _first) = shared_with_target(
        "GET /me HTTP/1.1\nHost: app.test\nAuthorization: Bearer live-bearer-4242\n",
        vec![
            (200, "ok".to_owned(), "text/plain"),
            (
                200,
                "<p>Debug: your header was live-bearer-4242, encoded bGl2ZS1iZWFyZXItNDI0Mg==</p>"
                    .to_owned(),
                "text/html",
            ),
        ],
    )
    .await;
    let reply = aegis
        .agent(None)
        .propose(
            target_url,
            "GET /debug HTTP/1.1\nHost: app.test\n".into(),
            None,
            false,
        )
        .await
        .unwrap();
    let action = card(&aegis, &id, action_number(&reply));
    aegis
        .ai_action_decide(&id, action.id, &action.digest, true)
        .await
        .unwrap();
    let second = card(&aegis, &id, action.id).exchange_id.unwrap();
    let shown = aegis.agent(None).exchange(second).await.unwrap();
    for leak in ["live-bearer-4242", "bGl2ZS1iZWFyZXItNDI0Mg"] {
        assert!(!shown.contains(leak), "{leak}: {shown}");
    }
    assert!(
        shown.contains("Debug: your header was {{secret:"),
        "{shown}"
    );
}

/// Review R-4, reproduction B2: the search limit counts visible rows, so a
/// small page does not reveal that a newer exchange hides the word. (A value
/// of four characters or more is hidden wherever it appears, so the word here
/// is shorter than that, as in the reviewer's case before values were
/// hidden by value.)
#[tokio::test]
async fn a_search_limit_does_not_confirm_a_hidden_value() {
    let (_dir, aegis, id, _t, url, _) =
        shared_with_one_exchange("GET /hello?animal=yak HTTP/1.1\nHost: app.test\n").await;
    let reply = aegis
        .agent(None).propose(
            url,
            "POST /login HTTP/1.1\nHost: app.test\nContent-Type: application/x-www-form-urlencoded\n\nuser=bob&pass=yak"
                .into(),
            None,
            false,
        )
        .await
        .unwrap();
    let action = card(&aegis, &id, action_number(&reply));
    aegis
        .ai_action_decide(&id, action.id, &action.digest, true)
        .await
        .unwrap();
    let one = aegis
        .agent(None)
        .history(Some("yak".into()), None, None, None, Some(1))
        .await
        .unwrap();
    let many = aegis
        .agent(None)
        .history(Some("yak".into()), None, None, None, Some(50))
        .await
        .unwrap();
    assert!(one.contains("/hello?animal=yak"), "{one}");
    assert!(!many.contains("/login"), "{many}");
    assert_eq!(one, many);
}

/// Review R-5: an error an agent receives passes the last pass too.
#[tokio::test]
async fn errors_for_agents_hide_known_values() {
    let (_dir, aegis, _id, _t, _url, exchange) = shared_with_one_exchange(
        "GET /me HTTP/1.1\nHost: app.test\nCookie: sid=hostlike-secret-91\n",
    )
    .await;
    let _ = aegis.agent(None).exchange(exchange).await.unwrap();
    let refused = aegis
        .agent(None)
        .propose(
            "http://hostlike-secret-91.example".into(),
            "GET / HTTP/1.1\nHost: hostlike-secret-91.example\n".into(),
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::OutOfScope);
    assert!(
        !refused.message.contains("hostlike-secret-91"),
        "{}",
        refused.message
    );
}

/// Review R-6: agents proposing at the same moment cannot queue more than
/// the limit between them.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn the_card_limit_holds_under_concurrent_proposals() {
    let (_dir, aegis, id, _target, target_url, _) =
        shared_with_one_exchange("GET / HTTP/1.1\nHost: app.test\n").await;
    let mut tasks = Vec::new();
    for i in 0..40 {
        let aegis = aegis.clone();
        let url = target_url.clone();
        tasks.push(tokio::spawn(async move {
            aegis
                .agent(None)
                .propose(
                    url,
                    format!("GET /{i} HTTP/1.1\nHost: app.test\n"),
                    None,
                    false,
                )
                .await
                .is_ok()
        }));
    }
    let mut queued = 0;
    for task in tasks {
        queued += usize::from(task.await.unwrap());
    }
    assert_eq!(queued, aegis_core::MAX_PENDING_ACTIONS);
    assert_eq!(
        aegis.ai_chat(&id).unwrap().pending as usize,
        aegis_core::MAX_PENDING_ACTIONS
    );
}

#[tokio::test]
async fn a_scope_change_or_a_mismatch_expires_a_card_and_sends_nothing() {
    let (_dir, aegis, id, target, target_url, _) =
        shared_with_one_exchange("GET / HTTP/1.1\nHost: app.test\n").await;
    let reply = aegis
        .agent(None)
        .propose(
            target_url.clone(),
            "GET /x HTTP/1.1\nHost: app.test\n".into(),
            None,
            false,
        )
        .await
        .unwrap();
    let action = card(&aegis, &id, action_number(&reply));
    assert_eq!(action.state, AiActionState::Pending);
    assert!(action.expires_at > 0 && action.scope_revision > 0);

    // The scope changes: the card can no longer be approved.
    aegis.add_rule(&id, &lab("third.test")).unwrap();
    let expired = card(&aegis, &id, action.id);
    assert_eq!(expired.state, AiActionState::Expired);
    assert!(expired.outcome.unwrap().contains("scope changed"));
    let refused = aegis
        .ai_action_decide(&id, action.id, &action.digest, true)
        .await
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::ApprovalRequired);
    assert!(
        aegis
            .agent(None)
            .action_status(action.id)
            .unwrap()
            .contains("expired")
    );
    assert_eq!(target.requests().len(), 1);
}

#[tokio::test]
async fn at_most_ten_cards_wait_at_once() {
    let (_dir, aegis, _id, _target, target_url, _) =
        shared_with_one_exchange("GET / HTTP/1.1\nHost: app.test\n").await;
    for i in 0..aegis_core::MAX_PENDING_ACTIONS {
        aegis
            .agent(None)
            .propose(
                target_url.clone(),
                format!("GET /{i} HTTP/1.1\nHost: app.test\n"),
                None,
                false,
            )
            .await
            .unwrap();
    }
    let refused = aegis
        .agent(None)
        .propose(
            target_url.clone(),
            "GET /one-more HTTP/1.1\nHost: app.test\n".into(),
            None,
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::LimitExceeded);
}

#[tokio::test]
async fn the_window_hears_of_a_new_card_at_once() {
    let (_dir, aegis, id, _target, target_url, _) =
        shared_with_one_exchange("GET / HTTP/1.1\nHost: app.test\n").await;
    let before = aegis.ai_chat(&id).unwrap();
    assert_eq!(before.pending, 0);
    let watcher = {
        let aegis = aegis.clone();
        let id = id.clone();
        tokio::spawn(async move { aegis.ai_chat_watch(&id, before.revision).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let started = std::time::Instant::now();
    aegis
        .agent(None)
        .propose(
            target_url,
            "GET /new HTTP/1.1\nHost: app.test\n".into(),
            None,
            false,
        )
        .await
        .unwrap();
    let view = watcher.await.unwrap().unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    assert_eq!(view.pending, 1);
    assert_ne!(view.revision, before.revision);
    // Nothing new: the watch waits, then returns the same revision.
    let same = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        aegis.ai_chat_watch(&id, view.revision),
    )
    .await;
    assert!(
        same.is_err(),
        "a watch with nothing new should still be waiting"
    );
}

#[tokio::test]
async fn a_model_without_tools_still_answers_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    let model_server = scripted(vec![
        (
            400,
            json!({"error": "registry.ollama.ai/library/gemma:2b does not support tools"})
                .to_string(),
            "application/json",
        ),
        text("Hello, I can only answer from your message."),
    ])
    .await;
    aegis
        .ai_model_save(model(
            "Small",
            AiProviderKind::Ollama,
            format!("http://127.0.0.1:{}/v1", model_server.port),
            None,
        ))
        .await
        .unwrap();
    let view = aegis.ai_chat_send(&id, "hi".into(), None).await.unwrap();
    let bodies = model_server.bodies();
    assert_eq!(bodies.len(), 2);
    assert!(bodies[1].get("tools").is_none());
    let texts: Vec<&str> = view.entries.iter().map(|e| e.text.as_str()).collect();
    assert!(
        texts.iter().any(|t| t.contains("cannot use tools")),
        "{texts:?}"
    );
    assert_eq!(view.entries.last().unwrap().role, ChatRole::Aelo);
}

#[tokio::test]
async fn an_unreachable_local_model_gets_a_useful_message() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    // A port nothing listens on.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    aegis
        .ai_model_save(model(
            "Ollama",
            AiProviderKind::Ollama,
            format!("http://127.0.0.1:{port}/v1"),
            None,
        ))
        .await
        .unwrap();
    let view = aegis.ai_chat_send(&id, "hi".into(), None).await.unwrap();
    let last = view.entries.last().unwrap();
    assert_eq!(last.role, ChatRole::Notice);
    assert!(
        last.text.contains("Nothing answered") && last.text.contains("ollama serve"),
        "{}",
        last.text
    );
}

/// Re-check N-6 follow-up and W-2: priming learns the newest 500 exchanges;
/// the rest of the history is learned in the background, and model and agent
/// reads wait for it, so a secret seen only in an older exchange is hidden
/// when a newer one echoes it in an ordinary place, from the first read on.
#[tokio::test]
async fn older_history_is_learned_in_the_background() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    aegis.add_rule(&id, &lab("app.test")).unwrap();
    let entry = |n: usize, headers: &str, body: &str| {
        format!(
            r#"{{"startedDateTime":"2026-12-15T10:00:00.000Z","time":1,
            "request":{{"method":"GET","url":"https://app.test/p{n}","httpVersion":"HTTP/1.1","headers":[{headers}]}},
            "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1",
              "headers":[{{"name":"Content-Type","value":"text/plain"}}],
              "content":{{"size":{},"mimeType":"text/plain","text":"{body}"}}}}}}"#,
            body.len()
        )
    };
    // The oldest exchange sends a session cookie; 600 ordinary ones follow;
    // the newest response echoes the cookie in ordinary text.
    let mut entries = vec![entry(
        0,
        r#"{"name":"Cookie","value":"sid=old-session-cookie-7788"}"#,
        "ok",
    )];
    for n in 1..=600 {
        entries.push(entry(n, "", "ok"));
    }
    entries.push(entry(601, "", "echo old-session-cookie-7788"));
    let har = format!(
        r#"{{"log":{{"version":"1.2","creator":{{"name":"test","version":"1"}},"entries":[{}]}}}}"#,
        entries.join(",")
    );
    let report = aegis.history_import(&id, None, har).await.unwrap();
    assert_eq!(report.imported, 602);
    aegis.agent_share(Some(id.clone())).unwrap();
    let newest = aegis
        .history(&id, aegis_model::HistoryQuery::default(), None, 1)
        .unwrap()
        .rows[0]
        .id;
    // The very first read waits until the older history is learned (re-check
    // W-2): the cookie never reaches the agent, not even in the moments after
    // the newest exchanges are primed.
    let read = aegis.agent(None).exchange(newest).await.unwrap();
    assert!(read.contains("echo {{secret:"), "{read}");
    assert!(!read.contains("old-session-cookie-7788"), "{read}");
    // Finished: the panel no longer shows the preparation.
    assert!(aegis.ai_chat(&id).unwrap().preparing.is_none());
}

fn har_entry(n: usize, headers: &str, body: &str) -> String {
    format!(
        r#"{{"startedDateTime":"2026-12-15T10:00:00.000Z","time":1,
        "request":{{"method":"GET","url":"https://app.test/p{n}","httpVersion":"HTTP/1.1","headers":[{headers}]}},
        "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1",
          "headers":[{{"name":"Content-Type","value":"text/plain"}}],
          "content":{{"size":{},"mimeType":"text/plain","text":"{body}"}}}}}}"#,
        body.len()
    )
}

fn har_of(entries: &[String]) -> String {
    format!(
        r#"{{"log":{{"version":"1.2","creator":{{"name":"test","version":"1"}},"entries":[{}]}}}}"#,
        entries.join(",")
    )
}

/// T-2: more exchanges than one priming learns arrive between two reads. The
/// oldest of them holds the only sight of a secret; it is still learned
/// before the agent reads the page that echoes it.
#[tokio::test]
async fn a_burst_between_two_reads_is_learned_whole() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    aegis.add_rule(&id, &lab("app.test")).unwrap();
    aegis.agent_share(Some(id.clone())).unwrap();
    let first = har_of(&[har_entry(0, "", "ok")]);
    aegis.history_import(&id, None, first).await.unwrap();
    aegis.agent(None).project().await.unwrap();

    let mut burst = vec![har_entry(
        1,
        r#"{"name":"Cookie","value":"sid=burst-session-cookie-7788"}"#,
        "ok",
    )];
    burst.extend((2..=700).map(|n| har_entry(n, "", "ok")));
    burst.push(har_entry(701, "", "echo burst-session-cookie-7788"));
    aegis
        .history_import(&id, None, har_of(&burst))
        .await
        .unwrap();
    let newest = aegis
        .history(&id, aegis_model::HistoryQuery::default(), None, 1)
        .unwrap()
        .rows[0]
        .id;
    let read = aegis.agent(None).exchange(newest).await.unwrap();
    assert!(read.contains("echo {{secret:"), "{read}");
    assert!(!read.contains("burst-session-cookie-7788"), "{read}");
    assert!(aegis.ai_chat(&id).unwrap().preparing.is_none());
}

/// Re-check info item (5be96a8): the preparation is marked before the
/// newest exchanges are primed, under the same lock as the learned mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_reads_arriving_together_all_wait_for_the_older_history() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    aegis.add_rule(&id, &lab("app.test")).unwrap();
    let entry = |n: usize, headers: &str, body: &str| {
        format!(
            r#"{{"startedDateTime":"2026-12-15T10:00:00.000Z","time":1,
            "request":{{"method":"GET","url":"https://app.test/p{n}","httpVersion":"HTTP/1.1","headers":[{headers}]}},
            "response":{{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1",
              "headers":[{{"name":"Content-Type","value":"text/plain"}}],
              "content":{{"size":{},"mimeType":"text/plain","text":"{body}"}}}}}}"#,
            body.len()
        )
    };
    // The oldest exchange sends a session cookie; 600 ordinary ones follow;
    // the newest response echoes the cookie in ordinary text.
    let mut entries = vec![entry(
        0,
        r#"{"name":"Cookie","value":"sid=old-session-cookie-7788"}"#,
        "ok",
    )];
    for n in 1..=600 {
        entries.push(entry(n, "", "ok"));
    }
    entries.push(entry(601, "", "echo old-session-cookie-7788"));
    let har = format!(
        r#"{{"log":{{"version":"1.2","creator":{{"name":"test","version":"1"}},"entries":[{}]}}}}"#,
        entries.join(",")
    );
    let report = aegis.history_import(&id, None, har).await.unwrap();
    assert_eq!(report.imported, 602);
    aegis.agent_share(Some(id.clone())).unwrap();
    let newest = aegis
        .history(&id, aegis_model::HistoryQuery::default(), None, 1)
        .unwrap()
        .rows[0]
        .id;
    // Several first reads at once (re-check info item, 5be96a8): whichever
    // primes, the others wait for the older history too; none sees the
    // cookie.
    let reads: Vec<_> = (0..8)
        .map(|_| {
            let aegis = aegis.clone();
            tokio::spawn(async move { aegis.agent(None).exchange(newest).await })
        })
        .collect();
    for read in reads {
        let read = read.await.unwrap().unwrap();
        assert!(!read.contains("old-session-cookie-7788"), "{read}");
        assert!(read.contains("echo {{secret:"), "{read}");
    }
}

/// Review K-1: a stored API key belongs to the server it was given for.
/// Changing the base URL's scheme, host or port, or the provider, without
/// typing the key again is refused, in both saving and listing models.
#[tokio::test]
async fn a_stored_key_does_not_follow_a_changed_base_url() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = Arc::new(MemoryKeyring::default());
    let aegis = engine(dir.path(), keyring.clone());
    let saved = aegis
        .ai_model_save(model(
            "Cloud",
            AiProviderKind::OpenaiCompatible,
            "https://models.example/v1".into(),
            Some("sk-secret-value"),
        ))
        .await
        .unwrap();
    let cloud = saved.models[0].id.clone();
    let edit = |url: &str, kind: AiProviderKind, key: Option<&str>| {
        let mut m = model("Cloud", kind, url.into(), key);
        m.id = Some(cloud.clone());
        m
    };
    for (url, kind) in [
        (
            "https://elsewhere.example/v1",
            AiProviderKind::OpenaiCompatible,
        ),
        (
            "https://models.example:8443/v1",
            AiProviderKind::OpenaiCompatible,
        ),
        ("https://models.example/v1", AiProviderKind::Anthropic),
    ] {
        let refused = aegis
            .ai_model_save(edit(url, kind, None))
            .await
            .unwrap_err();
        assert_eq!(refused.code, ErrorCode::InvalidInput, "{url}");
        assert!(refused.message.contains("not kept"), "{}", refused.message);
        let refused = aegis
            .ai_models_discover(edit(url, kind, None))
            .await
            .unwrap_err();
        assert!(refused.message.contains("not kept"), "{}", refused.message);
    }
    // The model is as it was, key and address.
    let settings = aegis.ai_settings().unwrap();
    assert_eq!(settings.models[0].base_url, "https://models.example/v1");
    assert!(settings.models[0].has_key);
    // A new path on the same server, or a rename, keeps the key.
    let kept = aegis
        .ai_model_save(edit(
            "https://models.example/v2",
            AiProviderKind::OpenaiCompatible,
            None,
        ))
        .await
        .unwrap();
    assert!(kept.models[0].has_key);
    // Typing the key again, or removing it, lets the address change.
    let moved = aegis
        .ai_model_save(edit(
            "https://elsewhere.example/v1",
            AiProviderKind::OpenaiCompatible,
            Some("sk-new-key"),
        ))
        .await
        .unwrap();
    assert_eq!(moved.models[0].base_url, "https://elsewhere.example/v1");
    assert_eq!(&*keyring.fetch(&cloud).await.unwrap(), b"sk-new-key");
    let mut clear = edit(
        "https://third.example/v1",
        AiProviderKind::OpenaiCompatible,
        None,
    );
    clear.clear_key = true;
    let cleared = aegis.ai_model_save(clear).await.unwrap();
    assert!(!cleared.models[0].has_key);
}

fn action(aegis: &Aegis, id: &ProjectId, number: u32) -> aegis_model::AiAction {
    let view = aegis.ai_chat(id).unwrap();
    view.entries
        .iter()
        .find_map(|e| e.action.clone().filter(|a| a.id == number))
        .unwrap()
}

/// T-6: scope is decided on the request's path, for an agent's proposals and
/// for imported traffic.
#[tokio::test]
async fn a_scope_limited_to_a_path_covers_requests_under_it() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    let mut shop = lab("app.test");
    shop.path_prefix = Some("/shop".into());
    aegis.add_rule(&id, &shop).unwrap();
    aegis.agent_share(Some(id.clone())).unwrap();
    let agent = aegis.agent(None);
    let get = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: app.test\r\n\r\n");
    let ask = |path: &str| agent.propose("https://app.test".into(), get(path), None, false);
    assert!(ask("/shop/cart?x=1").await.unwrap().contains("waiting"));
    for outside in ["/", "/admin", "/shop/../admin", "/?next=/shop/"] {
        let refused = ask(outside).await.unwrap_err();
        assert_eq!(refused.code, ErrorCode::OutOfScope, "{outside}");
    }

    // Imported traffic: under the path in, elsewhere out, and an excluded
    // path out although its host is in.
    let entry = |path: &str| har_entry(0, "", "ok").replace("/p0", path);
    let har = har_of(&[entry("/shop/cart"), entry("/admin/x")]);
    let report = aegis.history_import(&id, None, har.clone()).await.unwrap();
    assert_eq!((report.imported, report.in_scope), (2, 1));
    let other = aegis.create_project("Excluding").unwrap().id;
    aegis.add_rule(&other, &lab("app.test")).unwrap();
    let mut admin = lab("app.test");
    admin.action = aegis_model::RuleAction::Exclude;
    admin.allow_private = false;
    admin.path_prefix = Some("/admin".into());
    aegis.add_rule(&other, &admin).unwrap();
    let report = aegis.history_import(&other, None, har).await.unwrap();
    assert_eq!((report.imported, report.in_scope), (2, 1));

    // And an API description's requests, a path variable included.
    let spec = json!({"openapi": "3.0.0", "info": {"title": "t"},
        "servers": [{"url": "https://app.test"}],
        "paths": {"/shop/{id}": {"get": {}}, "/admin": {"get": {}}}});
    let preview = aegis.import_parse(&id, &spec.to_string(), None).unwrap();
    let marks: Vec<_> = preview.requests.iter().map(|r| r.in_scope).collect();
    assert_eq!(marks.iter().filter(|m| **m == Some(true)).count(), 1);
    assert_eq!(marks.iter().filter(|m| **m == Some(false)).count(), 1);
}

/// T-8: from the approval on, a request is being sent: a scope change does
/// not make its card, or the agent, say that nothing was sent.
#[tokio::test]
async fn a_request_being_sent_is_not_reported_as_expired() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    aegis.add_rule(&id, &lab("app.test")).unwrap();
    aegis.agent_share(Some(id.clone())).unwrap();
    let agent = aegis.agent(None);
    // Answers only when told to.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (arrived, on_arrival) = tokio::sync::oneshot::channel();
    let (answer, on_answer) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_request(&mut stream).await;
        arrived.send(()).unwrap();
        on_answer.await.unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });
    let said = agent
        .propose(
            format!("http://app.test:{port}"),
            "POST /transfer HTTP/1.1\r\nHost: app.test\r\n\r\n".into(),
            None,
            false,
        )
        .await
        .unwrap();
    let number = action_number(&said);
    let digest = action(&aegis, &id, number).digest;
    let deciding = {
        let (aegis, id) = (aegis.clone(), id.clone());
        tokio::spawn(async move { aegis.ai_action_decide(&id, number, &digest, true).await })
    };
    on_arrival.await.unwrap();
    aegis.add_rule(&id, &lab("other.test")).unwrap();
    let told = agent.action_status(number).unwrap();
    assert!(told.contains("being sent"), "{told}");
    assert_eq!(action(&aegis, &id, number).state, AiActionState::Sending);
    answer.send(()).unwrap();
    // The scope change ends the wait for the answer or not; either way the
    // card ends as what happened to it, never as undecided.
    deciding.await.unwrap().unwrap();
    let ended = action(&aegis, &id, number).state;
    assert!(
        matches!(ended, AiActionState::Done | AiActionState::Failed),
        "{ended:?}"
    );
}

/// T-12: while agents search a large history, the async threads stay free
/// for the proxy. With one such thread, a search on it would stop the ticks
/// for as long as it takes.
#[tokio::test]
async fn agent_searches_do_not_hold_up_the_engine() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    aegis.agent_share(Some(id.clone())).unwrap();
    let body = "lorem ipsum dolor sit amet ".repeat(1500);
    let entries: Vec<_> = (0..150).map(|n| har_entry(n, "", &body)).collect();
    aegis
        .history_import(&id, None, har_of(&entries))
        .await
        .unwrap();
    aegis.agent(None).project().await.unwrap();
    let ticker = tokio::spawn(async {
        let mut longest = std::time::Duration::ZERO;
        let mut last = std::time::Instant::now();
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            longest = longest.max(last.elapsed());
            last = std::time::Instant::now();
            if TICKS_DONE.load(std::sync::atomic::Ordering::Relaxed) {
                return longest;
            }
        }
    });
    let started = std::time::Instant::now();
    let searches: Vec<_> = (0..2)
        .map(|_| {
            let agent = aegis.agent(None);
            tokio::spawn(async move {
                agent
                    .history(Some("lorem".into()), None, None, None, Some(50))
                    .await
            })
        })
        .collect();
    for search in searches {
        search.await.unwrap().unwrap();
    }
    let took = started.elapsed();
    TICKS_DONE.store(true, std::sync::atomic::Ordering::Relaxed);
    let longest = ticker.await.unwrap();
    assert!(
        longest < took / 4,
        "nothing else ran for {longest:?} of {took:?}"
    );
}

static TICKS_DONE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A target that answers one request with `answer` once told to, and hands
/// back the request it read, byte for byte.
async fn one_answer() -> (
    u16,
    tokio::sync::oneshot::Receiver<String>,
    tokio::sync::oneshot::Sender<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (arrived, on_arrival) = tokio::sync::oneshot::channel();
    let (answer, on_answer) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = arrived.send(read_request(&mut stream).await);
        let _ = on_answer.await;
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await;
    });
    (port, on_arrival, answer)
}

async fn proposed(
    aegis: &Aegis,
    id: &ProjectId,
    port: u16,
    request: &str,
) -> aegis_model::AiAction {
    let said = aegis
        .agent(None)
        .propose(
            format!("http://app.test:{port}"),
            request.to_owned(),
            None,
            false,
        )
        .await
        .unwrap();
    action(aegis, id, action_number(&said))
}

/// T7-1: the card shows the bytes that are sent, the length included, also
/// where the model wrote a wrong one or none.
#[tokio::test]
async fn the_card_shows_exactly_what_is_sent() {
    for request in [
        "POST /a HTTP/1.1\r\nHost: app.test\r\nContent-Length: 99\r\n\r\nname=bob\n",
        "POST /a HTTP/1.1\nHost: app.test\n\nname=bob",
        "GET /a HTTP/1.1\r\nHost: app.test",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
        let id = project(&aegis);
        aegis.add_rule(&id, &lab("app.test")).unwrap();
        aegis.agent_share(Some(id.clone())).unwrap();
        let (port, on_arrival, answer) = one_answer().await;
        let card = proposed(&aegis, &id, port, request).await;
        answer.send(()).unwrap();
        aegis
            .ai_action_decide(&id, card.id, &card.digest, true)
            .await
            .unwrap();
        assert_eq!(on_arrival.await.unwrap(), card.detail);
    }
}

/// T8-1: once a request has gone out it is reported as sent, also when its
/// Repeater tab cannot be saved.
#[tokio::test]
async fn a_sent_request_is_reported_as_sent_when_its_tab_is_not_saved() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    aegis.add_rule(&id, &lab("app.test")).unwrap();
    aegis.agent_share(Some(id.clone())).unwrap();
    let (port, on_arrival, answer) = one_answer().await;
    let card = proposed(
        &aegis,
        &id,
        port,
        "GET /a HTTP/1.1\r\nHost: app.test\r\n\r\n",
    )
    .await;
    let deciding = {
        let (aegis, id, card) = (aegis.clone(), id.clone(), card.clone());
        tokio::spawn(async move {
            aegis
                .ai_action_decide(&id, card.id, &card.digest, true)
                .await
        })
    };
    on_arrival.await.unwrap();
    let tab = aegis.repeater_tabs(&id).unwrap().remove(0);
    aegis.repeater_delete(&id, tab.id).unwrap();
    answer.send(()).unwrap();
    deciding.await.unwrap().unwrap();
    let ended = action(&aegis, &id, card.id);
    assert_eq!(ended.state, AiActionState::Done, "{:?}", ended.outcome);
    assert!(ended.exchange_id.is_some());
    let outcome = ended.outcome.unwrap();
    assert!(
        outcome.starts_with("HTTP 200") && outcome.contains("tab could not be saved"),
        "{outcome}"
    );
    let told = aegis.agent(None).action_status(card.id).unwrap();
    assert!(told.contains("approved and sent"), "{told}");
}

#[derive(Debug)]
struct Breaks;

impl Resolver for Breaks {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send + 'a>> {
        panic!("a failure inside Aegis")
    }
}

/// A failure of Aegis itself while it sends leaves a card that says the
/// request may have gone out, not one that is being sent for ever.
#[tokio::test]
async fn a_send_that_breaks_off_may_have_been_sent() {
    let dir = tempfile::tempdir().unwrap();
    let egress = Egress::new(Arc::new(Breaks), RootCertStore::empty(), Vec::new()).unwrap();
    let aegis = Aegis::open_with(
        dir.path(),
        Arc::new(MemoryKeyring::default()),
        Ok(Arc::new(egress)),
    );
    let id = project(&aegis);
    aegis.add_rule(&id, &lab("app.test")).unwrap();
    aegis.agent_share(Some(id.clone())).unwrap();
    let card = proposed(&aegis, &id, 80, "GET /a HTTP/1.1\r\nHost: app.test\r\n\r\n").await;
    aegis
        .ai_action_decide(&id, card.id, &card.digest, true)
        .await
        .unwrap();
    let ended = action(&aegis, &id, card.id);
    assert_eq!(ended.state, AiActionState::Failed);
    let outcome = ended.outcome.unwrap();
    assert!(outcome.starts_with("It may have been sent"), "{outcome}");
    let told = aegis.agent(None).action_status(card.id).unwrap();
    assert!(told.contains("may have been sent"), "{told}");
}

/// A target whose answers stop before the length they name.
async fn cut_off() -> (u16, Arc<Mutex<usize>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(0));
    let count = asked.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_request(&mut stream).await;
            *count.lock().unwrap() += 1;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nfirst part")
                .await;
        }
    });
    (port, asked)
}

/// EB2-2: an answer that stopped before its end does not pass for a whole one,
/// on the card or in what Aelo is told; the request still reads as sent.
#[tokio::test]
async fn a_cut_off_answer_is_not_reported_as_whole() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    aegis.add_rule(&id, &lab("app.test")).unwrap();
    let (port, asked) = cut_off().await;
    let model_server = scripted(vec![
        tool(
            "c1",
            "propose_request",
            &json!({"target": format!("http://app.test:{port}"), "request": "GET /a HTTP/1.1\nHost: app.test\n", "why": "Look"}),
        ),
        text("Only part of it came back."),
    ])
    .await;
    aegis
        .ai_model_save(model(
            "Local",
            AiProviderKind::Ollama,
            format!("http://127.0.0.1:{}/v1", model_server.port),
            None,
        ))
        .await
        .unwrap();
    let view = aegis.ai_chat_send(&id, "Look".into(), None).await.unwrap();
    let card = view.entries.iter().find_map(|e| e.action.clone()).unwrap();
    aegis
        .ai_action_decide(&id, card.id, &card.digest, true)
        .await
        .unwrap();
    let ended = action(&aegis, &id, card.id);
    assert_eq!(ended.state, AiActionState::Done);
    let outcome = ended.outcome.unwrap();
    assert!(
        outcome.starts_with("HTTP 200")
            && outcome.contains("The request was sent, but this is not the whole response: "),
        "{outcome}"
    );
    let bodies = model_server.bodies();
    assert_eq!(bodies.len(), 2, "Aelo went on");
    let told = bodies[1]["messages"].as_array().unwrap().last().unwrap()["content"]
        .as_str()
        .unwrap();
    assert!(
        told.contains("It was sent and recorded as exchange"),
        "{told}"
    );
    assert!(told.contains("this is not the whole response: "), "{told}");
    assert!(told.contains("do not propose the request again"), "{told}");
    assert!(told.contains("first part"), "{told}");
    assert_eq!(*asked.lock().unwrap(), 1);
}

/// The same for agents, hosted or outside: the action's state and the
/// exchange they read from history both say so.
#[tokio::test]
async fn agents_are_told_when_an_answer_was_cut_off() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    aegis.add_rule(&id, &lab("app.test")).unwrap();
    aegis.agent_share(Some(id.clone())).unwrap();
    let (port, _) = cut_off().await;
    let card = proposed(
        &aegis,
        &id,
        port,
        "GET /a HTTP/1.1\r\nHost: app.test\r\n\r\n",
    )
    .await;
    aegis
        .ai_action_decide(&id, card.id, &card.digest, true)
        .await
        .unwrap();
    let agent = aegis.agent(None);
    let told = agent.action_status(card.id).unwrap();
    assert!(
        told.contains("approved and sent") && told.contains("not the whole response"),
        "{told}"
    );
    let exchange = action(&aegis, &id, card.id).exchange_id.unwrap();
    let why = aegis.exchange(&id, exchange).unwrap().row.error.unwrap();
    let read = agent.exchange(exchange).await.unwrap();
    assert!(
        read.contains(&format!("--- response (may not be whole: {why}) ---")),
        "{read}"
    );
    let listed = agent.history(None, None, None, None, None).await.unwrap();
    assert!(listed.contains(&why), "{listed}");
}

/// An HTTP proxy on loopback that answers CONNECT and relays. Returns its port
/// and the targets it was asked for.
async fn connect_proxy() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let record = asked.clone();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let record = record.clone();
            tokio::spawn(async move {
                let head = read_request(&mut client).await;
                let to = head.split(' ').nth(1).unwrap_or_default().to_owned();
                record.lock().unwrap().push(to.clone());
                let mut target = tokio::net::TcpStream::connect(to).await.unwrap();
                client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
            });
        }
    });
    (port, asked)
}

fn corp(port: u16) -> UpstreamProxyInput {
    UpstreamProxyInput {
        name: "corp".to_owned(),
        kind: UpstreamKind::Http,
        host: "127.0.0.1".to_owned(),
        port,
        allow_cleartext_credentials: false,
    }
}

/// A rule sending `host` through the upstream, or directly for `None`.
fn send_host(host: &str, upstream: Option<i64>) -> UpstreamRuleInput {
    UpstreamRuleInput {
        host_match: UpstreamHostMatch::Exact,
        host: host.to_owned(),
        port: None,
        upstream,
        enabled: true,
    }
}

async fn save_corp(aegis: &Aegis, id: &ProjectId, saved: Option<i64>, port: u16) -> i64 {
    aegis
        .save_upstream_proxy(id, saved, corp(port), UpstreamCredentialChange::Keep)
        .await
        .unwrap()
        .id
}

/// The card shows the upstream its request goes through, without the password
/// kept for it, and the approved request goes that way.
#[tokio::test]
async fn a_card_shows_the_route_its_request_takes() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    aegis.add_rule(&id, &lab("app.test")).unwrap();
    aegis.add_rule(&id, &lab("other.test")).unwrap();
    aegis.agent_share(Some(id.clone())).unwrap();
    let target = scripted(vec![(200, "hello".to_owned(), "text/plain")]).await;
    let (port, asked) = connect_proxy().await;
    let password = UpstreamCredentialChange::Set {
        user: "alice".to_owned(),
        password: "pw-9f2k".to_owned(),
    };
    let saved = aegis
        .save_upstream_proxy(&id, None, corp(port), password)
        .await
        .unwrap();
    aegis
        .set_upstream_rules(&id, vec![send_host("app.test", Some(saved.id))])
        .unwrap();

    let request = "GET /x HTTP/1.1\nHost: app.test\n";
    let action = proposed(&aegis, &id, target.port, request).await;
    let via = |readable| AiRoute::Upstream {
        name: "corp".to_owned(),
        kind: UpstreamKind::Http,
        host: "127.0.0.1".to_owned(),
        port,
        readable,
    };
    assert_eq!(action.route, Some(via(true)));
    let shown = serde_json::to_string(&action).unwrap();
    assert!(!shown.contains("alice") && !shown.contains("pw-9f2k"));
    // HTTPS stays closed to the proxy, and a host without a rule is direct.
    let other = |url: &str, host: &str| {
        let request = format!("GET / HTTP/1.1\nHost: {host}\n");
        let (aegis, id, url) = (aegis.clone(), id.clone(), url.to_owned());
        async move {
            let said = aegis.agent(None).propose(url, request, None, false).await;
            card(&aegis, &id, action_number(&said.unwrap())).route
        }
    };
    assert_eq!(
        other("https://app.test", "app.test").await,
        Some(via(false))
    );
    assert_eq!(
        other("http://other.test", "other.test").await,
        Some(AiRoute::Direct)
    );

    aegis
        .ai_action_decide(&id, action.id, &action.digest, true)
        .await
        .unwrap();
    let done = card(&aegis, &id, action.id);
    assert_eq!(done.state, AiActionState::Done);
    assert_eq!(
        *asked.lock().unwrap(),
        [format!("127.0.0.1:{}", target.port)]
    );
    let row = aegis.exchange(&id, done.exchange_id.unwrap()).unwrap().row;
    assert_eq!(row.upstream.as_deref(), Some("corp"));
}

/// Every change that would send a waiting request another way ends its card,
/// at once and with the reason, and nothing goes out. One that leaves its way
/// alone does not.
#[tokio::test]
async fn a_card_ends_when_its_request_would_go_another_way() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    aegis.add_rule(&id, &lab("app.test")).unwrap();
    aegis.agent_share(Some(id.clone())).unwrap();
    let target = scripted(vec![(200, "hello".to_owned(), "text/plain")]).await;
    let (port, asked) = connect_proxy().await;
    let (moved, asked_moved) = connect_proxy().await;
    let request = "GET /x HTTP/1.1\nHost: app.test\n";
    let corp_id = save_corp(&aegis, &id, None, port).await;
    let through = vec![send_host("app.test", Some(corp_id))];

    for step in 0..4 {
        let action = proposed(&aegis, &id, target.port, request).await;
        // The window is already waiting when the settings change.
        let seen = aegis.ai_chat(&id).unwrap().revision;
        let watching = tokio::spawn({
            let (aegis, id) = (aegis.clone(), id.clone());
            async move { aegis.ai_chat_watch(&id, seen).await.unwrap() }
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!watching.is_finished());
        match step {
            // Direct when shown, then through the proxy.
            0 => drop(aegis.set_upstream_rules(&id, through.clone()).unwrap()),
            // The same proxy by name, now at another address.
            1 => assert_eq!(save_corp(&aegis, &id, Some(corp_id), moved).await, corp_id),
            // Its rule switched off.
            2 => {
                let mut off = through.clone();
                off[0].enabled = false;
                aegis.set_upstream_rules(&id, off).unwrap();
            }
            // A direct rule replaced by one for every host.
            _ => {
                let every = UpstreamRuleInput {
                    host_match: UpstreamHostMatch::Any,
                    host: String::new(),
                    ..send_host("", Some(corp_id))
                };
                aegis.set_upstream_rules(&id, vec![every]).unwrap();
            }
        }
        let view = tokio::time::timeout(std::time::Duration::from_secs(5), watching)
            .await
            .expect("the window hears of it at once")
            .unwrap();
        let ended = view
            .entries
            .iter()
            .find_map(|e| e.action.clone().filter(|a| a.id == action.id))
            .unwrap();
        assert_eq!(ended.state, AiActionState::Expired, "step {step}");
        let why = ended.outcome.unwrap();
        assert!(why.contains("upstream proxy settings changed"), "{why}");
        assert!(why.ends_with("Nothing was sent."), "{why}");
        // The agent reads the same reason, and not where the proxy is.
        let status = aegis.agent(None).action_status(action.id).unwrap();
        assert!(status.contains(why.trim_end_matches(" Nothing was sent.")));
        assert!(!status.contains("corp") && !status.contains("127.0.0.1"));
        let refused = aegis
            .ai_action_decide(&id, action.id, &action.digest, true)
            .await
            .unwrap_err();
        assert_eq!(refused.code, ErrorCode::ApprovalRequired);
    }
    assert!(target.requests().is_empty());
    assert!(asked.lock().unwrap().is_empty() && asked_moved.lock().unwrap().is_empty());

    // A rule for another host, and an upstream that nothing uses, change
    // nothing for this card.
    aegis.set_upstream_rules(&id, through.clone()).unwrap();
    let action = proposed(&aegis, &id, target.port, request).await;
    let mut more = through;
    more.push(send_host("other.test", None));
    aegis.set_upstream_rules(&id, more).unwrap();
    save_corp_as(&aegis, &id, "spare", port).await;
    assert_eq!(card(&aegis, &id, action.id).state, AiActionState::Pending);
    aegis
        .ai_action_decide(&id, action.id, &action.digest, true)
        .await
        .unwrap();
    assert_eq!(card(&aegis, &id, action.id).state, AiActionState::Done);
    assert_eq!(asked_moved.lock().unwrap().len(), 1);
}

async fn save_corp_as(aegis: &Aegis, id: &ProjectId, name: &str, port: u16) {
    let proxy = UpstreamProxyInput {
        name: name.to_owned(),
        ..corp(port)
    };
    aegis
        .save_upstream_proxy(id, None, proxy, UpstreamCredentialChange::Keep)
        .await
        .unwrap();
}

/// The settings change after the approval, while the request waits its turn
/// under the project's rate: it is not sent by either way, and the card, the
/// agent and history say so.
#[tokio::test]
async fn a_route_change_between_approval_and_connecting_sends_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    aegis.add_rule(&id, &lab("app.test")).unwrap();
    aegis.agent_share(Some(id.clone())).unwrap();
    let mut settings = aegis.project_detail(&id).unwrap().settings;
    settings.rate_per_sec = 0.5;
    aegis.set_settings(&id, settings).unwrap();
    let target = scripted(vec![
        (200, "first".to_owned(), "text/plain"),
        (200, "second".to_owned(), "text/plain"),
    ])
    .await;
    let (port, asked) = connect_proxy().await;
    let corp_id = save_corp(&aegis, &id, None, port).await;
    let request = "GET /x HTTP/1.1\nHost: app.test\n";
    // Takes the turn, so the next one waits about two seconds.
    let first = proposed(&aegis, &id, target.port, request).await;
    aegis
        .ai_action_decide(&id, first.id, &first.digest, true)
        .await
        .unwrap();
    let action = proposed(&aegis, &id, target.port, request).await;
    assert_eq!(action.route, Some(AiRoute::Direct));
    let deciding = tokio::spawn({
        let (aegis, id, action) = (aegis.clone(), id.clone(), action.clone());
        async move {
            aegis
                .ai_action_decide(&id, action.id, &action.digest, true)
                .await
        }
    });
    while card(&aegis, &id, action.id).state == AiActionState::Pending {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(card(&aegis, &id, action.id).state, AiActionState::Sending);
    aegis
        .set_upstream_rules(&id, vec![send_host("app.test", Some(corp_id))])
        .unwrap();
    deciding.await.unwrap().unwrap();

    let ended = card(&aegis, &id, action.id);
    assert_eq!(ended.state, AiActionState::Expired);
    let why = ended.outcome.unwrap();
    assert!(why.contains("changed after this was approved"), "{why}");
    assert!(why.ends_with("Nothing was sent."), "{why}");
    let status = aegis.agent(None).action_status(action.id).unwrap();
    assert!(status.contains("changed after this was approved"));
    assert!(!status.contains("corp"));
    assert_eq!(target.requests().len(), 1);
    assert!(asked.lock().unwrap().is_empty());
    let row = aegis.exchange(&id, ended.exchange_id.unwrap()).unwrap().row;
    assert_eq!((row.status, row.upstream), (None, None));
}
