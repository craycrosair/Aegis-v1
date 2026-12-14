// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Kiro through the real engine, against a local model server that speaks the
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
    AiActionKind, AiActionState, AiModelInput, AiProviderKind, ChatContext, ChatRole, ErrorCode,
    HostKind, ProjectId, RuleAction, ScopeRuleInput,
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
    aegis.create_project("Kiro test").unwrap().id
}

#[tokio::test]
async fn with_no_model_kiro_says_how_to_add_one() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    let view = aegis.ai_chat_send(&id, "hi".into(), None).await.unwrap();
    let last = view.entries.last().unwrap();
    assert_eq!(last.role, ChatRole::Notice);
    assert!(last.text.contains("Settings"));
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
async fn kiro_reads_the_project_and_sends_only_what_the_operator_approves() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    aegis.add_rule(&id, &lab("app.test")).unwrap();

    let target = scripted(vec![(200, "admin panel".to_owned(), "text/plain")]).await;
    let target_url = format!("http://app.test:{}", target.port);
    let request = "GET /admin HTTP/1.1\nHost: app.test\nCookie: [masked by Aegis]\n";
    let model_server = scripted(vec![
        tool("c1", "get_project", &json!({})),
        tool(
            "c2",
            "propose_request",
            &json!({"target": target_url, "request": request, "why": "Check whether /admin is open"}),
        ),
        text("I queued a request to /admin for you to approve."),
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
    let bodies = model_server.bodies();
    assert_eq!(bodies.len(), 3);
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
    // A local model sees the real cookie.
    assert!(bodies[0].to_string().contains("sid=s3cr3t"));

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
        "I queued a request to /admin for you to approve."
    );

    // An approval naming other content is refused and sends nothing.
    let wrong = aegis
        .ai_action_decide(&id, card.id, "0".repeat(64).as_str(), true)
        .await
        .unwrap_err();
    assert_eq!(wrong.code, ErrorCode::ApprovalRequired);
    assert!(target.requests().is_empty());

    // Approved: sent once, recorded, and Kiro reads the result.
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
    assert!(model_server.bodies()[3].to_string().contains("admin panel"));
    assert!(view.entries.last().unwrap().text.contains("access control"));

    // Deciding twice does nothing.
    let again = aegis
        .ai_action_decide(&id, card.id, &card.digest, true)
        .await
        .unwrap_err();
    assert_eq!(again.code, ErrorCode::InvalidInput);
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
async fn agents_see_only_the_shared_project_masked_and_can_only_propose() {
    let dir = tempfile::tempdir().unwrap();
    let aegis = engine(dir.path(), Arc::new(MemoryKeyring::default()));
    let id = project(&aegis);
    let other = aegis.create_project("Not shared").unwrap().id;
    aegis.add_rule(&id, &lab("app.test")).unwrap();
    let target = scripted(vec![(200, "hello".to_owned(), "text/plain")]).await;
    let target_url = format!("http://app.test:{}", target.port);

    // Nothing is shared yet.
    let none = aegis.agent_project().await.unwrap_err();
    assert_eq!(none.code, ErrorCode::NoSharedProject);
    assert_eq!(aegis.agent_status().shared_project, None);

    aegis.agent_share(Some(id.clone())).unwrap();
    assert_eq!(
        aegis.agent_status().shared_project.as_deref(),
        Some("Kiro test")
    );
    assert!(aegis.agent_project().await.unwrap().contains("app.test"));
    assert!(
        aegis
            .agent_check_scope(format!("{target_url}/x"))
            .await
            .unwrap()
            .starts_with("In scope")
    );

    // A proposal is a card; nothing is sent until the operator approves.
    let request = "GET /p HTTP/1.1\nHost: app.test\nCookie: sid=agent\n";
    let reply = aegis
        .agent_propose(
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
            .agent_action_status(card.id)
            .unwrap()
            .contains("waiting")
    );
    // Out of scope proposals are refused outright.
    let refused = aegis
        .agent_propose(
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
    let status = aegis.agent_action_status(card.id).unwrap();
    assert!(status.contains("approved and sent"), "{status}");

    // History reads mask secret header values.
    let history = aegis
        .agent_history(None, None, None, None, None)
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
    let exchange = aegis.agent_exchange(exchange_id).await.unwrap();
    assert!(exchange.contains("Cookie: [masked by Aegis]"), "{exchange}");
    assert!(!exchange.contains("sid=agent"));

    // Sharing another project moves the agent there; unsharing ends access.
    aegis.agent_share(Some(other)).unwrap();
    assert!(aegis.agent_action_status(card.id).is_err());
    aegis.agent_share(None).unwrap();
    assert_eq!(
        aegis
            .agent_history(None, None, None, None, None)
            .await
            .unwrap_err()
            .code,
        ErrorCode::NoSharedProject
    );
}
