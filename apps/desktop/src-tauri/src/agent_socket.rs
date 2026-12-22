// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The app side of the agent channel: a user-only Unix socket.
//!
//! Lifecycle rules (docs/MCP_INTEGRATION.md §1):
//! - no `XDG_RUNTIME_DIR`, no channel: there is no `/tmp` fallback;
//! - the directory must be a real directory, ours, mode 0700;
//! - a lock file stops a second instance replacing a live socket;
//! - every connection is checked with `SO_PEERCRED`.
//!
//! There are two sockets. Agents the operator starts elsewhere use the first
//! and see the project shared with them. The agents Aelo hosts are shown only
//! the second, which answers nothing without the token of a running session
//! (review G-1): leaving the token out gets them no other project.

use std::{
    ffi::OsStr,
    fs::{self, DirBuilder, File, OpenOptions, TryLockError},
    io,
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::UnixListener as StdUnixListener,
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use aegis_core::Aegis;
use aegis_ipc::{
    ANSWER_DEADLINE, LOCK_NAME, Request, Response, SOCKET_NAME, read_frame, socket_dir, write_frame,
};
use aegis_model::{AGENT_CONTRACT_VERSION, AegisError, ErrorCode};
use rustix::fs::OFlags;
use tokio::{
    net::{UnixListener, UnixStream},
    sync::Semaphore,
};

const MAX_CONNECTIONS: usize = 8;
/// For the agent to send its one request, so an idle connection holds no slot.
const REQUEST_DEADLINE: Duration = Duration::from_secs(5);
// The engine's own wait while it prepares a project's redaction ends well
// before the answer is due, so the agent hears that and why (T-11).
const _: () = assert!(aegis_core::PREPARE_WAIT.as_secs() * 2 < ANSWER_DEADLINE.as_secs());

/// Who a socket answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Audience {
    /// Agents started outside Aegis: requests without a grant.
    Outside,
    /// Agents Aelo hosts: requests with a grant.
    Hosted,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum StartError {
    #[error("XDG_RUNTIME_DIR is not set")]
    NoRuntimeDir,
    #[error("the socket directory is not safe to use: {0}")]
    Unsafe(&'static str),
    #[error("another Aegis instance owns the agent channel")]
    AlreadyRunning,
    #[error("could not create the agent socket: {0}")]
    Io(#[from] io::Error),
}

/// Owns the socket file. Dropping it removes the file while the lock is held.
#[derive(Debug)]
pub(crate) struct SocketGuard {
    path: PathBuf,
    _lock: File,
}

impl SocketGuard {
    pub(crate) fn is_present(&self) -> bool {
        fs::symlink_metadata(&self.path).is_ok_and(|m| m.file_type().is_socket())
    }
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        // Best effort: a leftover socket is replaced at next start.
        let _ = fs::remove_file(&self.path);
    }
}

fn current_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn prepare_dir(dir: &Path) -> Result<(), StartError> {
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    // `symlink_metadata` does not follow links, so a symlink is not a directory.
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() {
        return Err(StartError::Unsafe("not a directory"));
    }
    if meta.uid() != current_uid() {
        return Err(StartError::Unsafe("owned by another user"));
    }
    if meta.mode() & 0o777 != 0o700 {
        return Err(StartError::Unsafe("permissions are not 0700"));
    }
    Ok(())
}

/// The runtime folder given to the agents Aelo hosts, made if need be: their
/// own socket's folder is inside it, and it holds nothing else.
pub(crate) fn hosted_runtime(runtime_dir: Option<&OsStr>) -> Result<PathBuf, StartError> {
    let dir = socket_dir(runtime_dir).ok_or(StartError::NoRuntimeDir)?;
    prepare_dir(&dir)?;
    let hosted = dir.join("hosted");
    prepare_dir(&hosted)?;
    Ok(hosted)
}

/// Create the socket. Returns the listener and the guard that cleans it up.
pub(crate) fn bind(
    runtime_dir: Option<&OsStr>,
) -> Result<(StdUnixListener, SocketGuard), StartError> {
    let dir = socket_dir(runtime_dir).ok_or(StartError::NoRuntimeDir)?;
    prepare_dir(&dir)?;

    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(OFlags::NOFOLLOW.bits().cast_signed())
        .open(dir.join(LOCK_NAME))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Err(StartError::AlreadyRunning),
        Err(TryLockError::Error(e)) => return Err(e.into()),
    }

    // We hold the lock, so an existing socket is stale.
    let path = dir.join(SOCKET_NAME);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_socket() => fs::remove_file(&path)?,
        Ok(_) => return Err(StartError::Unsafe("a non-socket file is in the way")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    let listener = StdUnixListener::bind(&path)?;
    let guard = SocketGuard { path, _lock: lock };
    // The 0700 directory protects the socket until this takes effect.
    fs::set_permissions(&guard.path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    Ok((listener, guard))
}

/// Accept loop. `expected_uid` is a parameter only so tests can prove that the
/// peer check is enforced; the application always passes its own UID.
async fn serve(listener: UnixListener, expected_uid: u32, aegis: Aegis, audience: Audience) {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tracing::warn!("agent socket accept failed");
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        if !stream.peer_cred().is_ok_and(|c| c.uid() == expected_uid) {
            tracing::warn!("refused an agent connection from another user");
            continue;
        }
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            tracing::warn!("too many agent connections; dropped one");
            continue;
        };
        let aegis = aegis.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handle(stream, aegis, audience).await;
        });
    }
}

/// Register the socket with the async runtime. Must be called inside it.
pub(crate) fn register(listener: StdUnixListener) -> io::Result<UnixListener> {
    UnixListener::from_std(listener)
}

/// Serve the socket for the lifetime of the application.
pub(crate) async fn run(listener: UnixListener, aegis: Aegis, audience: Audience) {
    serve(listener, current_uid(), aegis, audience).await;
}

/// One request, one response, close.
async fn handle(mut stream: UnixStream, aegis: Aegis, audience: Audience) {
    let Ok(read) =
        tokio::time::timeout(REQUEST_DEADLINE, read_frame::<_, Request>(&mut stream)).await
    else {
        tracing::warn!("an agent connection sent no request in time");
        return;
    };
    let response = match read {
        Ok(request) if request.contract_version() != AGENT_CONTRACT_VERSION => {
            invalid("bridge and app versions do not match")
        }
        Ok(request) => tokio::time::timeout(ANSWER_DEADLINE, answer(request, aegis, audience))
            .await
            .unwrap_or_else(|_| {
                tracing::warn!("an agent request took too long");
                Response::Error {
                    error: AegisError {
                        code: ErrorCode::LimitExceeded,
                        message: "Aegis is still working on this request; ask again in a moment, or for less at once".to_owned(),
                    },
                }
            }),
        Err(_) => invalid("unsupported request"),
    };
    let written = tokio::time::timeout(REQUEST_DEADLINE, write_frame(&mut stream, &response)).await;
    if !matches!(written, Ok(Ok(()))) {
        tracing::warn!("could not answer the agent");
    }
}

/// Every request reads the project this agent may see or queues a proposal
/// for the operator; none can approve or send. The engine records each call.
async fn answer(request: Request, aegis: Aegis, audience: Audience) -> Response {
    let (request, agent) = match (audience, request) {
        (Audience::Hosted, Request::Granted { grant, request, .. }) => {
            (*request, aegis.agent(Some(grant.0)))
        }
        (Audience::Outside, Request::Granted { .. }) => return invalid("unsupported request"),
        (Audience::Outside, request) => (request, aegis.agent(None)),
        (Audience::Hosted, _) => {
            tracing::warn!("a hosted agent asked without its session's token; refused");
            return Response::Error {
                error: AegisError {
                    code: ErrorCode::PermissionDenied,
                    message: "this channel answers only the agent session Aegis started".to_owned(),
                },
            };
        }
    };
    let text = match request {
        Request::Status { .. } => {
            tracing::info!("agent requested status");
            // Recording the call writes to disk.
            return match tokio::task::spawn_blocking(move || agent.status()).await {
                Ok(status) => Response::Status { status },
                Err(_) => invalid("internal error"),
            };
        }
        Request::Project { .. } => agent.project().await,
        Request::History {
            text,
            host,
            method,
            status,
            limit,
            ..
        } => agent.history(text, host, method, status, limit).await,
        Request::Exchange { id, .. } => agent.exchange(id).await,
        Request::CheckScope { url, .. } => agent.check_scope(url).await,
        Request::ProposeRequest {
            target,
            request,
            why,
            http2,
            ..
        } => agent.propose(target, request, why, http2).await,
        Request::ActionStatus { action_id, .. } => {
            match tokio::task::spawn_blocking(move || agent.action_status(action_id)).await {
                Ok(result) => result,
                Err(_) => return invalid("internal error"),
            }
        }
        // A grant names one request, not another grant.
        Request::Granted { .. } => return invalid("unsupported request"),
    };
    match text {
        Ok(text) => Response::Text { text },
        Err(error) => Response::Error { error },
    }
}

fn invalid(message: &str) -> Response {
    Response::Error {
        error: AegisError {
            code: ErrorCode::InvalidInput,
            message: message.to_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o777
    }

    fn runtime() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    async fn start(runtime: &Path, expected_uid: u32) -> (PathBuf, SocketGuard) {
        let (listener, guard) = bind(Some(runtime.as_os_str())).unwrap();
        tokio::spawn(serve(
            UnixListener::from_std(listener).unwrap(),
            expected_uid,
            Aegis::unavailable("no storage in this test"),
            Audience::Outside,
        ));
        (runtime.join("aegis").join(SOCKET_NAME), guard)
    }

    async fn ask(path: &Path) -> Result<Response, aegis_ipc::FrameError> {
        let mut stream = UnixStream::connect(path).await.unwrap();
        let request = Request::Status {
            contract_version: AGENT_CONTRACT_VERSION,
        };
        write_frame(&mut stream, &request).await?;
        read_frame(&mut stream).await
    }

    #[test]
    fn directory_is_0700_and_socket_0600() {
        let rt = runtime();
        let (_listener, _guard) = bind(Some(rt.path().as_os_str())).unwrap();
        assert_eq!(mode(&rt.path().join("aegis")), 0o700);
        assert_eq!(mode(&rt.path().join("aegis").join(SOCKET_NAME)), 0o600);
        assert_eq!(mode(&rt.path().join("aegis").join(LOCK_NAME)), 0o600);
    }

    #[tokio::test]
    async fn own_user_is_served() {
        let rt = runtime();
        let (path, _guard) = start(rt.path(), current_uid()).await;
        let Response::Status { status } = ask(&path).await.unwrap() else {
            panic!("expected a status");
        };
        assert_eq!(status, aegis_core::agent_status());
    }

    #[tokio::test]
    async fn reads_need_a_shared_project() {
        let rt = runtime();
        let (listener, _guard) = bind(Some(rt.path().as_os_str())).unwrap();
        let data = runtime();
        tokio::spawn(serve(
            UnixListener::from_std(listener).unwrap(),
            current_uid(),
            Aegis::open(data.path()),
            Audience::Outside,
        ));
        let path = rt.path().join("aegis").join(SOCKET_NAME);
        let mut stream = UnixStream::connect(&path).await.unwrap();
        let request = Request::History {
            contract_version: AGENT_CONTRACT_VERSION,
            text: None,
            host: None,
            method: None,
            status: None,
            limit: None,
        };
        write_frame(&mut stream, &request).await.unwrap();
        let reply: Response = read_frame(&mut stream).await.unwrap();
        let Response::Error { error } = reply else {
            panic!("expected an error, got {reply:?}");
        };
        assert_eq!(error.code, ErrorCode::NoSharedProject);
    }

    /// T-1 and review G-1: the hosted agents' socket answers nothing about
    /// the project shared with other agents, whether the token is made up or
    /// left out; the outside agents' socket takes no token.
    #[tokio::test]
    async fn each_socket_answers_only_its_own_agents() {
        let rt = runtime();
        let data = runtime();
        let aegis = Aegis::open(data.path());
        let shared = aegis.create_project("Shared").unwrap().id;
        aegis.agent_share(Some(shared)).unwrap();
        let hosted = hosted_runtime(Some(rt.path().as_os_str())).unwrap();
        assert_eq!(mode(&hosted), 0o700);
        let mut guards = Vec::new();
        for (dir, audience) in [
            (rt.path(), Audience::Outside),
            (hosted.as_path(), Audience::Hosted),
        ] {
            let (listener, guard) = bind(Some(dir.as_os_str())).unwrap();
            guards.push(guard);
            tokio::spawn(serve(
                UnixListener::from_std(listener).unwrap(),
                current_uid(),
                aegis.clone(),
                audience,
            ));
        }
        let contract_version = AGENT_CONTRACT_VERSION;
        let project = Request::Project { contract_version };
        let status = Request::Status { contract_version };
        let granted = |request: &Request| Request::Granted {
            contract_version,
            grant: aegis_ipc::Grant("made-up".to_owned()),
            request: Box::new(request.clone()),
        };
        for (dir, request, code) in [
            (rt.path(), project.clone(), None),
            (rt.path(), granted(&project), Some(ErrorCode::InvalidInput)),
            (&hosted, project.clone(), Some(ErrorCode::PermissionDenied)),
            (&hosted, status, Some(ErrorCode::PermissionDenied)),
            (&hosted, granted(&project), Some(ErrorCode::NoSharedProject)),
            (
                &hosted,
                granted(&granted(&project)),
                Some(ErrorCode::InvalidInput),
            ),
        ] {
            let path = dir.join("aegis").join(SOCKET_NAME);
            let mut stream = UnixStream::connect(&path).await.unwrap();
            write_frame(&mut stream, &request).await.unwrap();
            let reply: Response = read_frame(&mut stream).await.unwrap();
            match (reply, code) {
                (Response::Text { text }, None) => assert!(text.contains("Shared"), "{text}"),
                (Response::Error { error }, Some(code)) => assert_eq!(error.code, code),
                (reply, code) => panic!("{reply:?}, expected {code:?}"),
            }
        }
    }

    /// AC-07: a real connection is refused when the peer UID does not match.
    #[tokio::test]
    async fn peer_with_unexpected_uid_gets_nothing() {
        let rt = runtime();
        let (path, _guard) = start(rt.path(), current_uid().wrapping_add(1)).await;
        assert!(ask(&path).await.is_err());
    }

    #[tokio::test]
    async fn unknown_and_oversized_requests_are_refused() {
        let rt = runtime();
        let (path, _guard) = start(rt.path(), current_uid()).await;

        let mut stream = UnixStream::connect(&path).await.unwrap();
        let body = br#"{"type":"approve","operation":"x"}"#;
        let length = u32::try_from(body.len()).unwrap();
        stream.write_all(&length.to_be_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        let reply: Response = read_frame(&mut stream).await.unwrap();
        assert!(matches!(reply, Response::Error { .. }), "{reply:?}");

        let mut stream = UnixStream::connect(&path).await.unwrap();
        stream.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        let reply: Response = read_frame(&mut stream).await.unwrap();
        assert!(matches!(reply, Response::Error { .. }), "{reply:?}");
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    }

    #[test]
    fn second_instance_cannot_take_over() {
        let rt = runtime();
        let (_listener, guard) = bind(Some(rt.path().as_os_str())).unwrap();
        let second = bind(Some(rt.path().as_os_str()));
        assert!(matches!(second, Err(StartError::AlreadyRunning)));
        assert!(guard.is_present(), "the live socket must survive");
    }

    #[test]
    fn stale_socket_is_replaced_and_drop_removes_it() {
        let rt = runtime();
        let dir = rt.path().join("aegis");
        prepare_dir(&dir).unwrap();
        drop(StdUnixListener::bind(dir.join(SOCKET_NAME)).unwrap());
        let (_listener, guard) = bind(Some(rt.path().as_os_str())).unwrap();
        assert!(guard.is_present());
        drop(guard);
        assert!(!dir.join(SOCKET_NAME).exists());
    }

    #[test]
    fn unsafe_locations_are_refused() {
        assert!(matches!(bind(None), Err(StartError::NoRuntimeDir)));
        assert!(matches!(
            bind(Some(OsStr::new("relative"))),
            Err(StartError::NoRuntimeDir)
        ));

        let loose = runtime();
        let dir = loose.path().join("aegis");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            bind(Some(loose.path().as_os_str())),
            Err(StartError::Unsafe(_))
        ));
        assert_eq!(mode(&dir), 0o755, "never silently repaired");

        let linked = runtime();
        let target = runtime();
        symlink(target.path(), linked.path().join("aegis")).unwrap();
        assert!(matches!(
            bind(Some(linked.path().as_os_str())),
            Err(StartError::Unsafe(_))
        ));

        let blocked = runtime();
        let dir = blocked.path().join("aegis");
        prepare_dir(&dir).unwrap();
        fs::write(dir.join(SOCKET_NAME), "keep me").unwrap();
        assert!(matches!(
            bind(Some(blocked.path().as_os_str())),
            Err(StartError::Unsafe(_))
        ));
        assert_eq!(
            fs::read_to_string(dir.join(SOCKET_NAME)).unwrap(),
            "keep me"
        );
    }
}
