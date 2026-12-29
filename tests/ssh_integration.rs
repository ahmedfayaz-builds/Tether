use russh::server::{self, Auth, Msg, Server as _};
use russh::{Channel, ChannelId, CryptoVec};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tether::config::{AuthMethod, Protocol, SessionProfile, TunnelKind, TunnelProfile};
use tether::ssh::{self, ConnectOptions, EventSink, HostKeyMode, SessionCommand, WorkerEvent};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc::unbounded_channel;

#[derive(Clone)]
struct TestServer {
    mfa_stage: u8,
    pty: bool,
}

impl server::Server for TestServer {
    type Handler = Self;
    fn new_client(&mut self, _: Option<SocketAddr>) -> Self {
        TestServer { mfa_stage: 0, pty: false }
    }
}

impl server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if password == "pw" {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &russh::keys::Certificate,
    ) -> Result<Auth, Self::Error> {
        if user == "tester"
            && certificate
                .valid_principals()
                .iter()
                .any(|principal| principal == "tester")
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }
    async fn auth_keyboard_interactive(
        &mut self,
        _user: &str,
        _submethods: &str,
        response: Option<russh::server::Response<'_>>,
    ) -> Result<Auth, Self::Error> {
        use std::borrow::Cow;
        match response {
            None => {
                self.mfa_stage = 1;
                Ok(Auth::Partial {
                    name: Cow::Borrowed("MFA"),
                    instructions: Cow::Borrowed("Enter password, then verification code"),
                    prompts: Cow::Owned(vec![(Cow::Borrowed("Password: "), false)]),
                })
            }
            Some(mut responses) => {
                let answer = responses
                    .next()
                    .map(|bytes| bytes.to_vec())
                    .unwrap_or_default();
                match self.mfa_stage {
                    1 if answer == b"pw" => {
                        self.mfa_stage = 2;
                        Ok(Auth::Partial {
                            name: Cow::Borrowed("OTP"),
                            instructions: Cow::Borrowed("Enter verification code"),
                            prompts: Cow::Owned(vec![(Cow::Borrowed("Verification code: "), true)]),
                        })
                    }
                    2 if answer == b"123456" => Ok(Auth::Accept),
                    _ => Ok(Auth::reject()),
                }
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        _session: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.pty = true;
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, CryptoVec::from_slice(b"shell-ready\r\n"))?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        if data == b"eof-first" {
            // OpenSSH's order: EOF, then exit-status, then close.
            session.data(channel, CryptoVec::from_slice(b"late\n"))?;
            session.eof(channel)?;
            session.exit_status_request(channel, 9)?;
            session.close(channel)?;
            return Ok(());
        }
        if data == b"pty?" {
            let msg = if self.pty { "pty:yes\n" } else { "pty:no\n" };
            session.data(channel, CryptoVec::from_slice(msg.as_bytes()))?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
            return Ok(());
        }
        let msg = format!("ok:{}\n", String::from_utf8_lossy(data));
        session.data(channel, CryptoVec::from_slice(msg.as_bytes()))?;
        session.exit_status_request(channel, 7)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if data == b"quit" {
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        } else {
            session.data(channel, CryptoVec::from_slice(data))?;
        }
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        if _port_to_connect == 7 {
            // Echo service that only answers once the client half-closes.
            tokio::spawn(async move {
                let mut channel = channel;
                let mut got = Vec::new();
                while let Some(msg) = channel.wait().await {
                    match msg {
                        russh::ChannelMsg::Data { data } => got.extend_from_slice(&data),
                        russh::ChannelMsg::Eof => {
                            let mut reply = b"echo:".to_vec();
                            reply.extend_from_slice(&got);
                            let _ = channel.data(&reply[..]).await;
                            let _ = channel.eof().await;
                            let _ = channel.close().await;
                            break;
                        }
                        _ => {}
                    }
                }
            });
            return Ok(true);
        }
        tokio::spawn(async move {
            let _ = channel.data(&b"proxied-through-ssh"[..]).await;
            let _ = channel.eof().await;
        });
        Ok(true)
    }
}

async fn start_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(server::Config {
        inactivity_timeout: Some(Duration::from_secs(30)),
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: vec![russh::keys::PrivateKey::random(
            &mut rand::rngs::OsRng,
            russh::keys::Algorithm::Ed25519,
        )
        .unwrap()],
        ..Default::default()
    });
    tokio::spawn(async move {
        let mut sh = TestServer { mfa_stage: 0, pty: false };
        let running = sh.run_on_socket(config, &listener);
        let _ = running.await;
    });
    port
}

fn profile(port: u16, auth: AuthMethod) -> SessionProfile {
    SessionProfile {
        name: "test".into(),
        protocol: Protocol::Ssh,
        host: "127.0.0.1".into(),
        port,
        username: "tester".into(),
        auth,
        ..Default::default()
    }
}

fn opts(password: Option<&str>) -> ConnectOptions {
    ConnectOptions {
        host_key_mode: HostKeyMode::Insecure,
        known_hosts: std::env::temp_dir().join("tether-test-known-hosts"),
        password: password.map(|s| s.to_string()),
        key_passphrase: None,
        agent_socket: None,
        share_name: None,
        keyboard: None,
    }
}

#[tokio::test]
async fn ssh_exec_roundtrip_and_exit_status() {
    let port = start_server().await;
    let p = profile(port, AuthMethod::Password);
    let (code, out, err) = ssh::run_exec(&p, &opts(Some("pw")), "echo hi")
        .await
        .unwrap();
    assert_eq!(code, 7);
    assert_eq!(String::from_utf8(out).unwrap(), "ok:echo hi\n");
    assert!(err.is_empty());
    assert!(ssh::run_exec(&p, &opts(Some("bad")), "echo hi")
        .await
        .is_err());
}

#[tokio::test]
async fn ssh_pty_stream_roundtrip_and_close() {
    let port = start_server().await;
    let p = profile(port, AuthMethod::Password);
    let events: Arc<Mutex<Vec<WorkerEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_for_sink = events.clone();
    let sink: EventSink = Arc::new(move |ev| events_for_sink.lock().unwrap().push(ev));
    let (tx, rx) = unbounded_channel::<SessionCommand>();
    let p_worker = p.clone();
    let o_worker = opts(Some("pw"));
    let task =
        tokio::spawn(async move { ssh::run_session(&p_worker, &o_worker, sink, rx, 80, 24).await });
    let mut saw_ready = false;
    for _ in 0..100 {
        {
            let evs = events.lock().unwrap();
            let bytes: Vec<u8> = evs
                .iter()
                .filter_map(|e| match e {
                    WorkerEvent::Data(d) => Some(d.clone()),
                    _ => None,
                })
                .flatten()
                .collect();
            if String::from_utf8_lossy(&bytes).contains("shell-ready") {
                saw_ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(saw_ready, "did not receive shell banner");
    tx.send(SessionCommand::Input(b"echo-me".to_vec())).unwrap();
    let mut echoed = false;
    for _ in 0..100 {
        {
            let evs = events.lock().unwrap();
            let bytes: Vec<u8> = evs
                .iter()
                .filter_map(|e| match e {
                    WorkerEvent::Data(d) => Some(d.clone()),
                    _ => None,
                })
                .flatten()
                .collect();
            if String::from_utf8_lossy(&bytes).contains("echo-me") {
                echoed = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(echoed, "did not receive echoed input");
    tx.send(SessionCommand::Close).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let evs = events.lock().unwrap();
    assert!(evs.iter().any(|e| matches!(e, WorkerEvent::Closed(_))));
}

#[tokio::test]
async fn local_forward_bridges_direct_tcpip() {
    let port = start_server().await;
    let p = profile(port, AuthMethod::Password);
    let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let local_port = probe.local_addr().unwrap().port();
    drop(probe);
    let tunnel = TunnelProfile {
        name: "local-test".into(),
        session: "test".into(),
        kind: TunnelKind::Local,
        bind_host: "127.0.0.1".into(),
        bind_port: local_port,
        dest_host: "127.0.0.1".into(),
        dest_port: 9,
        autostart: false,
    };
    let (stop_tx, stop_rx) = unbounded_channel::<()>();
    let sink: EventSink = Arc::new(|_| {});
    let p_worker = p.clone();
    let o_worker = opts(Some("pw"));
    let task =
        tokio::spawn(
            async move { ssh::run_tunnel(&p_worker, &o_worker, &tunnel, sink, stop_rx).await },
        );
    let mut stream = None;
    for _ in 0..100 {
        if let Ok(s) = tokio::net::TcpStream::connect(("127.0.0.1", local_port)).await {
            stream = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let mut stream = stream.expect("local forward listener did not come up");
    let mut buf = vec![0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"proxied-through-ssh");
    let _ = stream.shutdown().await;
    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn shared_connection_nc_bridges_direct_tcpip() {
    let port = start_server().await;
    let p = profile(port, AuthMethod::Password);
    let share_name = format!("test{}", port);
    let mut o = opts(Some("pw"));
    o.share_name = Some(share_name.clone());
    let events: Arc<Mutex<Vec<WorkerEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let sink_events = events.clone();
    let sink: EventSink = Arc::new(move |ev| sink_events.lock().unwrap().push(ev));
    let (tx, rx) = unbounded_channel::<SessionCommand>();
    let p_worker = p.clone();
    let task = tokio::spawn(async move { ssh::run_session(&p_worker, &o, sink, rx, 80, 24).await });
    let mut ready = false;
    for _ in 0..100 {
        if tether::share::exists(&share_name).await {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(ready, "share broker did not start");
    let mut stream = tether::share::connect_direct_tcpip(&share_name, "target.example", 22)
        .await
        .unwrap();
    let mut buf = vec![0u8; 64];
    let mut got = Vec::new();
    for _ in 0..3 {
        match tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
            Ok(Err(_)) => break,
            Err(_) => break,
        }
    }
    assert_eq!(String::from_utf8_lossy(&got), "proxied-through-ssh");
    tx.send(SessionCommand::Close).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[tokio::test]
async fn ssh_keyboard_interactive_multi_round() {
    let port = start_server().await;
    let p = profile(port, AuthMethod::Password);
    let mut o = opts(None);
    let seen: Arc<Mutex<Vec<(String, Vec<(String, bool)>)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_for_handler = seen.clone();
    o.keyboard = Some(ssh::KeyboardHandler::new(move |challenge| {
        let seen_for_handler = seen_for_handler.clone();
        async move {
            seen_for_handler.lock().unwrap().push((
                challenge.name.clone(),
                challenge
                    .prompts
                    .iter()
                    .map(|prompt| (prompt.text.clone(), prompt.echo))
                    .collect(),
            ));
            match challenge.name.as_str() {
                "MFA" => Some(vec!["pw".to_string()]),
                "OTP" => Some(vec!["123456".to_string()]),
                _ => None,
            }
        }
    }));
    let (code, out, _) = ssh::run_exec(&p, &o, "echo hi").await.unwrap();
    assert_eq!(code, 7);
    assert_eq!(String::from_utf8(out).unwrap(), "ok:echo hi\n");
    {
        let rounds = seen.lock().unwrap();
        assert_eq!(rounds.len(), 2);
        assert_eq!(rounds[0].0, "MFA");
        assert_eq!(rounds[0].1, vec![("Password: ".to_string(), false)]);
        assert_eq!(rounds[1].0, "OTP");
        assert_eq!(rounds[1].1, vec![("Verification code: ".to_string(), true)]);
    }
    let mut wrong = opts(None);
    wrong.keyboard = Some(ssh::KeyboardHandler::new(|challenge| async move {
        match challenge.name.as_str() {
            "MFA" => Some(vec!["pw".to_string()]),
            "OTP" => Some(vec!["000000".to_string()]),
            _ => None,
        }
    }));
    assert!(ssh::run_exec(&p, &wrong, "echo hi").await.is_err());
}

#[tokio::test]
async fn shared_connection_multiplexes_exec_and_pty() {
    let port = start_server().await;
    let p = profile(port, AuthMethod::Password);
    let share_name = format!("mux{}", port);
    let mut master_opts = opts(Some("pw"));
    master_opts.share_name = Some(share_name.clone());
    let master_sink: EventSink = Arc::new(|_| {});
    let (master_tx, master_rx) = unbounded_channel::<SessionCommand>();
    let master_profile = p.clone();
    let master_task = tokio::spawn(async move {
        ssh::run_session(
            &master_profile,
            &master_opts,
            master_sink,
            master_rx,
            80,
            24,
        )
        .await
    });
    let mut ready = false;
    for _ in 0..100 {
        if tether::share::exists(&share_name).await {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(ready, "share broker did not start");

    let (code, out, err) = ssh::run_exec_shared(&share_name, "echo shared")
        .await
        .unwrap();
    assert_eq!(code, 7);
    assert_eq!(out, b"ok:echo shared\n");
    assert!(err.is_empty());

    let (code, out, _) = ssh::run_exec_shared(&share_name, "again").await.unwrap();
    assert_eq!(code, 7);
    assert_eq!(out, b"ok:again\n");

    let events: Arc<Mutex<Vec<WorkerEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let sink_events = events.clone();
    let sink: EventSink = Arc::new(move |ev| sink_events.lock().unwrap().push(ev));
    let (tx, rx) = unbounded_channel::<SessionCommand>();
    let shared_profile = p.clone();
    let pty_task = tokio::spawn(async move {
        ssh::run_pty_shared(&share_name, &shared_profile, sink, rx, 80, 24).await
    });
    let mut saw_ready = false;
    for _ in 0..100 {
        {
            let evs = events.lock().unwrap();
            let bytes: Vec<u8> = evs
                .iter()
                .filter_map(|e| match e {
                    WorkerEvent::Data(d) => Some(d.clone()),
                    _ => None,
                })
                .flatten()
                .collect();
            if String::from_utf8_lossy(&bytes).contains("shell-ready") {
                saw_ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(saw_ready, "did not receive shared shell banner");
    tx.send(SessionCommand::Input(b"mux-echo".to_vec()))
        .unwrap();
    let mut echoed = false;
    for _ in 0..100 {
        {
            let evs = events.lock().unwrap();
            let bytes: Vec<u8> = evs
                .iter()
                .filter_map(|e| match e {
                    WorkerEvent::Data(d) => Some(d.clone()),
                    _ => None,
                })
                .flatten()
                .collect();
            if String::from_utf8_lossy(&bytes).contains("mux-echo") {
                echoed = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(echoed, "did not receive shared shell echo");
    tx.send(SessionCommand::Close).unwrap();
    tokio::time::timeout(Duration::from_secs(5), pty_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    let _ = master_tx.send(SessionCommand::Close);
    let _ = tokio::time::timeout(Duration::from_secs(5), master_task).await;
}

#[tokio::test]
async fn ssh_user_certificate_authentication() {
    let port = start_server().await;
    let dir = tempfile::tempdir().unwrap();
    let ca =
        ssh_key::PrivateKey::random(&mut rand::rngs::OsRng, ssh_key::Algorithm::Ed25519).unwrap();
    let user_key =
        ssh_key::PrivateKey::random(&mut rand::rngs::OsRng, ssh_key::Algorithm::Ed25519).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut builder = ssh_key::certificate::Builder::new_with_random_nonce(
        &mut rand::rngs::OsRng,
        user_key.public_key().key_data().clone(),
        now - 60,
        now + 3600,
    )
    .unwrap();
    builder
        .cert_type(ssh_key::certificate::CertType::User)
        .unwrap();
    builder.valid_principal("tester").unwrap();
    let cert = builder.sign(&ca).unwrap();
    let key_path = dir.path().join("id_ed25519");
    let cert_path = dir.path().join("id_ed25519-cert.pub");
    std::fs::write(
        &key_path,
        user_key.to_openssh(ssh_key::LineEnding::LF).unwrap(),
    )
    .unwrap();
    std::fs::write(&cert_path, cert.to_openssh().unwrap()).unwrap();

    let mut p = profile(port, AuthMethod::PublicKey);
    p.key_path = Some(key_path);
    p.certificate_path = Some(cert_path);
    let (code, out, _) = ssh::run_exec(&p, &opts(None), "echo cert").await.unwrap();
    assert_eq!(code, 7);
    assert_eq!(String::from_utf8(out).unwrap(), "ok:echo cert\n");

    let mut rejected_builder = ssh_key::certificate::Builder::new_with_random_nonce(
        &mut rand::rngs::OsRng,
        user_key.public_key().key_data().clone(),
        now - 60,
        now + 3600,
    )
    .unwrap();
    rejected_builder
        .cert_type(ssh_key::certificate::CertType::User)
        .unwrap();
    rejected_builder.valid_principal("other-user").unwrap();
    let bad_cert = rejected_builder.sign(&ca).unwrap();
    let bad_path = dir.path().join("bad-cert.pub");
    std::fs::write(&bad_path, bad_cert.to_openssh().unwrap()).unwrap();
    p.certificate_path = Some(bad_path);
    assert!(ssh::run_exec(&p, &opts(None), "echo cert").await.is_err());
}

#[tokio::test]
async fn exec_keeps_exit_status_sent_after_eof() {
    let port = start_server().await;
    let p = profile(port, AuthMethod::Password);
    let (code, out, _) = ssh::run_exec(&p, &opts(Some("pw")), "eof-first")
        .await
        .unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), "late\n");
    assert_eq!(code, 9, "exit status sent after EOF must not be lost");
}

#[tokio::test]
async fn exec_requests_a_pty_only_when_asked() {
    let port = start_server().await;
    let p = profile(port, AuthMethod::Password);
    let (_, out, _) = ssh::run_exec_with(&p, &opts(Some("pw")), "pty?", false)
        .await
        .unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), "pty:no\n");
    let (_, out, _) = ssh::run_exec_with(&p, &opts(Some("pw")), "pty?", true)
        .await
        .unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), "pty:yes\n");
}

#[tokio::test]
async fn compression_and_keepalive_settings_still_connect() {
    let port = start_server().await;
    let mut p = profile(port, AuthMethod::Password);
    p.compression = true;
    p.keepalive_secs = 5;
    let (code, out, _) = ssh::run_exec(&p, &opts(Some("pw")), "echo z")
        .await
        .unwrap();
    assert_eq!(code, 7);
    assert_eq!(String::from_utf8(out).unwrap(), "ok:echo z\n");
}

#[tokio::test]
async fn local_forward_delivers_reply_after_client_half_close() {
    let port = start_server().await;
    let p = profile(port, AuthMethod::Password);
    let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let local_port = probe.local_addr().unwrap().port();
    drop(probe);
    let tunnel = TunnelProfile {
        name: "half-close".into(),
        session: "test".into(),
        kind: TunnelKind::Local,
        bind_host: "127.0.0.1".into(),
        bind_port: local_port,
        dest_host: "127.0.0.1".into(),
        dest_port: 7,
        autostart: false,
    };
    let (stop_tx, stop_rx) = unbounded_channel::<()>();
    let sink: EventSink = Arc::new(|_| {});
    let p_worker = p.clone();
    let o_worker = opts(Some("pw"));
    let task =
        tokio::spawn(
            async move { ssh::run_tunnel(&p_worker, &o_worker, &tunnel, sink, stop_rx).await },
        );
    let mut stream = None;
    for _ in 0..100 {
        if let Ok(s) = tokio::net::TcpStream::connect(("127.0.0.1", local_port)).await {
            stream = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let mut stream = stream.expect("local forward listener did not come up");
    stream.write_all(b"ping").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    // The test server's generic data handler also echoes "ping" straight back;
    // what matters is the reply sent only after the half-close arrives.
    assert!(
        reply.ends_with(b"echo:ping"),
        "reply after half-close was dropped: {:?}",
        String::from_utf8_lossy(&reply)
    );
    let _ = stop_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}
