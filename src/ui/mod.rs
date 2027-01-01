pub mod backend;
pub mod components;
pub mod icons;
pub mod state;
pub mod term_input;
pub mod theme;

pub use state::{on_key, poll, setup, App, SCENES};

use rune::AppSpec;

const FONTS: &[&[u8]] = &[
    include_bytes!("../../assets/fonts/Geist.ttf"),
    include_bytes!("../../assets/fonts/JetBrainsMono.ttf"),
];

pub fn view(app: &App, _cx: &mut rune::Cx<App>) -> rune::El {
    components::view(app)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::{Env, Runtime};

    fn click(rt: &mut Runtime<App>, key: &str) {
        let (x, y) = rt.find(key).unwrap_or_else(|| panic!("{key} rendered"));
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
    }

    #[test]
    fn rune_runtime_opens_profile_and_palette() {
        let mut rt = Runtime::new(App::default(), view, (1440.0, 900.0), Env::new(true, 1.0));
        rt.frame(0.0);
        click(&mut rt, "welcome-new-host");
        assert!(rt.state.profile.is_some());
        click(&mut rt, "profile-close");
        assert!(rt.state.profile.is_none());
        click(&mut rt, "command-palette");
        assert!(rt.state.palette_open);
        rt.frame(1.0 / 60.0);
        click(&mut rt, "palette-item-0");
        assert!(!rt.state.palette_open);
        assert!(rt.state.profile.is_some());
    }

    #[test]
    fn rune_runtime_renders_nested_split_panes() {
        let mut app = App::default();
        let session = state::Session {
            name: "split".into(),
            user: "u".into(),
            host: "h".into(),
            ..Default::default()
        };
        let mut p1 = state::TerminalPane::new(&session);
        p1.pane_id = 1;
        let mut p2 = state::TerminalPane::new(&session);
        p2.pane_id = 2;
        let mut p3 = state::TerminalPane::new(&session);
        p3.pane_id = 3;
        let layout = state::PaneNode::Split {
            dir: state::SplitDir::Vertical,
            first: Box::new(state::PaneNode::Split {
                dir: state::SplitDir::Horizontal,
                first: Box::new(state::PaneNode::Leaf(1)),
                second: Box::new(state::PaneNode::Leaf(3)),
            }),
            second: Box::new(state::PaneNode::Leaf(2)),
        };
        app.tabs.push(state::UiTab {
            id: 10,
            title: "split".into(),
            subtitle: session.endpoint(),
            protocol: state::Protocol::Ssh,
            status: state::Status::Idle,
            kind: state::TabKind::Terminal,
            panes: vec![p1, p2, p3],
            layout: Some(layout),
            active_pane: 1,
            profile: Some(session.to_profile()),
        });
        app.active_tab = 0;
        let mut rt = Runtime::new(app, view, (1440.0, 900.0), Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.find("pane-header-1").is_some());
        assert!(rt.find("pane-header-2").is_some());
        assert!(rt.find("pane-header-3").is_some());
        assert!(rt.find("split-vertical-1").is_some());
        assert!(rt.find("split-horizontal-1").is_some());
    }

    #[test]
    fn rune_runtime_renders_footer_scanner_and_credentials() {
        let mut rt = Runtime::new(App::default(), view, (1440.0, 900.0), Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.find("footer-kofi").is_some());
        assert!(rt.find("footer-link").is_some());
        click(&mut rt, "nav-Scanner");
        assert_eq!(rt.state.sidebar_section, state::SidebarSection::Scanner);
        assert_eq!(rt.state.tabs.len(), 1);
        assert!(!rt.state.drawer_open);
        assert!(rt.find("netscan-target").is_some());
        click(&mut rt, "scanner-subtab-creds");
        assert!(rt.find("cred-search").is_some());
        click(&mut rt, "nav-SFTP");
        assert_eq!(rt.state.tabs.len(), 1);
        assert!(!rt.state.drawer_open);
        assert_eq!(
            rt.state.active_tab().map(|t| t.kind),
            Some(state::TabKind::Sftp)
        );
        click(&mut rt, "nav-Tunnels");
        assert_eq!(rt.state.tabs.len(), 1);
        assert!(!rt.state.drawer_open);
        assert_eq!(
            rt.state.active_tab().map(|t| t.kind),
            Some(state::TabKind::Tunnels)
        );
        assert!(rt.find("tunnels-view").is_some());
        assert!(rt.find("scan-host").is_some());
        click(&mut rt, "nav-Keychain");
        assert_eq!(rt.state.tabs.len(), 1);
        assert!(!rt.state.drawer_open);
        assert_eq!(
            rt.state.active_tab().map(|t| t.kind),
            Some(state::TabKind::Keys)
        );
        click(&mut rt, "nav-Hosts");
        assert!(rt.state.tabs.is_empty());
        assert!(!rt.state.drawer_open);
        assert!(rt.find("welcome").is_some());
    }

    #[test]
    fn rune_runtime_edits_and_deletes_saved_host() {
        let mut app = App::default();
        app.sessions.push(state::Session {
            id: "Home Server".into(),
            name: "Home Server".into(),
            user: "admin".into(),
            host: "192.168.2.30".into(),
            port: 22,
            folder: "HOME".into(),
            ..Default::default()
        });
        app.expanded.push("HOME".into());
        let mut rt = Runtime::new(app, view, (1440.0, 900.0), Env::new(true, 1.0));
        rt.frame(0.0);
        assert!(rt.find("edit-session-Home Server").is_some());
        click(&mut rt, "edit-session-Home Server");
        assert!(rt.state.tabs.is_empty());
        assert_eq!(
            rt.state.profile.as_ref().and_then(|f| f.editing.as_deref()),
            Some("Home Server")
        );
        click(&mut rt, "profile-delete");
        assert!(rt.state.sessions.is_empty());
        assert!(rt.state.profile.is_none());
    }

    fn terminal_size_in(window: (f32, f32)) -> (u16, u16) {
        let mut app = App::default();
        app.apply_preview("terminal");
        let mut rt = Runtime::new(app, view, window, Env::new(true, 1.0));
        rt.frame(0.0);
        rt.frame(1.0 / 60.0);
        let pane = rt.state.active_tab().and_then(|t| t.active_pane_ref()).unwrap();
        assert_eq!((pane.vt.cols as u16, pane.vt.rows as u16), (pane.cols, pane.rows));
        (pane.cols, pane.rows)
    }

    #[test]
    fn terminal_grid_follows_the_window_size() {
        let big = terminal_size_in((1440.0, 900.0));
        let small = terminal_size_in((1100.0, 700.0));
        assert!(big.0 > 100, "a 1440-point window fits more than 100 columns: {big:?}");
        assert!(small.0 < big.0 && small.1 < big.1, "{big:?} vs {small:?}");
    }

    #[test]
    fn clicking_the_terminal_and_typing_sends_keys() {
        let mut app = App::default();
        app.apply_preview("terminal");
        let pane_id = app.active_tab().and_then(|t| t.active_pane_ref()).unwrap().pane_id;
        let mut rx = app.attach_test_session(pane_id);
        let mut rt = Runtime::new(app, view, (1440.0, 900.0), Env::new(true, 1.0));
        rt.frame(0.0);
        click(&mut rt, &format!("terminal-viewport-{pane_id}"));
        rt.key(rune::KeyEvent { key: rune::Key::Text("l".into()), mods: rune::Mods::NONE });
        rt.key(rune::KeyEvent { key: rune::Key::Tab, mods: rune::Mods::NONE });
        rt.key(rune::KeyEvent { key: rune::Key::Escape, mods: rune::Mods::NONE });
        rt.frame(2.0 / 60.0);
        let mut sent = Vec::new();
        while let Ok(cmd) = rx.try_recv() {
            // The first layout also sends a resize; only typed bytes matter here.
            if let crate::ssh::SessionCommand::Input(bytes) = cmd {
                sent.extend(bytes);
            }
        }
        assert_eq!(sent, b"l\t\x1b".to_vec());
    }

    #[test]
    #[ignore = "needs a local sshd on port 2222 with /tmp/sshtest/tk"]
    fn live_gui_session_against_openssh() {
        let mut app = App::default();
        app.sessions.push(state::Session {
            name: "live".into(),
            user: "root".into(),
            host: "127.0.0.1".into(),
            port: 2222,
            auth: "Public key".into(),
            key_path: "/tmp/sshtest/tk".into(),
            ..Default::default()
        });
        app.open_session("live");
        let mut rt = Runtime::new(app, view, (1440.0, 900.0), Env::new(true, 1.0));
        let mut t = 0.0;
        let mut step = |rt: &mut Runtime<App>| {
            let mut tx = rune::Tx::default();
            state::poll(&mut rt.state, t, &mut tx);
            t += 1.0 / 60.0;
            rt.frame(t);
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        let text = |rt: &Runtime<App>| {
            let pane = rt.state.active_tab().and_then(|t| t.active_pane_ref()).unwrap();
            pane.vt.scrollback.iter().chain(pane.vt.lines.iter())
                .map(|l| l.cells.iter().map(|c| c.ch).collect::<String>())
                .collect::<Vec<_>>().join("\n")
        };
        for _ in 0..100 { step(&mut rt); if text(&rt).contains("root@") { break; } }
        let pane_id = rt.state.active_tab().and_then(|t| t.active_pane_ref()).unwrap().pane_id;
        let (x, y) = rt.find(&format!("terminal-viewport-{pane_id}")).unwrap();
        rt.pointer_down(x, y); rt.pointer_up(x, y); step(&mut rt);
        let typ = |rt: &mut Runtime<App>, s: &str| for ch in s.chars() {
            let key = match ch { '\r' => rune::Key::Enter, '\t' => rune::Key::Tab, c => rune::Key::Text(c.to_string()) };
            rt.key(rune::KeyEvent { key, mods: rune::Mods::NONE });
        };
        typ(&mut rt, "stty size\r");
        for _ in 0..40 { step(&mut rt); }
        let (cols, rows) = { let p = rt.state.active_tab().and_then(|t| t.active_pane_ref()).unwrap(); (p.cols, p.rows) };
        let out = text(&rt);
        eprintln!("grid {cols}x{rows}\n---\n{}", out.lines().filter(|l| !l.trim().is_empty()).collect::<Vec<_>>().join("\n"));
        assert!(out.contains(&format!("{rows} {cols}")), "stty size matches the pane");
        // Ctrl-C interrupts a running command and the shell stays.
        typ(&mut rt, "sleep 20\r");
        for _ in 0..10 { step(&mut rt); }
        rt.key(rune::KeyEvent { key: rune::Key::Command('c'), mods: rune::Mods { ctrl: true, cmd: true, ..rune::Mods::NONE } });
        for _ in 0..10 { step(&mut rt); }
        typ(&mut rt, "echo after-$((6*7))\r");
        for _ in 0..40 { step(&mut rt); }
        let out = text(&rt);
        assert!(out.contains("^C") && out.contains("after-42"), "{out}");
        // Tab completion.
        typ(&mut rt, "ls /etc/hostn\t\r");
        for _ in 0..40 { step(&mut rt); }
        assert!(text(&rt).contains("/etc/hostname"), "{}", text(&rt));
        let count = text(&rt).matches("stty size").count();
        assert_eq!(count, 1, "command shown once, not echoed twice");
    }
}

pub fn run() -> anyhow::Result<i32> {
    let _ = rune::set_app_icon(include_bytes!("../../assets/icon.png"));
    rune::run(AppSpec::<App> {
        scenes: SCENES,
        fonts: FONTS,
        families: ("Geist", "JetBrains Mono"),
        setup: Some(setup),
        poll: Some(poll),
        on_key: Some(on_key),
        min_size: Some((1040.0, 680.0)),
        ..AppSpec::new("Tether", (1440.0, 900.0), App::load, view)
    });
    Ok(0)
}
