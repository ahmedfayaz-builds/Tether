pub mod backend;
pub mod components;
pub mod icons;
pub mod state;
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
        assert!(rt.find("footer-link").is_some());
        click(&mut rt, "nav-Scanner");
        assert_eq!(rt.state.sidebar_section, state::SidebarSection::Scanner);
        click(&mut rt, "sidebar-open-scanner");
        assert!(rt.find("netscan-target").is_some());
        click(&mut rt, "scanner-subtab-creds");
        assert!(rt.find("cred-search").is_some());
    }
}

pub fn run() -> anyhow::Result<i32> {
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
