#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

#[cfg(windows)]
fn attach_parent_console_if_cli() {
    let mut args = std::env::args_os().skip(1);
    let is_cli = match args.next() {
        Some(first) => !first.eq_ignore_ascii_case("gui"),
        None => false,
    };
    if is_cli {
        unsafe {
            let _ = windows_sys::Win32::System::Console::AttachConsole(
                windows_sys::Win32::System::Console::ATTACH_PARENT_PROCESS,
            );
        }
    }
}

fn main() {
    #[cfg(windows)]
    attach_parent_console_if_cli();
    match tether::cli::run() {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(1);
        }
    }
}
