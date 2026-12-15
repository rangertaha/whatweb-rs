use std::io::{self, IsTerminal};
use std::process::ExitCode;

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let tty = io::stdout().is_terminal();
    let mut out = io::stdout().lock();
    let mut err = io::stderr();
    let code = whatweb_rs::cli::run(&argv, &mut out, &mut err, tty);
    ExitCode::from(code as u8)
}
