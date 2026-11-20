use fuuin::cli::{self, Mode};

fn main() {
    let mode = match cli::parse() {
        Ok(m) => m,
        Err(e) => e.exit(),
    };
    let name = match mode {
        Mode::Version => {
            println!("{}", fuuin::fuuin_version());
            return;
        }
        Mode::Check { .. } => "check",
        Mode::Sandbox { .. } => "sandbox",
        Mode::Doctor => "doctor",
        Mode::RunSandbox(_) => "run-sandbox",
    };
    eprintln!("{name} mode: not implemented yet");
    std::process::exit(2);
}
