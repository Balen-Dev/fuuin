use fuuin::cli::{self, Mode};

fn main() -> std::process::ExitCode {
    let mode = match cli::parse() {
        Ok(m) => m,
        Err(e) => e.exit(),
    };
    let name = match mode {
        Mode::Version => {
            println!("{}", fuuin::fuuin_version());
            return std::process::ExitCode::SUCCESS;
        }
        Mode::Check { file, vt_key, json } => {
            return fuuin::check::run_check(&file, vt_key.as_deref(), json);
        }
        Mode::Sandbox { .. } => "sandbox",
        Mode::Doctor => return fuuin::doctor::run_doctor(),
        Mode::RunSandbox(_) => "run-sandbox",
    };
    eprintln!("{name} mode: not implemented yet");
    std::process::ExitCode::from(2)
}
