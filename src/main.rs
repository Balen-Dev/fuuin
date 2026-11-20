use fuuin::cli::{self, Mode};
use fuuin::sandbox::front::{self, SandboxRequest};

fn main() -> std::process::ExitCode {
    let mode = match cli::parse() {
        Ok(m) => m,
        Err(e) => e.exit(),
    };
    match mode {
        Mode::Version => {
            println!("{}", fuuin::fuuin_version());
            std::process::ExitCode::SUCCESS
        }
        Mode::Check { file, vt_key, json } => {
            fuuin::check::run_check(&file, vt_key.as_deref(), json)
        }
        Mode::Sandbox {
            file,
            net,
            root_password,
            user,
            hostname,
            lived_in,
            cpus,
            mem,
            disk,
        } => front::run_sandbox(SandboxRequest {
            file,
            net,
            root_password,
            user,
            hostname,
            lived_in,
            cpus,
            mem,
            disk,
        }),
        Mode::Doctor => fuuin::doctor::run_doctor(),
        Mode::RunSandbox(args) => fuuin::sandbox::runner::run_cli(&args),
    }
}
