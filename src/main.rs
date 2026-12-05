use std::io::IsTerminal;

use fuuin::cli::{self, Mode};
use fuuin::guided::{self, Start};
use fuuin::sandbox::front::{self, SandboxRequest};

fn main() -> std::process::ExitCode {
    let mode = match cli::parse() {
        Ok(m) => m,
        Err(e) => e.exit(),
    };
    // Plain listings for scripts: no gate, no rail.
    match mode {
        Mode::Sessions => return fuuin::home::run_sessions_flag(true),
        Mode::SessionDir => return fuuin::home::run_sessions_flag(false),
        Mode::Report(dir) => return fuuin::report::run_report_flag(&dir),
        _ => {}
    }
    let json = matches!(mode, Mode::Check { json: true, .. });
    let guided = guided::gate(
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
        std::io::stderr().is_terminal(),
        fuuin::ui::is_plain(),
        json,
    );
    match mode {
        Mode::Version => {
            println!("{}", fuuin::fuuin_version());
            std::process::ExitCode::SUCCESS
        }
        Mode::HardenLima => fuuin::sandbox::front::run_harden_lima(),
        Mode::Menu if guided => guided::run(Start::Menu),
        Mode::Menu => cli::missing_mode_error().exit(),
        Mode::Check { file, vt_key, .. } if guided => guided::run(Start::Check { file, vt_key }),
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
            verbose,
            memory_check,
        } => {
            let req = SandboxRequest {
                file,
                net,
                root_password,
                user,
                hostname,
                lived_in,
                cpus,
                mem,
                disk,
                verbose,
                memory_check,
            };
            if guided {
                guided::run(Start::Sandbox(req))
            } else {
                front::run_sandbox(req)
            }
        }
        Mode::Doctor if guided => guided::run(Start::Doctor),
        Mode::Doctor => fuuin::doctor::run_doctor(),
        Mode::RunSandbox(args) => fuuin::sandbox::runner::run_cli(&args),
        Mode::KernelSymbols(args) => fuuin::sandbox::runner::ksyms::run_cli(&args),
        Mode::Sessions | Mode::SessionDir | Mode::Report(_) => {
            unreachable!("handled before the gate")
        }
    }
}
