//! Guided answers to the sandbox questions: settings, network, password.

use std::io::Write;
use std::rc::Rc;

use crate::cli::{MemoryCheck, NetChoice};
use crate::persona::{random_hostname, random_user};
use crate::sandbox::front::{
    FORWARD_PROMPT, Resources, SandboxQuestions, SandboxRequest, resolve_resources,
};
use crate::sandbox::runner::rootfs::{valid_hostname, valid_password, valid_username};
use crate::ui::rail;

use super::prompt::{Cancel, Item, Prompter, Validator};

const PW_PROMPT: &str = crate::sandbox::front::ROOT_PASSWORD_PROMPT;
const PW_CONFIRM: &str = "Repeat the password";
const PW_RULE: &str = "Use a non-empty password on a single line.";
const NET_NOTE: &str = "With network the sample can reach its servers and show more behaviour, \
                        but it talks to the internet from your connection.";

/// Shown whenever the memory check is periodic.
pub const MEMORY_WARNING: &str = "Each checkpoint pauses the guest for a few seconds, keeps the changed pages in RAM until they are analysed, and a sample can notice the pause.";

/// Guided answers to the sandbox questions, drawn on the rail.
pub struct GuidedQuestions<'a> {
    pub p: &'a mut dyn Prompter,
    pub out: &'a mut dyn Write,
}

fn net_text(n: NetChoice) -> &'static str {
    match n {
        NetChoice::On => "network on",
        NetChoice::Off => "no network",
    }
}

fn mem_text(mib: u32) -> String {
    if mib.is_multiple_of(1024) {
        format!("{} GiB", mib / 1024)
    } else {
        format!("{mib} MiB")
    }
}

/// One-line summary of the sandbox settings, as shown next to "Use defaults".
pub fn summary(
    net: NetChoice,
    user: Option<&str>,
    host: Option<&str>,
    r: Resources,
    memory: MemoryCheck,
) -> String {
    let persona = if user.is_none() && host.is_none() {
        "random persona".to_string()
    } else {
        format!("{}@{}", user.unwrap_or("random"), host.unwrap_or("random"))
    };
    let cpus = if r.cpus == 1 {
        "1 CPU".to_string()
    } else {
        format!("{} CPUs", r.cpus)
    };
    format!(
        "{} · {persona} · {cpus} · {} · {} GiB disk · {}",
        net_text(net),
        mem_text(r.mem_mib),
        r.disk_gib,
        memory.summary_word()
    )
}

/// Every setting the Customize step could ask was given by a flag. The
/// memory check is not required: it defaults to off, so a run with every
/// older flag still goes straight on.
fn all_given(req: &SandboxRequest) -> bool {
    req.net.is_some()
        && req.user.is_some()
        && req.hostname.is_some()
        && req.lived_in
        && req.cpus.is_some()
        && req.mem.is_some()
        && req.disk.is_some()
        && req.verbose
}

fn yes_no(b: bool) -> &'static str {
    if b { "Yes" } else { "No" }
}

impl GuidedQuestions<'_> {
    fn put(&mut self, s: &str) {
        let _ = writeln!(self.out, "{s}");
        let _ = self.out.flush();
    }

    /// Asks `prompt` until the answer passes `check`; blank gives `default`.
    fn ask_valid(
        &mut self,
        prompt: &str,
        default: &str,
        check: Validator,
    ) -> Result<String, Cancel> {
        let inner = Rc::clone(&check);
        let validate: Validator = Rc::new(move |s: &str| {
            let t = s.trim();
            if t.is_empty() { Ok(()) } else { inner(t) }
        });
        loop {
            let def = (!default.is_empty()).then_some(default);
            let v = self.p.input(prompt, def, Rc::clone(&validate))?;
            let t = v.trim();
            let t = if t.is_empty() { default } else { t };
            if t.is_empty() {
                return Ok(String::new());
            }
            match check(t) {
                Ok(()) => return Ok(t.to_string()),
                Err(e) => self.put(&rail::error(&e, "")),
            }
        }
    }

    fn customize(&mut self, req: &mut SandboxRequest, d: Resources) -> Result<(), Cancel> {
        match req.net {
            Some(n) => self.put(&rail::answered(
                "Allow the sandbox to reach the internet?",
                yes_no(n == NetChoice::On),
            )),
            None => {
                self.put(&rail::note(NET_NOTE));
                let yes = self
                    .p
                    .confirm("Allow the sandbox to reach the internet?", false)?;
                req.net = Some(if yes { NetChoice::On } else { NetChoice::Off });
            }
        }
        let name_rule = |ok: fn(&str) -> bool, what: &'static str| {
            move |s: &str| {
                if ok(s) {
                    Ok(())
                } else {
                    Err(format!("{what}: lowercase letters, digits and dashes"))
                }
            }
        };
        match &req.hostname {
            Some(h) => self.put(&rail::answered("Hostname", h)),
            None => {
                let rule = name_rule(valid_hostname, "Hostname");
                let h = self.ask_valid("Hostname", &random_hostname(), Rc::new(rule))?;
                req.hostname = (!h.is_empty()).then_some(h);
            }
        }
        match &req.user {
            Some(u) => self.put(&rail::answered("User name", u)),
            None => {
                let rule = name_rule(valid_username, "User name");
                let u = self.ask_valid("User name", &random_user(), Rc::new(rule))?;
                req.user = (!u.is_empty()).then_some(u);
            }
        }
        if req.lived_in {
            self.put(&rail::answered("Add lived-in files?", "Yes"));
        } else {
            req.lived_in = self.p.confirm("Add lived-in files?", false)?;
        }
        match req.cpus {
            Some(c) => self.put(&rail::answered("CPUs", &c.to_string())),
            None => {
                let rule = |s: &str| match s.parse::<u32>() {
                    Ok(n) if n >= 1 => Ok(()),
                    _ => Err("Use a whole number of CPUs, 1 or more.".to_string()),
                };
                let c = self.ask_valid("CPUs", &d.cpus.to_string(), Rc::new(rule))?;
                req.cpus = c.parse().ok();
            }
        }
        match &req.mem {
            Some(m) => self.put(&rail::answered("Memory", m)),
            None => {
                let rule = move |s: &str| resolve_resources(d, None, Some(s), None).map(|_| ());
                let m = self.ask_valid("Memory", &format!("{}M", d.mem_mib), Rc::new(rule))?;
                req.mem = Some(m);
            }
        }
        match &req.disk {
            Some(x) => self.put(&rail::answered("Disk", x)),
            None => {
                let rule = move |s: &str| resolve_resources(d, None, None, Some(s)).map(|_| ());
                let x = self.ask_valid("Disk", &format!("{}G", d.disk_gib), Rc::new(rule))?;
                req.disk = Some(x);
            }
        }
        if req.verbose {
            self.put(&rail::answered("Show full setup details?", "Yes"));
        } else {
            req.verbose = self.p.confirm("Show full setup details?", false)?;
        }
        match req.memory_check {
            Some(m) => self.put(&rail::answered("Memory check", &m.summary_word())),
            None => {
                let items = [
                    Item::new("Off", ""),
                    Item::new("At the end", ""),
                    Item::new("Every N minutes", ""),
                ];
                req.memory_check = Some(match self.p.select("Memory check", &items, 0)? {
                    0 => MemoryCheck::Off,
                    1 => MemoryCheck::End,
                    _ => {
                        let rule = |s: &str| match s.parse::<u32>() {
                            Ok(n) if (1..=120).contains(&n) => Ok(()),
                            _ => Err("Use a whole number of minutes, 1 to 120.".to_string()),
                        };
                        let n =
                            self.ask_valid("Minutes between checkpoints", "5", Rc::new(rule))?;
                        MemoryCheck::Every(n.parse().unwrap_or(5))
                    }
                });
            }
        }
        Ok(())
    }
}

impl SandboxQuestions for GuidedQuestions<'_> {
    fn settings(&mut self, req: &mut SandboxRequest, defaults: Resources) -> Result<(), ()> {
        let res = resolve_resources(defaults, req.cpus, req.mem.as_deref(), req.disk.as_deref())
            .unwrap_or(defaults);
        let line = summary(
            req.net.unwrap_or(NetChoice::Off),
            req.user.as_deref(),
            req.hostname.as_deref(),
            res,
            req.memory_check.unwrap_or(MemoryCheck::Off),
        );
        if all_given(req) {
            self.put(&rail::answered("Settings", &line));
        } else {
            let items = [Item::new("Use defaults", line), Item::new("Customize", "")];
            match self.p.select("Settings", &items, 0).map_err(|_| ())? {
                0 => {}
                _ => self.customize(req, defaults).map_err(|_| ())?,
            }
        }
        // A periodic check (from a flag or the prompt) always carries the warning, once.
        if matches!(req.memory_check, Some(MemoryCheck::Every(_))) {
            self.put(&rail::warn(MEMORY_WARNING));
        }
        Ok(())
    }

    fn net(&mut self, given: Option<NetChoice>) -> Result<NetChoice, ()> {
        Ok(given.unwrap_or(NetChoice::Off))
    }

    fn allow_forwarding(&mut self) -> Result<bool, ()> {
        self.p.confirm(FORWARD_PROMPT, false).map_err(|_| ())
    }

    fn password(&mut self, given: Option<&str>) -> Result<String, ()> {
        if let Some(g) = given {
            if valid_password(g) {
                return Ok(g.to_string());
            }
            self.put(&rail::error(
                "the given root password is empty or spans lines",
                PW_RULE,
            ));
        }
        loop {
            let pw = self.p.password(PW_PROMPT, PW_CONFIRM).map_err(|_| ())?;
            if valid_password(&pw) {
                return Ok(pw);
            }
            self.put(&rail::error(PW_RULE, ""));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guided::prompt::{Answer, Scripted};
    use console::strip_ansi_codes as strip;
    use std::path::PathBuf;

    const R: Resources = Resources {
        cpus: 2,
        mem_mib: 2048,
        disk_gib: 16,
    };

    fn req() -> SandboxRequest {
        SandboxRequest {
            file: PathBuf::from("/tmp/sample"),
            net: None,
            root_password: None,
            user: None,
            hostname: None,
            lived_in: false,
            cpus: None,
            mem: None,
            disk: None,
            verbose: false,
            memory_check: None,
        }
    }

    #[test]
    fn summary_text() {
        assert_eq!(
            summary(NetChoice::Off, None, None, R, MemoryCheck::Off),
            "no network · random persona · 2 CPUs · 2 GiB · 16 GiB disk · no memory check"
        );
        assert_eq!(
            summary(
                NetChoice::On,
                Some("alice"),
                None,
                Resources {
                    cpus: 1,
                    mem_mib: 1536,
                    disk_gib: 8
                },
                MemoryCheck::Every(5)
            ),
            "network on · alice@random · 1 CPU · 1536 MiB · 8 GiB disk · every 5 min"
        );
    }

    #[test]
    fn all_flags_writes_answered_summary_and_asks_nothing() {
        let mut r = req();
        r.net = Some(NetChoice::On);
        r.user = Some("bob".into());
        r.hostname = Some("web-1".into());
        r.lived_in = true;
        r.cpus = Some(4);
        r.mem = Some("4G".into());
        r.disk = Some("20G".into());
        r.verbose = true;
        r.memory_check = Some(MemoryCheck::End);
        let mut p = Scripted::new([]);
        let mut out = Vec::new();
        GuidedQuestions {
            p: &mut p,
            out: &mut out,
        }
        .settings(&mut r, R)
        .unwrap();
        assert!(p.asked.is_empty());
        let s = strip(&String::from_utf8(out).unwrap()).to_string();
        assert!(s.contains("◇  Settings"), "{s}");
        assert!(
            s.contains(
                "network on · bob@web-1 · 4 CPUs · 4 GiB · 20 GiB disk · memory check at end"
            ),
            "{s}"
        );
    }

    #[test]
    fn all_old_flags_without_memory_check_ask_nothing() {
        let mut r = req();
        r.net = Some(NetChoice::Off);
        r.user = Some("bob".into());
        r.hostname = Some("web-1".into());
        r.lived_in = true;
        r.cpus = Some(2);
        r.mem = Some("2G".into());
        r.disk = Some("16G".into());
        r.verbose = true;
        let mut p = Scripted::new([]);
        let mut out = Vec::new();
        GuidedQuestions {
            p: &mut p,
            out: &mut out,
        }
        .settings(&mut r, R)
        .unwrap();
        assert!(p.asked.is_empty(), "{:?}", p.asked);
        let s = strip(&String::from_utf8(out).unwrap()).to_string();
        assert!(s.contains("no memory check"), "{s}");
        assert_eq!(r.memory_check, None);
    }

    #[test]
    fn customize_asks_in_order_and_writes_answers() {
        let mut r = req();
        let mut p = Scripted::new([
            Answer::Pick(1),
            Answer::Yes(true),
            Answer::Text("host-a".into()),
            Answer::Text("".into()),
            Answer::Yes(true),
            Answer::Text("3".into()),
            Answer::Text("3G".into()),
            Answer::Text("".into()),
            Answer::Yes(true),
            Answer::Pick(0),
        ]);
        let mut out = Vec::new();
        let mut q = GuidedQuestions {
            p: &mut p,
            out: &mut out,
        };
        q.settings(&mut r, R).unwrap();
        assert_eq!(q.net(r.net), Ok(NetChoice::On));
        assert_eq!(
            p.asked,
            vec![
                "Settings",
                "Allow the sandbox to reach the internet?",
                "Hostname",
                "User name",
                "Add lived-in files?",
                "CPUs",
                "Memory",
                "Disk",
                "Show full setup details?",
                "Memory check",
            ]
        );
        assert_eq!(r.net, Some(NetChoice::On));
        assert_eq!(r.hostname.as_deref(), Some("host-a"));
        // Enter on "User name" keeps the pre-filled random persona name.
        let user = r.user.as_deref().expect("user name pre-filled");
        assert!(valid_username(user), "{user}");
        assert!(!crate::persona::is_blocklisted(user), "{user}");
        assert!(r.lived_in);
        assert_eq!(r.cpus, Some(3));
        assert_eq!(r.mem.as_deref(), Some("3G"));
        assert_eq!(r.disk.as_deref(), Some("16G"));
        assert!(r.verbose);
    }

    /// The answers up to and including `Show full setup details?` in a
    /// Customize run that keeps every default.
    fn customize_prefix() -> Vec<Answer> {
        vec![
            Answer::Pick(1),
            Answer::Yes(false),
            Answer::Text("".into()),
            Answer::Text("".into()),
            Answer::Yes(false),
            Answer::Text("".into()),
            Answer::Text("".into()),
            Answer::Text("".into()),
            Answer::Yes(false),
        ]
    }

    #[test]
    fn customize_asks_memory_check_and_warns() {
        let mut r = req();
        let mut answers = customize_prefix();
        answers.extend([Answer::Pick(2), Answer::Text("10".into())]);
        let mut p = Scripted::new(answers);
        let mut out = Vec::new();
        GuidedQuestions {
            p: &mut p,
            out: &mut out,
        }
        .settings(&mut r, R)
        .unwrap();
        assert_eq!(r.memory_check, Some(MemoryCheck::Every(10)));
        let n = p.asked.len();
        assert_eq!(p.asked[n - 2], "Memory check");
        assert_eq!(p.asked[n - 1], "Minutes between checkpoints");
        let s = strip(&String::from_utf8(out).unwrap()).to_string();
        assert_eq!(s.matches(MEMORY_WARNING).count(), 1, "{s}");
        assert!(s.contains(&format!("⚠ {MEMORY_WARNING}")), "{s}");
    }

    #[test]
    fn customize_at_the_end_has_no_warning() {
        let mut r = req();
        let mut answers = customize_prefix();
        answers.push(Answer::Pick(1));
        let mut p = Scripted::new(answers);
        let mut out = Vec::new();
        GuidedQuestions {
            p: &mut p,
            out: &mut out,
        }
        .settings(&mut r, R)
        .unwrap();
        assert_eq!(r.memory_check, Some(MemoryCheck::End));
        let s = strip(&String::from_utf8(out).unwrap()).to_string();
        assert!(!s.contains("pauses the guest"), "{s}");
    }

    #[test]
    fn customize_default_is_off() {
        let mut r = req();
        let mut answers = customize_prefix();
        answers.push(Answer::Pick(0));
        let mut p = Scripted::new(answers);
        let mut out = Vec::new();
        GuidedQuestions {
            p: &mut p,
            out: &mut out,
        }
        .settings(&mut r, R)
        .unwrap();
        assert_eq!(r.memory_check, Some(MemoryCheck::Off));
        let s = strip(&String::from_utf8(out).unwrap()).to_string();
        assert!(!s.contains("pauses the guest"), "{s}");
    }

    #[test]
    fn a_periodic_flag_shows_answered_and_warns_once_even_on_defaults() {
        // Customize: the value is shown as answered, not asked.
        let mut r = req();
        r.memory_check = Some(MemoryCheck::Every(5));
        let mut answers = customize_prefix();
        answers.truncate(9);
        let mut p = Scripted::new(answers);
        let mut out = Vec::new();
        GuidedQuestions {
            p: &mut p,
            out: &mut out,
        }
        .settings(&mut r, R)
        .unwrap();
        assert!(!p.asked.iter().any(|a| a == "Memory check"));
        let s = strip(&String::from_utf8(out).unwrap()).to_string();
        assert!(s.contains("Memory check"), "{s}");
        assert_eq!(s.matches(MEMORY_WARNING).count(), 1, "{s}");
        assert!(s.contains(&format!("⚠ {MEMORY_WARNING}")), "{s}");
        // Use defaults: the flag still wins and still warns.
        let mut r = req();
        r.memory_check = Some(MemoryCheck::Every(5));
        let mut p = Scripted::new([Answer::Pick(0)]);
        let mut out = Vec::new();
        GuidedQuestions {
            p: &mut p,
            out: &mut out,
        }
        .settings(&mut r, R)
        .unwrap();
        let s = strip(&String::from_utf8(out).unwrap()).to_string();
        assert_eq!(s.matches(MEMORY_WARNING).count(), 1, "{s}");
        assert!(s.contains(&format!("⚠ {MEMORY_WARNING}")), "{s}");
    }

    #[test]
    fn use_defaults_leaves_request_and_net_is_off() {
        let mut r = req();
        let mut p = Scripted::new([Answer::Pick(0)]);
        let mut out = Vec::new();
        let mut q = GuidedQuestions {
            p: &mut p,
            out: &mut out,
        };
        q.settings(&mut r, R).unwrap();
        assert_eq!(q.net(r.net), Ok(NetChoice::Off));
        assert_eq!(r.cpus, None);
        assert_eq!(r.hostname, None);
        assert_eq!(r.memory_check, None);
    }

    #[test]
    fn cancel_in_settings_is_err() {
        let mut r = req();
        let mut p = Scripted::new([Answer::Cancel]);
        let mut out = Vec::new();
        let mut q = GuidedQuestions {
            p: &mut p,
            out: &mut out,
        };
        assert_eq!(q.settings(&mut r, R), Err(()));
    }

    #[test]
    fn password_given_or_asked_until_valid() {
        let mut p = Scripted::new([Answer::Text("".into()), Answer::Text("pw".into())]);
        let mut out = Vec::new();
        let mut q = GuidedQuestions {
            p: &mut p,
            out: &mut out,
        };
        assert_eq!(q.password(Some("given")), Ok("given".into()));
        assert_eq!(q.password(None), Ok("pw".into()));
        assert_eq!(
            p.asked,
            vec![
                "Root password for the sandbox (used for su inside it, and readable by the sample, so never reuse a real one)",
                "Root password for the sandbox (used for su inside it, and readable by the sample, so never reuse a real one)",
            ]
        );
        let s = strip(&String::from_utf8(out).unwrap()).to_string();
        assert!(s.contains("Use a non-empty password on a single line."));
        let mut p = Scripted::new([Answer::Cancel]);
        let mut out = Vec::new();
        let mut q = GuidedQuestions {
            p: &mut p,
            out: &mut out,
        };
        assert_eq!(q.password(None), Err(()));
    }

    #[test]
    fn forwarding_prompt_is_asked_only_when_needed() {
        let mut p = Scripted::new([Answer::Yes(false), Answer::Yes(true)]);
        let mut out = Vec::new();
        let mut q = GuidedQuestions {
            p: &mut p,
            out: &mut out,
        };
        assert_eq!(q.allow_forwarding(), Ok(false));
        assert_eq!(q.allow_forwarding(), Ok(true));
        assert_eq!(
            p.asked[0],
            "Allow IPv4 forwarding on this host for this session? It is turned off again when the session ends."
        );
    }
}
