//! Menu item lists for guided mode.

use super::prompt::Item;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Check,
    Sandbox,
    Sessions,
    Doctor,
    Quit,
}

pub fn action_items() -> Vec<(Action, Item)> {
    vec![
        (
            Action::Check,
            Item::new("Check a file", "look up its hash on VirusTotal"),
        ),
        (
            Action::Sandbox,
            Item::new("Sandbox a file", "open it in a disposable MicroVM"),
        ),
        (
            Action::Sessions,
            Item::new("Past sessions", "open a previous run's folder"),
        ),
        (
            Action::Doctor,
            Item::new("Health check", "make sure everything is set up"),
        ),
        (Action::Quit, Item::new("Quit", "")),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    GoToFolder,
    Sandbox,
    ShowEngines,
    CheckAnother,
    CheckThis,
    SandboxAgain,
    Menu,
    Quit,
}

pub fn next_after_check(found: bool, unknown: bool) -> Vec<(Next, Item)> {
    let hint = if unknown {
        "recommended"
    } else {
        "disposable MicroVM, no network"
    };
    let mut v = vec![(Next::Sandbox, Item::new("Open it in the sandbox", hint))];
    if found {
        v.push((Next::ShowEngines, Item::new("Show all engines", "")));
    }
    v.push((Next::CheckAnother, Item::new("Check another file", "")));
    v.push((Next::Quit, Item::new("Quit", "")));
    v
}

pub fn next_after_sandbox(already_checked: bool, has_folder: bool) -> Vec<(Next, Item)> {
    let mut v = Vec::new();
    if has_folder {
        v.push((Next::GoToFolder, Item::new("Go to the session folder", "")));
    }
    v.push((Next::SandboxAgain, Item::new("Sandbox it again", "")));
    if !already_checked {
        v.push((
            Next::CheckThis,
            Item::new("Check this file on VirusTotal", ""),
        ));
    }
    v.push((Next::CheckAnother, Item::new("Check another file", "")));
    v.push((Next::Quit, Item::new("Quit", "")));
    v
}

pub fn next_after_doctor() -> Vec<(Next, Item)> {
    vec![
        (Next::Menu, Item::new("Back to the menu", "")),
        (Next::Quit, Item::new("Quit", "")),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menus_order_and_hints() {
        let m = next_after_check(false, true);
        let k: Vec<Next> = m.iter().map(|(n, _)| *n).collect();
        assert_eq!(k, vec![Next::Sandbox, Next::CheckAnother, Next::Quit]);
        assert_eq!(m[0].1.hint, "recommended");
        let m = next_after_check(true, false);
        assert_eq!(m[1].0, Next::ShowEngines);
        assert_eq!(m[0].1.hint, "disposable MicroVM, no network");
        let m = next_after_sandbox(true, false);
        assert!(m.iter().all(|(n, _)| *n != Next::CheckThis));
        assert_eq!(next_after_sandbox(false, false)[1].0, Next::CheckThis);
        assert_eq!(next_after_doctor().len(), 2);
        let a: Vec<Action> = action_items().iter().map(|(a, _)| *a).collect();
        assert_eq!(
            a,
            vec![
                Action::Check,
                Action::Sandbox,
                Action::Sessions,
                Action::Doctor,
                Action::Quit
            ]
        );
    }

    #[test]
    fn menu_has_sessions_between_sandbox_and_doctor() {
        let items = action_items();
        let i = items
            .iter()
            .position(|(a, _)| *a == Action::Sessions)
            .unwrap();
        assert_eq!(items[i - 1].0, Action::Sandbox);
        assert_eq!(items[i + 1].0, Action::Doctor);
        assert_eq!(
            items[i].1,
            Item::new("Past sessions", "open a previous run's folder")
        );
    }

    #[test]
    fn go_to_folder_first_when_folder_exists() {
        for checked in [false, true] {
            let m = next_after_sandbox(checked, true);
            assert_eq!(m[0].0, Next::GoToFolder);
            assert_eq!(m[0].1, Item::new("Go to the session folder", ""));
            assert_eq!(m[1].0, Next::SandboxAgain);
            let m = next_after_sandbox(checked, false);
            assert!(m.iter().all(|(n, _)| *n != Next::GoToFolder));
            assert_eq!(m[0].0, Next::SandboxAgain);
        }
    }
}
