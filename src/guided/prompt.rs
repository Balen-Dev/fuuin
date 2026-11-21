//! Prompt abstraction for guided mode, with a scripted test double.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::rc::Rc;

/// Esc or Ctrl-C at a prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cancel;

/// One selectable row: a label and a dim hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub label: String,
    pub hint: String,
}

impl Item {
    pub fn new(label: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            hint: hint.into(),
        }
    }
}

/// An input validator. Owned and `'static` so a terminal prompt can keep it
/// and check each answer before accepting it.
pub type Validator = Rc<dyn Fn(&str) -> Result<(), String>>;

pub trait Prompter {
    fn select(&mut self, prompt: &str, items: &[Item], initial: usize) -> Result<usize, Cancel>;
    fn input(
        &mut self,
        prompt: &str,
        default: Option<&str>,
        validate: Validator,
    ) -> Result<String, Cancel>;
    fn file(&mut self, prompt: &str) -> Result<PathBuf, Cancel>;
    /// A hidden answer. With a non-empty `confirm`, the answer is asked
    /// twice (`prompt`, then `confirm`) and asked again until both match;
    /// an empty answer is not accepted. With an empty `confirm`, it is
    /// asked once and an empty answer is allowed (the VirusTotal key).
    fn password(&mut self, prompt: &str, confirm: &str) -> Result<String, Cancel>;
    fn confirm(&mut self, prompt: &str, default: bool) -> Result<bool, Cancel>;
    /// A filterable list; answers the picked row's index. Empty `rows`
    /// answers `Cancel`.
    fn list(&mut self, prompt: &str, rows: &[(String, String)]) -> Result<usize, Cancel>;
    /// True once a prompt failed for a reason other than Esc or Ctrl-C (the
    /// terminal broke); the guided loop then ends with exit code 1.
    fn failed(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Pick(usize),
    Text(String),
    Path(PathBuf),
    Yes(bool),
    Cancel,
    Done,
    /// The prompt fails (a terminal error, not Esc): answers `Cancel` and
    /// marks the prompter as failed.
    Fail,
}

/// Test double: replays queued answers and records every prompt text.
#[derive(Debug, Default)]
pub struct Scripted {
    pub answers: VecDeque<Answer>,
    pub asked: Vec<String>,
    pub failed: bool,
}

impl Scripted {
    pub fn new(answers: impl IntoIterator<Item = Answer>) -> Self {
        Self {
            answers: answers.into_iter().collect(),
            asked: Vec::new(),
            failed: false,
        }
    }

    fn next(&mut self, prompt: &str) -> Answer {
        self.asked.push(prompt.to_string());
        let a = self
            .answers
            .pop_front()
            .unwrap_or_else(|| panic!("Scripted: no answer queued for prompt {prompt:?}"));
        if a == Answer::Fail {
            self.failed = true;
            return Answer::Cancel;
        }
        a
    }
}

impl Prompter for Scripted {
    fn select(&mut self, prompt: &str, _items: &[Item], _initial: usize) -> Result<usize, Cancel> {
        match self.next(prompt) {
            Answer::Pick(i) => Ok(i),
            Answer::Cancel => Err(Cancel),
            a => panic!("Scripted: select {prompt:?} got {a:?}"),
        }
    }

    fn input(
        &mut self,
        prompt: &str,
        _default: Option<&str>,
        _validate: Validator,
    ) -> Result<String, Cancel> {
        match self.next(prompt) {
            Answer::Text(s) => Ok(s),
            Answer::Cancel => Err(Cancel),
            a => panic!("Scripted: input {prompt:?} got {a:?}"),
        }
    }

    fn file(&mut self, prompt: &str) -> Result<PathBuf, Cancel> {
        match self.next(prompt) {
            Answer::Path(p) => Ok(p),
            Answer::Cancel => Err(Cancel),
            a => panic!("Scripted: file {prompt:?} got {a:?}"),
        }
    }

    fn password(&mut self, prompt: &str, _confirm: &str) -> Result<String, Cancel> {
        match self.next(prompt) {
            Answer::Text(s) => Ok(s),
            Answer::Cancel => Err(Cancel),
            a => panic!("Scripted: password {prompt:?} got {a:?}"),
        }
    }

    fn confirm(&mut self, prompt: &str, _default: bool) -> Result<bool, Cancel> {
        match self.next(prompt) {
            Answer::Yes(b) => Ok(b),
            Answer::Cancel => Err(Cancel),
            a => panic!("Scripted: confirm {prompt:?} got {a:?}"),
        }
    }

    fn list(&mut self, prompt: &str, _rows: &[(String, String)]) -> Result<usize, Cancel> {
        match self.next(prompt) {
            Answer::Done => Ok(0),
            Answer::Pick(i) => Ok(i),
            Answer::Cancel => Err(Cancel),
            a => panic!("Scripted: list {prompt:?} got {a:?}"),
        }
    }

    fn failed(&self) -> bool {
        self.failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripted_records_prompts_and_cancels() {
        let mut s = Scripted::new([Answer::Cancel]);
        let items = [Item::new("a", "b")];
        assert!(s.select("What do you want to do?", &items, 0).is_err());
        assert_eq!(s.asked, vec!["What do you want to do?".to_string()]);
    }
}
