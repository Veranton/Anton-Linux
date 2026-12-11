//! Reads Falco's JSON alerts on stdin, rates each one and keeps a Markdown report.
//! It only reports: it never patches or changes anything.

use serde_json::Value;
use std::collections::VecDeque;
use std::fs;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};

/// How many recent alerts per rating the report lists. Counts include all of them.
const MAX_LISTED: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rating {
    High,
    Medium,
    Low,
}

impl Rating {
    const ALL: [Rating; 3] = [Rating::High, Rating::Medium, Rating::Low];

    fn label(self) -> &'static str {
        match self {
            Rating::High => "HIGH",
            Rating::Medium => "MEDIUM",
            Rating::Low => "LOW",
        }
    }

    fn action(self) -> &'static str {
        match self {
            Rating::High => "review now; a person approves any patch",
            Rating::Medium => "tell the team",
            Rating::Low => "include in the summary",
        }
    }
}

#[derive(Debug)]
struct Alert {
    time: String,
    rating: Rating,
    rule: String,
    place: String,
    command: String,
}

/// Falco's priority sets the rating. Anything inside an Anton container moves up one level.
fn rate(priority: &str, in_anton: bool) -> Rating {
    let base = match priority.to_ascii_lowercase().as_str() {
        "emergency" | "alert" | "critical" | "error" => Rating::High,
        "notice" | "informational" | "info" | "debug" => Rating::Low,
        // "warning", and anything unrecognised so it is not buried.
        _ => Rating::Medium,
    };
    match (in_anton, base) {
        (false, rating) => rating,
        (true, Rating::Low) => Rating::Medium,
        (true, _) => Rating::High,
    }
}

/// Alert text can be chosen by an attacker (file names, command lines), so remove
/// anything that could control the terminal or break out of the report's table.
fn clean(text: &str) -> String {
    let mut out: String = text
        .chars()
        .filter(|c| {
            !matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        })
        .map(|c| match c {
            c if c.is_control() => ' ',
            '`' => '\'',
            '|' => '/',
            c => c,
        })
        .take(160)
        .collect();
    if out.is_empty() {
        out.push('-');
    }
    out
}

/// Returns None for lines that are not Falco alerts.
fn parse(line: &str) -> Option<Alert> {
    let value: Value = serde_json::from_str(line).ok()?;
    let rule = value.get("rule")?.as_str()?;
    let priority = value.get("priority")?.as_str()?;
    let field = |key: &str| value["output_fields"][key].as_str().unwrap_or("");

    let image = field("container.image.repository");
    let name = field("container.name");
    let in_anton = image.contains("anton-linux-") || name.contains("anton-linux-");
    let place = [image, name]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or("host");

    Some(Alert {
        time: clean(value["time"].as_str().unwrap_or("")),
        rating: rate(priority, in_anton),
        rule: clean(rule),
        place: clean(place),
        command: clean(field("proc.cmdline")),
    })
}

#[derive(Default)]
struct Report {
    counts: [usize; 3],
    recent: [VecDeque<Alert>; 3],
}

impl Report {
    fn add(&mut self, alert: Alert) {
        let i = alert.rating as usize;
        self.counts[i] += 1;
        self.recent[i].push_back(alert);
        if self.recent[i].len() > MAX_LISTED {
            self.recent[i].pop_front();
        }
    }

    fn summary(&self) -> String {
        let [high, medium, low] = self.counts;
        format!(
            "{} alerts: {high} high, {medium} medium, {low} low",
            high + medium + low
        )
    }

    fn markdown(&self) -> String {
        let mut out = format!("# Anton Watch report\n\n{}\n", self.summary());
        for rating in Rating::ALL {
            let alerts = &self.recent[rating as usize];
            if alerts.is_empty() {
                continue;
            }
            out += &format!(
                "\n## {} ({})\n\nWhat to do: {}.\n\n| Time (UTC) | Rule | Where | Command |\n|---|---|---|---|\n",
                rating.label(),
                self.counts[rating as usize],
                rating.action()
            );
            for a in alerts {
                out += &format!(
                    "| {} | {} | `{}` | `{}` |\n",
                    a.time, a.rule, a.place, a.command
                );
            }
        }
        out
    }

    /// Write to a temporary file first so a reader never sees half a report.
    fn save(&self, path: &Path) -> io::Result<()> {
        let temp = path.with_extension("tmp");
        fs::write(&temp, self.markdown())?;
        fs::rename(temp, path)
    }
}

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let path = match (args.next().as_deref(), args.next()) {
        (None, _) => PathBuf::from("report.md"),
        (Some("--report"), Some(p)) => PathBuf::from(p),
        _ => {
            eprintln!("usage: anton-watch [--report FILE] < falco-json-alerts");
            std::process::exit(2);
        }
    };

    let mut report = Report::default();
    report.save(&path)?;
    eprintln!("Anton Watch is waiting for alerts.");

    for line in io::stdin().lock().split(b'\n') {
        let Some(alert) = parse(&String::from_utf8_lossy(&line?)) else {
            continue;
        };
        println!(
            "[{}] {} | {} | {}",
            alert.rating.label(),
            alert.rule,
            alert.place,
            alert.command
        );
        report.add(alert);
        report.save(&path)?;
    }

    println!("\n{}. Report: {}", report.summary(), path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_sets_rating() {
        assert_eq!(rate("Critical", false), Rating::High);
        assert_eq!(rate("Warning", false), Rating::Medium);
        assert_eq!(rate("Notice", false), Rating::Low);
        assert_eq!(rate("something new", false), Rating::Medium);
    }

    #[test]
    fn anton_containers_move_up_one_level() {
        assert_eq!(rate("Notice", true), Rating::Medium);
        assert_eq!(rate("Warning", true), Rating::High);
        let line = r#"{"rule":"R","priority":"Warning","output_fields":{"container.image.repository":"localhost/anton-linux-scanner","proc.cmdline":"sh"}}"#;
        assert_eq!(parse(line).unwrap().rating, Rating::High);
    }

    #[test]
    fn attacker_text_cannot_break_the_output() {
        let cleaned = clean("a\u{1b}[2J\n| b ` c\u{202E}");
        assert_eq!(cleaned, "a [2J / b ' c");
    }

    #[test]
    fn non_alert_lines_are_ignored() {
        assert!(parse("Falco initialized").is_none());
        assert!(parse(r#"{"hello":1}"#).is_none());
    }
}
