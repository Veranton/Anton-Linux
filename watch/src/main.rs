use serde_json::Value;
use std::collections::VecDeque;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

const MAX_LISTED: usize = 200;
const ANTON_IMAGES: [&str; 2] = ["anton-linux-scanner", "anton-linux-dashboard"];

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
    target: String,
    command: String,
}

fn rate(priority: &str, in_anton: bool) -> Rating {
    let base = match priority.to_ascii_lowercase().as_str() {
        "emergency" | "alert" | "critical" | "error" => Rating::High,
        "notice" | "informational" | "info" | "debug" => Rating::Low,
        _ => Rating::Medium,
    };
    match (in_anton, base) {
        (false, rating) => rating,
        (true, Rating::Low) => Rating::Medium,
        (true, _) => Rating::High,
    }
}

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

fn parse(line: &str, anton_images: [&str; 2]) -> Option<Alert> {
    let value: Value = serde_json::from_str(line).ok()?;
    let rule = value.get("rule")?.as_str()?;
    let priority = value.get("priority")?.as_str()?;
    let field = |key: &str| {
        value["output_fields"][key]
            .as_str()
            .filter(|text| !text.is_empty() && *text != "<NA>")
    };

    let image = field("container.image.repository");
    let in_anton = image.is_some_and(|image| anton_images.contains(&image));
    let place = image.or_else(|| field("container.name")).unwrap_or("host");
    let target = match (field("fs.path.source"), field("fs.path.target")) {
        (Some(from), Some(to)) if from != to => format!("{} → {}", clean(from), clean(to)),
        (from, to) => clean(
            to.or(from)
                .or_else(|| field("fs.path.name"))
                .or_else(|| field("fd.name"))
                .unwrap_or(""),
        ),
    };

    Some(Alert {
        time: clean(value["time"].as_str().unwrap_or("")),
        rating: rate(priority, in_anton),
        rule: clean(rule),
        place: clean(place),
        target,
        command: clean(field("proc.cmdline").unwrap_or("")),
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
                "\n## {} ({})\n\nWhat to do: {}.\n\n| Time (UTC) | Rule | Where | Target | Command |\n|---|---|---|---|---|\n",
                rating.label(),
                self.counts[rating as usize],
                rating.action()
            );
            for a in alerts {
                out += &format!(
                    "| {} | {} | `{}` | `{}` | `{}` |\n",
                    a.time, a.rule, a.place, a.target, a.command
                );
            }
        }
        out
    }

    fn save(&self, path: &Path) -> io::Result<()> {
        let dir = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut file = NamedTempFile::new_in(dir)?;
        file.write_all(self.markdown().as_bytes())?;
        file.persist(path)?;
        Ok(())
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
    let scanner = std::env::var("ANTON_SCANNER_REPOSITORY");
    let dashboard = std::env::var("ANTON_DASHBOARD_REPOSITORY");
    let anton_images = [
        scanner.as_deref().unwrap_or(ANTON_IMAGES[0]),
        dashboard.as_deref().unwrap_or(ANTON_IMAGES[1]),
    ];
    report.save(&path)?;
    eprintln!("Anton Watch is waiting for alerts.");

    for line in io::stdin().lock().split(b'\n') {
        let Some(alert) = parse(&String::from_utf8_lossy(&line?), anton_images) else {
            continue;
        };
        println!(
            "[{}] {} | {} | {} | {}",
            alert.rating.label(),
            alert.rule,
            alert.place,
            alert.target,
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
    use std::fs;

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
        let line = r#"{"rule":"R","priority":"Warning","output_fields":{"container.image.repository":"anton-linux-scanner","proc.cmdline":"sh"}}"#;
        assert_eq!(parse(line, ANTON_IMAGES).unwrap().rating, Rating::High);
    }

    #[test]
    fn registry_repository_gets_promoted() {
        let repos = [
            "registry.example:5000/anton/scanner",
            "registry.example/anton/dashboard",
        ];
        let line = r#"{"rule":"R","priority":"Warning","output_fields":{"container.image.repository":"registry.example:5000/anton/scanner"}}"#;
        assert_eq!(parse(line, repos).unwrap().rating, Rating::High);
        assert_eq!(parse(line, ANTON_IMAGES).unwrap().rating, Rating::Medium);
    }

    #[test]
    fn report_keeps_file_rename_and_network_targets() {
        let mut report = Report::default();
        for (fields, target) in [
            (
                serde_json::json!({"fd.name": "/run/anton-tls/htpasswd"}),
                "/run/anton-tls/htpasswd",
            ),
            (
                serde_json::json!({"fd.name": "<NA>", "fs.path.name": "/var/lib/anton/history"}),
                "/var/lib/anton/history",
            ),
            (
                serde_json::json!({"fs.path.source": "/tmp/history", "fs.path.target": "/var/lib/anton/history"}),
                "/tmp/history → /var/lib/anton/history",
            ),
            (
                serde_json::json!({"fd.name": "127.0.0.1:8443"}),
                "127.0.0.1:8443",
            ),
        ] {
            let line =
                serde_json::json!({"rule": "R", "priority": "Warning", "output_fields": fields});
            let alert = parse(&line.to_string(), ANTON_IMAGES).unwrap();
            assert_eq!(alert.target, target);
            report.add(alert);
        }
        assert!(report
            .markdown()
            .contains("`/tmp/history → /var/lib/anton/history`"));
    }

    #[test]
    fn attacker_text_cannot_break_the_output() {
        let cleaned = clean("a\u{1b}[2J\n| b ` c\u{202E}");
        assert_eq!(cleaned, "a [2J / b ' c");
    }

    #[test]
    fn only_exact_anton_images_move_up() {
        for image in ["evil/anton-linux-scanner", "anton-linux-scanner-x", "nginx"] {
            let line = format!(
                r#"{{"rule":"R","priority":"Warning","output_fields":{{"container.image.repository":"{image}","container.name":"anton-linux-scanner"}}}}"#
            );
            assert_eq!(
                parse(&line, ANTON_IMAGES).unwrap().rating,
                Rating::Medium,
                "{image}"
            );
        }
    }

    #[test]
    fn report_is_readable_only_by_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report.md");
        let sibling = dir.path().join("report.tmp");
        fs::write(&sibling, "keep me").unwrap();
        fs::write(&path, "old").unwrap();
        Report::default().save(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(fs::read_to_string(sibling).unwrap(), "keep me");
    }

    #[test]
    fn non_alert_lines_are_ignored() {
        assert!(parse("Falco initialized", ANTON_IMAGES).is_none());
        assert!(parse(r#"{"hello":1}"#, ANTON_IMAGES).is_none());
    }
}
