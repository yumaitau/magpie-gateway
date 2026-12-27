//! Write a monthly evidence CSV and, optionally, a PDF.
//!
//! Pass `--db <path-to-magpie.sqlite>` to populate live counts from `audit_events`.
//! Use `--from YYYY-MM-DD` and `--to YYYY-MM-DD` to bound the reporting period.
//! Without `--db`, counts default to zero (example operational report).

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use magpie::evidence::{self, MonthlyStats};
use magpie::store::Store;

#[derive(Debug, Default, PartialEq, Eq)]
struct CliOptions {
	show_help: bool,
	db_path: Option<String>,
	from_raw: Option<String>,
	to_raw: Option<String>,
	pdf_path: Option<String>,
}

type DateBounds = (Option<DateTime<Utc>>, Option<DateTime<Utc>>, String);

fn parse_args<I>(args: I) -> Result<CliOptions, String>
where
	I: IntoIterator<Item = String>,
{
	let mut iter = args.into_iter();
	let mut opts = CliOptions::default();
	while let Some(arg) = iter.next() {
		if arg == "-h" || arg == "--help" {
			opts.show_help = true;
			return Ok(opts);
		} else if arg == "--db" {
			let Some(path) = iter.next().filter(|value| !value.is_empty()) else {
				return Err("--db requires a SQLite file path".into());
			};
			opts.db_path = Some(path);
		} else if arg == "--from" {
			let Some(value) = iter.next().filter(|value| !value.is_empty()) else {
				return Err("--from requires a YYYY-MM-DD date".into());
			};
			opts.from_raw = Some(value);
		} else if arg == "--to" {
			let Some(value) = iter.next().filter(|value| !value.is_empty()) else {
				return Err("--to requires a YYYY-MM-DD date".into());
			};
			opts.to_raw = Some(value);
		} else if arg.starts_with('-') {
			return Err(format!("unknown option {arg}"));
		} else if opts.pdf_path.is_none() {
			opts.pdf_path = Some(arg);
		} else {
			return Err(format!("unexpected argument {arg}"));
		}
	}
	Ok(opts)
}

fn parse_date_bounds(from_raw: Option<&str>, to_raw: Option<&str>) -> Result<DateBounds, String> {
	let from_trimmed = from_raw.map(str::trim).unwrap_or("");
	let to_trimmed = to_raw.map(str::trim).unwrap_or("");
	let from = if from_trimmed.is_empty() {
		None
	} else {
		let d = NaiveDate::parse_from_str(from_trimmed, "%Y-%m-%d")
			.map_err(|_| "--from must use YYYY-MM-DD format".to_string())?;
		Some(Utc.from_utc_datetime(&d.and_hms_opt(0, 0, 0).expect("midnight")))
	};
	let to = if to_trimmed.is_empty() {
		None
	} else {
		let d = NaiveDate::parse_from_str(to_trimmed, "%Y-%m-%d")
			.map_err(|_| "--to must use YYYY-MM-DD format".to_string())?;
		Some(
			Utc.from_utc_datetime(
				&d.and_hms_nano_opt(23, 59, 59, 999_999_999)
					.expect("end of day"),
			),
		)
	};
	if let (Some(a), Some(b)) = (from, to)
		&& a > b
	{
		return Err("--from date must be on or before --to date".into());
	}
	let label = match (from_trimmed, to_trimmed) {
		("", "") => String::new(),
		(a, "") => format!(" (From {a})"),
		("", b) => format!(" (Up to {b})"),
		(a, b) => format!(" ({a} to {b})"),
	};
	Ok((from, to, label))
}

fn main() -> ExitCode {
	let mut stderr = io::stderr();
	let opts = match parse_args(env::args().skip(1)) {
		Ok(opts) => opts,
		Err(error) => {
			let _ = writeln!(stderr, "error: {error}");
			return ExitCode::from(2);
		},
	};
	if opts.show_help {
		let _ = writeln!(
			stderr,
			"Usage: magpie-evidence [--db <path-to-magpie.sqlite>] [--from YYYY-MM-DD] [--to YYYY-MM-DD] [output.pdf]"
		);
		return ExitCode::SUCCESS;
	}
	let (from, to, period_suffix) =
		match parse_date_bounds(opts.from_raw.as_deref(), opts.to_raw.as_deref()) {
			Ok(bounds) => bounds,
			Err(error) => {
				let _ = writeln!(stderr, "error: {error}");
				return ExitCode::from(2);
			},
		};
	let (stats, title) = match opts.db_path {
		Some(path) => {
			if !Path::new(&path).is_file() {
				let _ = writeln!(stderr, "could not query {path}: database file not found");
				return ExitCode::from(1);
			}
			match Store::open_read_only(&path).and_then(|s| s.monthly_stats(from, to)) {
				Ok(stats) => (
					stats,
					format!("Magpie Gateway operational evidence report{period_suffix}"),
				),
				Err(error) => {
					let _ = writeln!(stderr, "could not query {path}: {error}");
					return ExitCode::from(1);
				},
			}
		},
		None => {
			let _ = writeln!(
				stderr,
				"Example report. Counts are zero. Pass --db <magpie.sqlite> for live counts. Each row says whether the mapping is direct or interpretive."
			);
			(
				MonthlyStats::default(),
				format!("Magpie Gateway example evidence report{period_suffix}"),
			)
		},
	};
	let rows = evidence::monthly_rows(&stats);
	print!("{}", evidence::to_csv(&rows));
	if let Some(path) = opts.pdf_path {
		let pdf = evidence::to_pdf(&title, &rows);
		if let Err(error) = fs::write(&path, pdf) {
			let _ = writeln!(stderr, "could not write {path}: {error}");
			return ExitCode::from(1);
		}
	}
	ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn parses_db_date_bounds_and_rejects_inverted_or_bad_ranges() {
		let opts = parse_args(
			[
				"--db",
				"/tmp/magpie.sqlite",
				"--from",
				"2026-02-01",
				"--to",
				"2026-02-28",
				"out.pdf",
			]
			.into_iter()
			.map(String::from),
		)
		.unwrap();
		assert_eq!(opts.db_path.as_deref(), Some("/tmp/magpie.sqlite"));
		assert_eq!(opts.from_raw.as_deref(), Some("2026-02-01"));
		assert_eq!(opts.to_raw.as_deref(), Some("2026-02-28"));
		assert_eq!(opts.pdf_path.as_deref(), Some("out.pdf"));

		let (from, to, label) =
			parse_date_bounds(opts.from_raw.as_deref(), opts.to_raw.as_deref()).unwrap();
		assert!(from.is_some() && to.is_some());
		assert_eq!(label, " (2026-02-01 to 2026-02-28)");

		assert!(parse_date_bounds(Some("2026-03-01"), Some("2026-02-01")).is_err());
		assert!(parse_date_bounds(Some("01/02/2026"), None).is_err());
		assert!(parse_args(["--from".into()]).is_err());
		assert!(parse_args(["--unknown".into()]).is_err());
		assert!(parse_args(["-x".into()]).is_err());
	}
}
