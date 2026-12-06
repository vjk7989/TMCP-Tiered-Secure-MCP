//! E3: turn criterion output of `benches/msg_overhead.rs` into `paper/data/msg_overhead.csv`.
//! Usage: `bench2csv` (reads `$CARGO_TARGET_DIR/criterion`, default `target/criterion`).
//! Each bench contributes `<group>/<bench>/new/estimates.json`: the median point estimate and its
//! confidence interval, in ns.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const OUT: &str = "paper/data/msg_overhead.csv";
const HEADER: &str = "bench,tier,size,median_ns,ci_low_ns,ci_high_ns";
const SIZES: [&str; 3] = ["256", "4096", "65536"];
/// (criterion bench name, tier column); the `*-fullwin` benches run with a near-full replay window.
const FAMILIES: [(&str, &str); 5] = [
    ("plain", "plain"),
    ("lite", "lite"),
    ("full", "full"),
    ("lite-fullwin", "lite"),
    ("full-fullwin", "full"),
];

/// One CSV row; `size` is "-" for handshakes.
struct Row {
    bench: String,
    tier: String,
    size: String,
    median: f64,
    low: f64,
    high: f64,
}

/// (median, ci_low, ci_high) in ns from `<dir>/new/estimates.json`.
fn read_estimate(dir: &Path) -> Result<(f64, f64, f64), String> {
    let path = dir.join("new").join("estimates.json");
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let v: Value =
        serde_json::from_str(&text).map_err(|e| format!("bad JSON in {}: {e}", path.display()))?;
    let m = &v["median"];
    let num = |x: &Value, what: &str| {
        x.as_f64()
            .ok_or_else(|| format!("{}: missing median {what}", path.display()))
    };
    Ok((
        num(&m["point_estimate"], "point_estimate")?,
        num(&m["confidence_interval"]["lower_bound"], "lower_bound")?,
        num(&m["confidence_interval"]["upper_bound"], "upper_bound")?,
    ))
}

/// Every bench of `msg_overhead.rs`, in a fixed order.
fn collect(criterion: &Path) -> Result<Vec<Row>, String> {
    if !criterion.is_dir() {
        return Err(format!(
            "{} not found: run `cargo bench -p tmcp-eval --bench msg_overhead` first",
            criterion.display()
        ));
    }
    let mut rows = Vec::new();
    for (name, tier) in FAMILIES {
        for size in SIZES {
            let (median, low, high) = read_estimate(&criterion.join("msg").join(name).join(size))?;
            rows.push(Row {
                bench: format!("msg/{name}/{size}"),
                tier: tier.into(),
                size: size.into(),
                median,
                low,
                high,
            });
        }
    }
    for tier in ["lite", "full"] {
        let (median, low, high) = read_estimate(&criterion.join("handshake").join(tier))?;
        rows.push(Row {
            bench: format!("handshake/{tier}"),
            tier: tier.into(),
            size: "-".into(),
            median,
            low,
            high,
        });
    }
    Ok(rows)
}

fn to_csv(rows: &[Row]) -> String {
    let mut s = format!("{HEADER}\n");
    for r in rows {
        s.push_str(&format!(
            "{},{},{},{:.1},{:.1},{:.1}\n",
            r.bench, r.tier, r.size, r.median, r.low, r.high
        ));
    }
    s
}

fn main() -> ExitCode {
    let target =
        std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| "target".into(), PathBuf::from);
    let result = collect(&target.join("criterion")).and_then(|rows| {
        std::fs::write(OUT, to_csv(&rows)).map_err(|e| format!("cannot write {OUT}: {e}"))
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bench2csv: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Scratch dir under `$CARGO_TARGET_DIR`, removed on drop.
    struct Tmp(PathBuf);

    impl Tmp {
        fn new(name: &str) -> Self {
            let base =
                std::env::var_os("CARGO_TARGET_DIR").map_or_else(|| "target".into(), PathBuf::from);
            let p = base.join(format!("bench2csv-test-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_est(root: &Path, rel: &str, median: f64) {
        let d = root.join(rel).join("new");
        std::fs::create_dir_all(&d).unwrap();
        let j = format!(
            r#"{{"mean":{{"point_estimate":1.0}},"median":{{"confidence_interval":{{"confidence_level":0.95,"lower_bound":{},"upper_bound":{}}},"point_estimate":{median},"standard_error":0.1}}}}"#,
            median - 1.0,
            median + 2.0
        );
        std::fs::write(d.join("estimates.json"), j).unwrap();
    }

    fn all(root: &Path) {
        for (t, _) in FAMILIES {
            for s in SIZES {
                write_est(root, &format!("msg/{t}/{s}"), 100.0);
            }
        }
        write_est(root, "handshake/lite", 5000.0);
        write_est(root, "handshake/full", 9000.5);
    }

    #[test]
    fn reads_median_and_interval() {
        let t = Tmp::new("read");
        write_est(&t.0, "x", 10.5);
        assert_eq!(read_estimate(&t.0.join("x")).unwrap(), (10.5, 9.5, 12.5));
    }

    #[test]
    fn missing_estimate_and_bad_json_are_errors() {
        let t = Tmp::new("bad");
        assert!(read_estimate(&t.0.join("none"))
            .unwrap_err()
            .contains("cannot read"));
        let d = t.0.join("b").join("new");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("estimates.json"), "not json").unwrap();
        assert!(read_estimate(&t.0.join("b"))
            .unwrap_err()
            .contains("bad JSON"));
        std::fs::write(d.join("estimates.json"), r#"{"median":{}}"#).unwrap();
        assert!(read_estimate(&t.0.join("b"))
            .unwrap_err()
            .contains("missing median"));
    }

    #[test]
    fn missing_criterion_dir_is_a_clear_error() {
        let t = Tmp::new("nodir");
        let e = collect(&t.0.join("criterion")).err().unwrap();
        assert!(e.contains("not found") && e.contains("cargo bench"));
    }

    #[test]
    fn one_missing_bench_is_an_error() {
        let t = Tmp::new("partial");
        all(&t.0);
        std::fs::remove_dir_all(t.0.join("handshake/full")).unwrap();
        assert!(collect(&t.0).err().unwrap().contains("handshake"));
    }

    #[test]
    fn csv_has_header_and_one_row_per_bench() {
        let t = Tmp::new("csv");
        all(&t.0);
        let csv = to_csv(&collect(&t.0).unwrap());
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 1 + 15 + 2);
        assert_eq!(lines[0], HEADER);
        assert_eq!(lines[1], "msg/plain/256,plain,256,100.0,99.0,102.0");
        assert_eq!(lines[9], "msg/full/65536,full,65536,100.0,99.0,102.0");
        assert_eq!(lines[10], "msg/lite-fullwin/256,lite,256,100.0,99.0,102.0");
        assert_eq!(
            lines[15],
            "msg/full-fullwin/65536,full,65536,100.0,99.0,102.0"
        );
        assert_eq!(lines[16], "handshake/lite,lite,-,5000.0,4999.0,5002.0");
        assert_eq!(lines[17], "handshake/full,full,-,9000.5,8999.5,9002.5");
    }
}
