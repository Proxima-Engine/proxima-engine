use proxima_engine::sqlite_tenant::SqliteTenantDatabase;
use rusqlite::Connection;
use std::fs;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn percentile(values: &[f64], q: f64) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    sorted[((q * sorted.len() as f64).ceil() as usize).saturating_sub(1).min(sorted.len() - 1)]
}

fn measure_direct(conn: &Connection, warmup: usize, count: usize) -> Vec<f64> {
    for _ in 0..warmup {
        let _: i64 = conn.query_row("SELECT 1", [], |row| row.get(0)).unwrap();
    }
    let mut samples = Vec::with_capacity(count);
    for _ in 0..count {
        let start = Instant::now();
        let _: i64 = conn.query_row("SELECT 1", [], |row| row.get(0)).unwrap();
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    samples
}

fn measure_proxima(db: &SqliteTenantDatabase, warmup: usize, count: usize) -> Vec<f64> {
    for _ in 0..warmup {
        let _: i64 = db.query_row("SELECT 1", [], |row| row.get(0)).unwrap();
    }
    let mut samples = Vec::with_capacity(count);
    for _ in 0..count {
        let start = Instant::now();
        let _: i64 = db.query_row("SELECT 1", [], |row| row.get(0)).unwrap();
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    samples
}

fn print_stats(label: &str, values: &[f64]) {
    let mean = values.iter().sum::<f64>() / values.len() as f64;
    println!(
        "{label}: samples={} p50={:.4}ms p95={:.4}ms p99={:.4}ms mean={:.4}ms",
        values.len(),
        percentile(values, 0.50),
        percentile(values, 0.95),
        percentile(values, 0.99),
        mean
    );
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let count = std::env::var("PROXIMA_SQLITE_BENCH_SAMPLES")
        .ok().and_then(|v| v.parse().ok()).unwrap_or(10000usize);
    let warmup = std::env::var("PROXIMA_SQLITE_BENCH_WARMUP")
        .ok().and_then(|v| v.parse().ok()).unwrap_or(500usize);
    if count == 0 {
        return Err("PROXIMA_SQLITE_BENCH_SAMPLES must be greater than zero".into());
    }

    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root: PathBuf = std::env::temp_dir()
        .join(format!("proxima-sqlite-benchmark-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&root)?;

    let db = SqliteTenantDatabase::open_with_operations(
        &root,
        "benchmark-tenant",
        &["read".to_owned()],
    )?;
    let direct = Connection::open(db.path())?;

    println!("SQLite native adapter microbenchmark (same tenant file, same SELECT 1)");
    println!("samples={count} warmup_per_path={warmup}");
    println!("direct path = rusqlite query_row; Proxima path = SqliteTenantDatabase::query_row");
    println!("This measures in-process adapter/policy overhead, not network or remote Engine overhead.");

    let direct_samples = measure_direct(&direct, warmup, count);
    let proxima_samples = measure_proxima(&db, warmup, count);
    print_stats("direct_rusqlite", &direct_samples);
    print_stats("proxima_sqlite_tenant_adapter", &proxima_samples);

    let delta = percentile(&proxima_samples, 0.99) - percentile(&direct_samples, 0.99);
    println!("p99_adapter_overhead_ms={delta:.4}");
    println!("Interpretation: Proxima native adapter p99 minus direct rusqlite p99; machine and workload specific.");

    drop(direct);
    drop(db);
    fs::remove_dir_all(root)?;
    Ok(())
}
