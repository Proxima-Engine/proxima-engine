use proxima_engine::cassandra_tenant::{CassandraTenant, ScyllaCassandraExecutor};
use std::time::{Duration, Instant};

fn percentile(values: &[f64], q: f64) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    sorted[((q * sorted.len() as f64).ceil() as usize).saturating_sub(1).min(sorted.len() - 1)]
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let endpoint = std::env::var("PROXIMA_CASSANDRA_BENCH_ENDPOINT")?;
    let tenant_id = std::env::var("PROXIMA_CASSANDRA_BENCH_TENANT_ID")?;
    let password = std::env::var("PROXIMA_CASSANDRA_BENCH_PASSWORD")?;
    let ca = std::env::var("PROXIMA_CASSANDRA_BENCH_CA_PEM")?;
    let query = std::env::var("PROXIMA_CASSANDRA_BENCH_QUERY")?;
    let iterations: usize = std::env::var("PROXIMA_CASSANDRA_BENCH_SAMPLES")
        .unwrap_or_else(|_| "1000".into()).parse()?;
    let warmup: usize = std::env::var("PROXIMA_CASSANDRA_BENCH_WARMUP")
        .unwrap_or_else(|_| "50".into()).parse()?;
    if iterations == 0 {
        return Err("sample count must be greater than zero".into());
    }

    let tenant = CassandraTenant::new(&tenant_id, &password)?;
    let executor = ScyllaCassandraExecutor::connect_tenant_tls(
        &endpoint,
        &tenant,
        &ca,
        &["read".to_owned()],
    ).await?;

    for _ in 0..warmup {
        executor.execute_tenant_statement(&query).await?;
    }
    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        executor.execute_tenant_statement(&query).await?;
        samples.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    let mean = samples.iter().sum::<f64>() / samples.len() as f64;
    println!("provider=apache_cassandra");
    println!("path=ScyllaCassandraExecutor::execute_tenant_statement");
    println!("samples={} warmup={}", samples.len(), warmup);
    println!("p50_ms={:.4}", percentile(&samples, 0.50));
    println!("p95_ms={:.4}", percentile(&samples, 0.95));
    println!("p99_ms={:.4}", percentile(&samples, 0.99));
    println!("mean_ms={mean:.4}");
    println!("proxima_proxy_overhead_ms=not_applicable");
    println!("The native tenant executor enforces the operation allow-list before forwarding CQL.");
    println!("No raw driver bypass comparison is included; direct driver sessions bypass this policy layer.");
    let _ = Duration::ZERO;
    Ok(())
}
