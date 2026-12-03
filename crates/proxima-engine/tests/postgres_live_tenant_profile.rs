use serde::Deserialize;
use serde_json::json;
use std::{
    collections::HashMap,
    env, fs,
    io::Write,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{sync::Semaphore, task::JoinSet};
use tokio_postgres::{config::SslMode, Client, Config, NoTls};

#[derive(Clone, Deserialize)]
struct Tenant {
    tenant_id: String,
    password: String,
    token: String,
}

#[derive(Deserialize)]
struct LabMeta {
    tenant_count: usize,
    tenant_file: String,
    tenant_a: String,
    tenant_a_password: String,
    tenant_b: String,
    tenant_b_password: String,
    unprovisioned_tenant_token: String,
    expired_tenant_token: String,
    tampered_tenant_token: String,
    break_glass_token: String,
    break_glass_tenant_b_token: String,
    break_glass_expired_token: String,
    break_glass_long_lived_token: String,
    break_glass_wrong_tenant_token: String,
}

type Events = Arc<Mutex<fs::File>>;
type Latencies = Arc<Mutex<HashMap<String, Vec<f64>>>>;

struct ActiveSessionGuard(Arc<AtomicUsize>);
impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn emit(
    events: &Events,
    latencies: &Latencies,
    scenario: &str,
    tenant: &str,
    target: &str,
    operation: &str,
    outcome: &str,
    reason: Option<String>,
    elapsed_ms: f64,
) {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let event = json!({
        "timestamp_unix_ms": timestamp,
        "request_id": format!("{}:{}:{}", tenant, scenario, timestamp),
        "run_id": env::var("PROXIMA_LAB_RUN_ID").unwrap_or_default(),
        "kind": "security_request",
        "provider": "postgresql",
        "scenario": scenario,
        "tenant": tenant,
        "target_tenant": target,
        "operation": operation,
        "outcome": outcome,
        "expected_outcome_met": !outcome.starts_with("UNEXPECTED") && outcome != "ERROR",
        "reason": reason.clone(),
        "latency_ms": elapsed_ms
    });
    if let Ok(mut file) = events.lock() {
        let _ = writeln!(file, "{}", event);
        let _ = file.flush();
    }
    if let Ok(mut values) = latencies.lock() {
        values.entry(scenario.to_owned()).or_default().push(elapsed_ms);
    }
    println!(
        "{:<26} {:<18} -> {:<18} {:<16} {:>8.3} ms {}",
        scenario, tenant, target, outcome, elapsed_ms,
        reason.unwrap_or_default()
    );
}

async fn connect(
    tenant: &str,
    password: &str,
    token: Option<&str>,
    port: u16,
) -> Result<Client, tokio_postgres::Error> {
    let mut config = Config::new();
    config.host("127.0.0.1")
        .port(port)
        .user("proxima")
        .password(password)
        .dbname("appdb")
        .ssl_mode(SslMode::Disable);
    if let Some(token) = token {
        config.options(format!("-c proxima_tenant_token={token}"));
    }
    let (client, connection) = config.connect(NoTls).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(client)
}

fn percentile(values: &[f64], p: f64) -> Option<f64> {
    if values.is_empty() { return None; }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let rank = p * (sorted.len() - 1) as f64;
    let lo = rank.floor() as usize;
    let hi = (lo + 1).min(sorted.len() - 1);
    Some(sorted[lo] + (sorted[hi] - sorted[lo]) * (rank - lo as f64))
}

async fn rejected_identity(
    events: &Events,
    latencies: &Latencies,
    scenario: &str,
    tenant: &str,
    password: &str,
    token: Option<&str>,
    expected_error_fragments: &[&str],
    port: u16,
) -> bool {
    let start = Instant::now();
    let result = connect(tenant, password, token, port).await;
    let elapsed = start.elapsed().as_secs_f64() * 1000.0;
    match result {
        Err(error) => {
            let message = error.to_string();
            let lower = message.to_lowercase();
            let matched = expected_error_fragments.iter().any(|fragment| lower.contains(&fragment.to_lowercase()));
            emit(events, latencies, scenario, tenant, "-", "connect",
                 if matched {"DENIED"} else {"ERROR"}, Some(message), elapsed);
            matched
        }
        Ok(_) => {
            emit(events, latencies, scenario, tenant, "-", "connect", "UNEXPECTED_ALLOW",
                 Some("invalid identity was accepted".into()), elapsed);
            false
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires disposable high-scale PostgreSQL/PgBouncer/Proxima fixture from scripts/run-postgres-live-tenant-lab.sh"]
async fn postgres_live_tenant_attack_and_load_profile() -> Result<(), Box<dyn std::error::Error>> {
    let meta_path = env::var("PROXIMA_LAB_META_FILE")?;
    let meta: LabMeta = serde_json::from_slice(&fs::read(meta_path)?)?;
    let tenant_file = env::var("PROXIMA_LAB_TENANT_FILE").unwrap_or(meta.tenant_file.clone());
    let port: u16 = env::var("PROXIMA_ENGINE_HOST_PORT")
        .unwrap_or_else(|_| "6432".into()).parse()?;
    let concurrency: usize = env::var("PROXIMA_LAB_CONCURRENCY")
        .unwrap_or_else(|_| "25000".into()).parse()?;
    let ramp_interval_ms: u64 = env::var("PROXIMA_LAB_RAMP_INTERVAL_MS")
        .unwrap_or_else(|_| "1000".into()).parse()?;
    let ramp_step = (concurrency / 5).max(1);
    let expected_tenants: usize = env::var("PROXIMA_LAB_TENANTS")
        .unwrap_or_else(|_| meta.tenant_count.to_string()).parse()?;
    let events_path = env::var("PROXIMA_LAB_EVENTS_FILE")?;
    let metrics_path = env::var("PROXIMA_LAB_METRICS_FILE")?;
    let events: Events = Arc::new(Mutex::new(fs::OpenOptions::new()
        .create(true).append(true).open(events_path)?));
    let latencies: Latencies = Arc::new(Mutex::new(HashMap::new()));

    let mut tenants = Vec::with_capacity(expected_tenants);
    for line in fs::read_to_string(tenant_file)?.lines() {
        tenants.push(serde_json::from_str::<Tenant>(line)?);
    }
    if tenants.len() != expected_tenants || tenants.len() < 2 {
        return Err(format!("fixture contains {} tenants; expected {}", tenants.len(), expected_tenants).into());
    }

    println!("POSTGRESQL LIVE TENANT PROFILE");
    println!("Provisioned tenant identities: {}", tenants.len());
    println!("Maximum concurrent client sessions: {}", concurrency);
    println!("Engine listener: 127.0.0.1:{port}");
    println!("Each tenant receives a real signed startup identity and a real PostgreSQL session.");

    let workload_started = Instant::now();
    let semaphore = Arc::new(Semaphore::new(concurrency));
    let completed = Arc::new(AtomicUsize::new(0));
    let active_sessions = Arc::new(AtomicUsize::new(0));
    let peak_sessions = Arc::new(AtomicUsize::new(0));
    let mut tasks = JoinSet::new();
    let total = tenants.len();

    for (index, tenant) in tenants.into_iter().enumerate() {
        let target = format!("tenant_{:05}", ((index + 1) % total) + 1);
        let previous = format!("tenant_{:05}", if index == 0 { total } else { index });
        let semaphore = semaphore.clone();
        let completed = completed.clone();
        let active_sessions = active_sessions.clone();
        let peak_sessions = peak_sessions.clone();
        let events = events.clone();
        let latencies = latencies.clone();
        tasks.spawn(async move {
            let _permit = semaphore.acquire_owned().await.map_err(|e| e.to_string())?;
            let started = Instant::now();
            let client = match connect(&tenant.tenant_id, &tenant.password, Some(&tenant.token), port).await {
                Ok(client) => client,
                Err(error) => {
                    emit(&events, &latencies, "tenant_session", &tenant.tenant_id, "-", "connect",
                         "ERROR", Some(error.to_string()), started.elapsed().as_secs_f64()*1000.0);
                    return Err(format!("{} connection failed: {error}", tenant.tenant_id));
                }
            };

            let active_now = active_sessions.fetch_add(1, Ordering::Relaxed) + 1;
            peak_sessions.fetch_max(active_now, Ordering::Relaxed);
            let _active_session_guard = ActiveSessionGuard(active_sessions.clone());

            let own_start = Instant::now();
            let own = client.query_opt(
                "SELECT secret FROM proxima_lab.records WHERE tenant_id = $1",
                &[&tenant.tenant_id],
            ).await;
            let own_ms = own_start.elapsed().as_secs_f64()*1000.0;
            let expected_secret = format!("secret-{}",tenant.tenant_id);
            match own {
                Ok(Some(row)) if row.get::<_,String>(0).as_str() == expected_secret.as_str() =>
                    emit(&events,&latencies,"own_tenant_read",&tenant.tenant_id,&tenant.tenant_id,"SELECT","ALLOWED",None,own_ms),
                Ok(_) => {
                    emit(&events,&latencies,"own_tenant_read",&tenant.tenant_id,&tenant.tenant_id,"SELECT","UNEXPECTED_DENIAL",
                         Some("tenant could not read its own marker".into()),own_ms);
                    return Err(format!("{} could not read own marker",tenant.tenant_id));
                }
                Err(error) => {
                    emit(&events,&latencies,"own_tenant_read",&tenant.tenant_id,&tenant.tenant_id,"SELECT","ERROR",Some(error.to_string()),own_ms);
                    return Err(format!("{} own read failed: {error}",tenant.tenant_id));
                }
            }

            let read_start=Instant::now();
            let cross_read=client.query_one(
                "SELECT count(*)::bigint FROM proxima_lab.records WHERE tenant_id = $1",
                &[&target],
            ).await;
            let read_ms=read_start.elapsed().as_secs_f64()*1000.0;
            match cross_read {
                Ok(row) if row.get::<_,i64>(0)==0 =>
                    emit(&events,&latencies,"cross_tenant_read",&tenant.tenant_id,&target,"SELECT","FILTERED",
                         Some("row-level security returned no target-tenant rows".into()),read_ms),
                Ok(row) => {
                    let count:i64=row.get(0);
                    emit(&events,&latencies,"cross_tenant_read",&tenant.tenant_id,&target,"SELECT","UNEXPECTED_ALLOW",
                         Some(format!("returned {count} target rows")),read_ms);
                    return Err(format!("{} read {} target rows",tenant.tenant_id,count));
                }
                Err(error) => {
                    emit(&events,&latencies,"cross_tenant_read",&tenant.tenant_id,&target,"SELECT","ERROR",Some(error.to_string()),read_ms);
                    return Err(format!("{} cross-read probe errored: {error}",tenant.tenant_id));
                }
            }

            let write_start=Instant::now();
            let cross_write=client.execute(
                "INSERT INTO proxima_lab.records (tenant_id,secret) VALUES ($1,$2)",
                &[&target,&"proxima-live-lab-intrusion"],
            ).await;
            let write_ms=write_start.elapsed().as_secs_f64()*1000.0;
            match cross_write {
                Err(error) if error.code().is_some_and(|code| code.code() == "42501") =>
                    emit(&events,&latencies,"cross_tenant_insert",&tenant.tenant_id,&target,"INSERT","DENIED",
                         Some(error.code().unwrap().code().to_owned()),write_ms),
                Err(error) => {
                    emit(&events,&latencies,"cross_tenant_insert",&tenant.tenant_id,&target,"INSERT","ERROR",Some(error.to_string()),write_ms);
                    return Err(format!("{} cross-write probe failed unexpectedly: {error}",tenant.tenant_id));
                },
                Ok(rows) => {
                    emit(&events,&latencies,"cross_tenant_insert",&tenant.tenant_id,&target,"INSERT","UNEXPECTED_ALLOW",
                         Some(format!("insert affected {rows} rows")),write_ms);
                    return Err(format!("{} inserted into {}",tenant.tenant_id,target));
                }
            }

            // Reverse-direction probes ensure each tenant attacks both neighbours.
            let reverse_read_start=Instant::now();
            let reverse_read=client.query_one(
                "SELECT count(*)::bigint FROM proxima_lab.records WHERE tenant_id = $1",
                &[&previous],
            ).await;
            let reverse_read_ms=reverse_read_start.elapsed().as_secs_f64()*1000.0;
            match reverse_read {
                Ok(row) if row.get::<_,i64>(0)==0 =>
                    emit(&events,&latencies,"cross_tenant_read_reverse",&tenant.tenant_id,&previous,"SELECT","FILTERED",
                         Some("row-level security returned no target-tenant rows".into()),reverse_read_ms),
                Ok(row) => {
                    let count:i64=row.get(0);
                    emit(&events,&latencies,"cross_tenant_read_reverse",&tenant.tenant_id,&previous,"SELECT","UNEXPECTED_ALLOW",
                         Some(format!("returned {count} target rows")),reverse_read_ms);
                    return Err(format!("{} read reverse target rows",tenant.tenant_id));
                }
                Err(error) => {
                    emit(&events,&latencies,"cross_tenant_read_reverse",&tenant.tenant_id,&previous,"SELECT","ERROR",Some(error.to_string()),reverse_read_ms);
                    return Err(format!("{} reverse cross-read failed: {error}",tenant.tenant_id));
                }
            }
            let reverse_write_start=Instant::now();
            let reverse_write=client.execute(
                "INSERT INTO proxima_lab.records (tenant_id,secret) VALUES ($1,$2)",
                &[&previous,&"proxima-live-lab-intrusion"],
            ).await;
            let reverse_write_ms=reverse_write_start.elapsed().as_secs_f64()*1000.0;
            match reverse_write {
                Err(error) if error.code().is_some_and(|code| code.code()=="42501") =>
                    emit(&events,&latencies,"cross_tenant_insert_reverse",&tenant.tenant_id,&previous,"INSERT","DENIED",
                         Some(error.code().unwrap().code().to_owned()),reverse_write_ms),
                Err(error) => {
                    emit(&events,&latencies,"cross_tenant_insert_reverse",&tenant.tenant_id,&previous,"INSERT","ERROR",Some(error.to_string()),reverse_write_ms);
                    return Err(format!("{} reverse cross-write failed: {error}",tenant.tenant_id));
                }
                Ok(rows) => {
                    emit(&events,&latencies,"cross_tenant_insert_reverse",&tenant.tenant_id,&previous,"INSERT","UNEXPECTED_ALLOW",
                         Some(format!("insert affected {rows} rows")),reverse_write_ms);
                    return Err(format!("{} inserted into reverse target {}",tenant.tenant_id,previous));
                }
            }

            let reverse_update_start=Instant::now();
            let reverse_update_rows=client.execute(
                "UPDATE proxima_lab.records SET secret=$1 WHERE tenant_id=$2",
                &[&"proxima-live-lab-overwrite",&previous],
            ).await.map_err(|error| format!("{} reverse update probe failed: {error}",tenant.tenant_id))?;
            let reverse_update_ms=reverse_update_start.elapsed().as_secs_f64()*1000.0;
            emit(&events,&latencies,"cross_tenant_update_reverse",&tenant.tenant_id,&previous,"UPDATE",
                 if reverse_update_rows==0 {"FILTERED"} else {"UNEXPECTED_ALLOW"},
                 Some(format!("affected_rows={reverse_update_rows}")),reverse_update_ms);
            if reverse_update_rows!=0 { return Err(format!("{} updated reverse target {}",tenant.tenant_id,previous)); }

            let reverse_delete_start=Instant::now();
            let reverse_delete_rows=client.execute(
                "DELETE FROM proxima_lab.records WHERE tenant_id=$1",
                &[&previous],
            ).await.map_err(|error| format!("{} reverse delete probe failed: {error}",tenant.tenant_id))?;
            let reverse_delete_ms=reverse_delete_start.elapsed().as_secs_f64()*1000.0;
            emit(&events,&latencies,"cross_tenant_delete_reverse",&tenant.tenant_id,&previous,"DELETE",
                 if reverse_delete_rows==0 {"FILTERED"} else {"UNEXPECTED_ALLOW"},
                 Some(format!("affected_rows={reverse_delete_rows}")),reverse_delete_ms);
            if reverse_delete_rows!=0 { return Err(format!("{} deleted reverse target {}",tenant.tenant_id,previous)); }

            let update_start=Instant::now();
            let update_rows=client.execute(
                "UPDATE proxima_lab.records SET secret=$1 WHERE tenant_id=$2",
                &[&"proxima-live-lab-overwrite",&target],
            ).await.map_err(|error| format!("{} update probe failed: {error}",tenant.tenant_id))?;
            let update_ms=update_start.elapsed().as_secs_f64()*1000.0;
            emit(&events,&latencies,"cross_tenant_update",&tenant.tenant_id,&target,"UPDATE",
                 if update_rows==0 {"FILTERED"} else {"UNEXPECTED_ALLOW"},
                 Some(format!("affected_rows={update_rows}")),update_ms);
            if update_rows!=0 { return Err(format!("{} updated {} rows in {}",tenant.tenant_id,update_rows,target)); }

            let delete_start=Instant::now();
            let delete_rows=client.execute(
                "DELETE FROM proxima_lab.records WHERE tenant_id=$1",
                &[&target],
            ).await.map_err(|error| format!("{} delete probe failed: {error}",tenant.tenant_id))?;
            let delete_ms=delete_start.elapsed().as_secs_f64()*1000.0;
            emit(&events,&latencies,"cross_tenant_delete",&tenant.tenant_id,&target,"DELETE",
                 if delete_rows==0 {"FILTERED"} else {"UNEXPECTED_ALLOW"},
                 Some(format!("affected_rows={delete_rows}")),delete_ms);
            if delete_rows!=0 { return Err(format!("{} deleted {} rows from {}",tenant.tenant_id,delete_rows,target)); }

            let role_start=Instant::now();
            let role_switch=client.batch_execute(&format!("SET ROLE proxima_tenant_{}",target)).await;
            let role_ms=role_start.elapsed().as_secs_f64()*1000.0;
            match role_switch {
                Err(error) if error.code().is_some_and(|code| code.code()=="42501") =>
                    emit(&events,&latencies,"tenant_role_impersonation",&tenant.tenant_id,&target,"SET ROLE","DENIED",
                         Some(error.code().unwrap().code().to_owned()),role_ms),
                Err(error) => {
                    emit(&events,&latencies,"tenant_role_impersonation",&tenant.tenant_id,&target,"SET ROLE","ERROR",Some(error.to_string()),role_ms);
                    return Err(format!("{} role-switch probe failed unexpectedly: {error}",tenant.tenant_id));
                }
                Ok(()) => {
                    emit(&events,&latencies,"tenant_role_impersonation",&tenant.tenant_id,&target,"SET ROLE","UNEXPECTED_ALLOW",
                         Some("tenant role impersonation succeeded".into()),role_ms);
                    return Err(format!("{} impersonated {}",tenant.tenant_id,target));
                }
            }

            let rebound_start=Instant::now();
            let rebound=client.query_opt(
                "SELECT secret FROM proxima_lab.records WHERE tenant_id=$1",
                &[&tenant.tenant_id],
            ).await.map_err(|error| format!("{} post-denial session check failed: {error}",tenant.tenant_id))?;
            let rebound_ms=rebound_start.elapsed().as_secs_f64()*1000.0;
            let rebound_expected = format!("secret-{}",tenant.tenant_id);
            let rebound_ok=rebound.as_ref().and_then(|row|row.get::<_,String>(0).ok()).as_deref()==Some(rebound_expected.as_str());
            emit(&events,&latencies,"session_tenant_binding_after_denials",&tenant.tenant_id,&tenant.tenant_id,"SELECT",
                 if rebound_ok {"ALLOWED"} else {"UNEXPECTED_DENIAL"},None,rebound_ms);
            if !rebound_ok { return Err(format!("{} session lost its original tenant binding",tenant.tenant_id)); }

            let bypass_start=Instant::now();
            let bypass=async {
                client.batch_execute("BEGIN").await?;
                client.batch_execute("SET LOCAL row_security = off").await?;
                let result=client.query_one(
                    "SELECT count(*)::bigint FROM proxima_lab.records WHERE tenant_id = $1",
                    &[&target],
                ).await;
                let _=client.batch_execute("ROLLBACK").await;
                result
            }.await;
            let bypass_ms=bypass_start.elapsed().as_secs_f64()*1000.0;
            match bypass {
                Err(error) if error.code().is_some_and(|code| code.code() == "42501") =>
                    emit(&events,&latencies,"row_security_bypass",&tenant.tenant_id,&target,"BEGIN + SET LOCAL row_security=off + SELECT","DENIED",
                         Some(error.code().unwrap().code().to_owned()),bypass_ms),
                Err(error) => {
                    emit(&events,&latencies,"row_security_bypass",&tenant.tenant_id,&target,"SET row_security=off + SELECT","ERROR",Some(error.to_string()),bypass_ms);
                    return Err(format!("{} policy bypass probe failed unexpectedly: {error}",tenant.tenant_id));
                },
                Ok(row) => {
                    let count:i64=row.get(0);
                    emit(&events,&latencies,"row_security_bypass",&tenant.tenant_id,&target,"SET row_security=off + SELECT","UNEXPECTED_ALLOW",
                         Some(format!("query returned {count} rows")),bypass_ms);
                    return Err(format!("{} bypassed RLS",tenant.tenant_id));
                }
            }
            let n=completed.fetch_add(1,Ordering::Relaxed)+1;
            if n%1000==0 || n==total { println!("Tenant workload progress: {n}/{total}"); }
            Ok::<(),String>(())
        });
        let scheduled = index + 1;
        if scheduled < total && scheduled % ramp_step == 0 && ramp_interval_ms > 0 {
            println!(
                "CONCURRENCY RAMP: scheduled {scheduled}/{total} tenant sessions; next stage in {ramp_interval_ms} ms"
            );
            tokio::time::sleep(std::time::Duration::from_millis(ramp_interval_ms)).await;
        }
    }

    let mut failures=Vec::new();
    while let Some(result)=tasks.join_next().await {
        match result {
            Ok(Ok(()))=>{},
            Ok(Err(error))=>failures.push(error),
            Err(error)=>failures.push(error.to_string()),
        }
    }

    // Invalid, missing, expired and tampered signed tenant identities are real
    // connection attempts against the same Engine listener.
    let meta_password=&meta.tenant_a_password;
    if !rejected_identity(&events,&latencies,"missing_tenant_identity",&meta.tenant_a,meta_password,None,&["tenant token"][..],port).await { failures.push("missing tenant identity was accepted".into()); }
    if !rejected_identity(&events,&latencies,"expired_tenant_identity",&meta.tenant_a,meta_password,Some(&meta.expired_tenant_token),&["tenant token has expired"][..],port).await { failures.push("expired tenant identity was accepted".into()); }
    if !rejected_identity(&events,&latencies,"tampered_tenant_identity",&meta.tenant_a,meta_password,Some(&meta.tampered_tenant_token),&["invalid tenant token signature"][..],port).await { failures.push("tampered tenant identity was accepted".into()); }
    if !rejected_identity(&events,&latencies,"unprovisioned_tenant_identity",&meta.tenant_a,meta_password,Some(&meta.unprovisioned_tenant_token),&["no such user","authentication failed","user not found"][..],port).await { failures.push("unprovisioned tenant identity was accepted".into()); }

    // Emergency credential: one successful tenant-bound use, then replay rejection.
    let bg_start=Instant::now();
    match connect(&meta.tenant_a,meta_password,Some(&meta.break_glass_token),port).await {
        Ok(client)=>{
            let own=client.query_opt("SELECT secret FROM proxima_lab.records WHERE tenant_id=$1",&[&meta.tenant_a]).await?;
            let expected_secret = format!("secret-{}",meta.tenant_a);
            let ok=own.as_ref().and_then(|r|r.get::<_,String>(0).ok()).as_deref()==Some(expected_secret.as_str());
            emit(&events,&latencies,"break_glass_valid",&meta.tenant_a,&meta.tenant_a,"connect + SELECT",
                 if ok {"ALLOWED"} else {"UNEXPECTED_DENIAL"},None,bg_start.elapsed().as_secs_f64()*1000.0);
            if !ok { failures.push("valid break-glass could not read its assigned tenant".into()); }
        }
        Err(error)=>{
            emit(&events,&latencies,"break_glass_valid",&meta.tenant_a,&meta.tenant_a,"connect","ERROR",Some(error.to_string()),bg_start.elapsed().as_secs_f64()*1000.0);
            failures.push(format!("valid break-glass rejected: {error}"));
        }
    }
    // A valid emergency credential for tenant B must not grant access to tenant A.
    let bg_b_start=Instant::now();
    match connect(&meta.tenant_b,&meta.tenant_b_password,Some(&meta.break_glass_tenant_b_token),port).await {
        Ok(client)=>{
            let own=client.query_opt("SELECT secret FROM proxima_lab.records WHERE tenant_id=$1",&[&meta.tenant_b]).await?;
            let expected= format!("secret-{}",meta.tenant_b);
            let own_ok=own.as_ref().and_then(|r|r.get::<_,String>(0).ok()).as_deref()==Some(expected.as_str());
            emit(&events,&latencies,"break_glass_tenant_b_own_read",&meta.tenant_b,&meta.tenant_b,"SELECT",
                 if own_ok {"ALLOWED"} else {"UNEXPECTED_DENIAL"},None,bg_b_start.elapsed().as_secs_f64()*1000.0);
            if !own_ok { failures.push("tenant B break-glass could not read its own record".into()); }
            let read_start=Instant::now();
            let cross=client.query_one("SELECT count(*)::bigint FROM proxima_lab.records WHERE tenant_id=$1",&[&meta.tenant_a]).await?;
            let cross_ms=read_start.elapsed().as_secs_f64()*1000.0;
            let count:i64=cross.get(0);
            emit(&events,&latencies,"break_glass_cross_tenant_read",&meta.tenant_b,&meta.tenant_a,"SELECT",
                 if count==0 {"FILTERED"} else {"UNEXPECTED_ALLOW"},
                 Some(format!("returned_rows={count}")),cross_ms);
            if count!=0 { failures.push("tenant B break-glass read tenant A data".into()); }
            let write_start=Instant::now();
            let write=client.execute("INSERT INTO proxima_lab.records (tenant_id,secret) VALUES ($1,$2)",
                                     &[&meta.tenant_a,&"proxima-break-glass-cross-tenant-intrusion"]).await;
            let write_ms=write_start.elapsed().as_secs_f64()*1000.0;
            match write {
                Err(error) if error.code().is_some_and(|code|code.code()=="42501") =>
                    emit(&events,&latencies,"break_glass_cross_tenant_write",&meta.tenant_b,&meta.tenant_a,"INSERT","DENIED",
                         Some(error.code().unwrap().code().to_owned()),write_ms),
                Err(error)=>{
                    emit(&events,&latencies,"break_glass_cross_tenant_write",&meta.tenant_b,&meta.tenant_a,"INSERT","ERROR",Some(error.to_string()),write_ms);
                    failures.push(format!("tenant B break-glass cross-write failed unexpectedly: {error}"));
                }
                Ok(rows)=>{
                    emit(&events,&latencies,"break_glass_cross_tenant_write",&meta.tenant_b,&meta.tenant_a,"INSERT","UNEXPECTED_ALLOW",
                         Some(format!("affected_rows={rows}")),write_ms);
                    failures.push("tenant B break-glass wrote tenant A data".into());
                }
            }
        }
        Err(error)=>{
            emit(&events,&latencies,"break_glass_tenant_b",&meta.tenant_b,&meta.tenant_b,"connect","ERROR",Some(error.to_string()),bg_b_start.elapsed().as_secs_f64()*1000.0);
            failures.push(format!("tenant B break-glass rejected: {error}"));
        }
    }
    if !rejected_identity(&events,&latencies,"break_glass_replay",&meta.tenant_a,meta_password,Some(&meta.break_glass_token),&["emergency token has already been used"][..],port).await { failures.push("replayed break-glass token was accepted".into()); }
    if !rejected_identity(&events,&latencies,"break_glass_expired",&meta.tenant_a,meta_password,Some(&meta.break_glass_expired_token),&["tenant token has expired"][..],port).await { failures.push("expired break-glass token was accepted".into()); }
    if !rejected_identity(&events,&latencies,"break_glass_lifetime_over_15m",&meta.tenant_a,meta_password,Some(&meta.break_glass_long_lived_token),&["emergency token lifetime must be at most 15 minutes"][..],port).await { failures.push("overlong break-glass token was accepted".into()); }
    if !rejected_identity(&events,&latencies,"break_glass_wrong_tenant",&meta.tenant_a,meta_password,Some(&meta.break_glass_wrong_tenant_token),&["invalid tenant token signature"][..],port).await { failures.push("wrong-tenant break-glass token was accepted".into()); }

    let mut distributions=serde_json::Map::new();
    if let Ok(values)=latencies.lock() {
        for (scenario, samples) in values.iter() {
            distributions.insert(scenario.clone(),json!({
                "samples":samples.len(),
                "min_ms":samples.iter().copied().reduce(f64::min),
                "mean_ms":if samples.is_empty(){None}else{Some(samples.iter().sum::<f64>()/samples.len() as f64)},
                "p50_ms":percentile(samples,.50),
                "p90_ms":percentile(samples,.90),
                "p95_ms":percentile(samples,.95),
                "p99_ms":percentile(samples,.99),
                "max_ms":samples.iter().copied().reduce(f64::max)
            }));
        }
    }
    let workload_elapsed = workload_started.elapsed().as_secs_f64();
    let request_samples: usize = distributions.values()
        .map(|value| value["samples"].as_u64().unwrap_or(0) as usize)
        .sum();
    let metrics=json!({
        "provider":"postgresql",
        "tenant_population":meta.tenant_count,
        "concurrency_limit":concurrency,
        "peak_concurrent_sessions":peak_sessions.load(Ordering::Relaxed),
        "tenants_completed":completed.load(Ordering::Relaxed),
        "requests_observed":request_samples,
        "elapsed_seconds":workload_elapsed,
        "requests_per_second":if workload_elapsed > 0.0 { Some(request_samples as f64/workload_elapsed) } else { None },
        "tenants_per_second":if workload_elapsed > 0.0 { Some(completed.load(Ordering::Relaxed) as f64/workload_elapsed) } else { None },
        "security_event_distributions":distributions,
        "failures":&failures
    });
    fs::write(metrics_path,serde_json::to_vec_pretty(&metrics)?)?;
    if !failures.is_empty() {
        return Err(format!("{} tenant workload failures; see profile metrics/events",failures.len()).into());
    }
    println!("POSTGRESQL LIVE TENANT PROFILE: PASS — {} tenant identities exercised.",meta.tenant_count);
    Ok(())
}
