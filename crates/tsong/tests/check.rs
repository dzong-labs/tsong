mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use common::{TestResult, config_on, write_key};
use serde_json::{Value, json};
use tokio::io::AsyncBufReadExt;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tsong::Listening;

/// A config in `dir` with the issuer on `port`, with its key file unless
/// `with_key` is false.
fn write_config(dir: &Path, port: u16, with_key: bool) -> TestResult<PathBuf> {
    write_config_with(dir, port, 0, with_key, "")
}

/// A config in `dir` with the issuer on `port`, the gateway on
/// `gateway_port`, and `extra` appended.
fn write_config_with(
    dir: &Path,
    port: u16,
    gateway_port: u16,
    with_key: bool,
    extra: &str,
) -> TestResult<PathBuf> {
    if with_key {
        write_key(dir)?;
    }
    let config = config_on(
        Path::new("k1.pem"),
        "https://tsong.example.com",
        port,
        gateway_port,
        extra,
    );
    let path = dir.join("tsong.toml");
    std::fs::write(&path, config)?;
    std::fs::write(
        dir.join("bootstrap.toml"),
        "[source]\nstore = \"file\"\npath = \"tsong.toml\"\n",
    )?;
    Ok(path)
}

/// The bootstrap file beside the config at `config`, which reads it.
fn boot(config: &Path) -> PathBuf {
    config.with_file_name("bootstrap.toml")
}

fn args(command: &str, path: &Path) -> Vec<String> {
    vec![command.into(), path.display().to_string()]
}

/// The error `result` holds, or a test failure when it holds a value.
fn failure<T: std::fmt::Debug>(result: Result<T, tsong::Error>) -> TestResult<tsong::Error> {
    match result {
        Ok(value) => Err(format!("expected an error, got {value:?}").into()),
        Err(error) => Ok(error),
    }
}

/// How long a step may take before the test fails rather than hangs: a
/// guard against a regression, not a budget a slow machine can exceed.
const HANG: Duration = Duration::from_secs(60);

/// The issuer's discovery document, from `issuer`.
async fn discovery(issuer: SocketAddr) -> TestResult<Value> {
    let url = format!("http://{issuer}/.well-known/openid-configuration");
    Ok(reqwest::get(&url).await?.json().await?)
}

/// Serves the bootstrap file at `path` until the returned sender sends
/// or drops, once every listener is bound, and where they listen.
async fn serving(
    path: PathBuf,
) -> TestResult<(
    Listening,
    oneshot::Sender<()>,
    JoinHandle<Result<(), tsong::Error>>,
)> {
    let (stop, stopped) = oneshot::channel::<()>();
    let (bound, listening) = oneshot::channel();
    let server = tokio::spawn(async move {
        tsong::serve_until(
            &path,
            async {
                let _ = stopped.await;
            },
            |listening| {
                let _ = bound.send(listening);
            },
        )
        .await
    });
    match listening.await {
        Ok(listening) => Ok((listening, stop, server)),
        Err(_) => Err(format!("the server never listened: {:?}", server.await?).into()),
    }
}

/// Runs the binary on the bootstrap file at `path`, with stdout piped,
/// and the issuer's address from the line it writes on stderr once it
/// listens.
async fn spawn_binary(path: &Path) -> TestResult<(tokio::process::Child, SocketAddr)> {
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_tsong"))
        .args(args("serve", path))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stderr = child.stderr.take().ok_or("no stderr")?;
    let mut lines = tokio::io::BufReader::new(stderr).lines();
    let line = tokio::time::timeout(HANG, lines.next_line())
        .await??
        .ok_or("the server exited before it listened")?;
    // Kept open, so a later error message doesn't die of a broken pipe.
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    let issuer = line
        .strip_prefix("listening: issuer ")
        .and_then(|rest| rest.split(',').next())
        .ok_or_else(|| format!("not a listening line: {line}"))?;
    Ok((child, issuer.parse()?))
}

#[tokio::test]
async fn check_reports_a_good_config() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = write_config(dir.path(), 0, true)?;
    assert_eq!(
        tsong::run(args("check", &path)).await?,
        format!("{}: ok, signing with ES256 k1", path.display())
    );
    Ok(())
}

const WARNED_ROUTE: &str = r#"
[[routes]]
name = "orders"
host = "orders.example.com"
downstream = "https://orders-lb.example.com"
append_audience = ""
audiences = { deny = ["admin"] }
scopes = {}
allow = []
"#;

#[tokio::test]
async fn check_reports_warnings_and_passes() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = write_config_with(dir.path(), 0, 0, true, WARNED_ROUTE)?;
    assert_eq!(
        tsong::run(args("check", &path)).await?,
        format!(
            "warning: route \"orders\": allow is empty; every client will be denied\n\
             {}: ok, signing with ES256 k1",
            path.display()
        )
    );
    Ok(())
}

#[tokio::test]
async fn deny_warnings_fails_a_check_with_warnings() -> TestResult {
    let dir = tempfile::tempdir()?;
    let warned = write_config_with(dir.path(), 0, 0, true, WARNED_ROUTE)?;
    let deny = |path: &Path| {
        vec![
            "check".to_owned(),
            tsong::DENY_WARNINGS.to_owned(),
            path.display().to_string(),
        ]
    };
    let error = failure(tsong::run(deny(&warned)).await)?;
    assert!(matches!(error, tsong::Error::Warnings(_)));
    assert!(
        error
            .to_string()
            .ends_with("every client will be denied\nwarnings are denied")
    );

    let clean = write_config(dir.path(), 0, true)?;
    assert_eq!(
        tsong::run(deny(&clean)).await?,
        format!("{}: ok, signing with ES256 k1", clean.display())
    );

    // An omitted allow, which admits any value, is not a warning.
    let narrowed = WARNED_ROUTE.replace("allow = []\n", "");
    let narrowed = write_config_with(dir.path(), 0, 0, true, &narrowed)?;
    assert_eq!(
        tsong::run(deny(&narrowed)).await?,
        format!("{}: ok, signing with ES256 k1", narrowed.display())
    );
    Ok(())
}

#[tokio::test]
async fn check_reports_a_missing_key() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = write_config(dir.path(), 0, false)?;
    let error = failure(tsong::run(args("check", &path)).await)?;
    assert!(matches!(error, tsong::Error::Key(_)));
    Ok(())
}

#[tokio::test]
async fn check_and_serve_report_a_bad_config() -> TestResult {
    let missing = Path::new("no-such-file.toml");
    let error = failure(tsong::run(args("check", missing)).await)?;
    assert!(matches!(error, tsong::Error::Config(_)));
    let error = failure(tsong::run(args("serve", missing)).await)?;
    assert!(matches!(error, tsong::Error::Bootstrap(_)));

    let dir = tempfile::tempdir()?;
    let boot = dir.path().join("bootstrap.toml");
    std::fs::write(
        &boot,
        "[source]\nstore = \"file\"\npath = \"missing.toml\"\n",
    )?;
    let error = failure(tsong::serve_until(&boot, async {}, |_| {}).await)?;
    assert!(matches!(error, tsong::Error::Config(_)));
    Ok(())
}

#[tokio::test]
async fn serve_reports_a_missing_key() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = write_config(dir.path(), 0, false)?;
    let error = failure(tsong::serve_until(&boot(&path), async {}, |_| {}).await)?;
    assert!(matches!(error, tsong::Error::Key(_)));
    Ok(())
}

#[tokio::test]
async fn serve_reports_an_address_in_use() -> TestResult {
    let taken = std::net::TcpListener::bind("127.0.0.1:0")?;
    let dir = tempfile::tempdir()?;
    let path = write_config(dir.path(), taken.local_addr()?.port(), true)?;
    let error = failure(tsong::serve_until(&boot(&path), async {}, |_| {}).await)?;
    assert!(error.to_string().starts_with("serving: "), "{error}");
    let gateway = write_config_with(dir.path(), 0, taken.local_addr()?.port(), true, "")?;
    let error = failure(tsong::serve_until(&boot(&gateway), async {}, |_| {}).await)?;
    assert!(error.to_string().starts_with("serving: "), "{error}");
    Ok(())
}

#[tokio::test]
async fn anything_else_is_a_usage_error() -> TestResult {
    for args in [
        vec![],
        vec!["check".to_string()],
        vec!["launch".into(), "x".into()],
        vec!["check".into(), "--allow-warnings".into(), "x".into()],
        vec!["serve".into(), tsong::DENY_WARNINGS.into(), "x".into()],
    ] {
        let error = failure(tsong::run(args).await)?;
        assert_eq!(error.to_string(), tsong::USAGE);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_keeps_running_until_signalled() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = write_config(dir.path(), 0, true)?;
    let (mut child, issuer) = spawn_binary(&boot(&path)).await?;
    discovery(issuer).await?;
    assert!(child.try_wait()?.is_none());
    Ok(())
}

/// Container runtimes stop a container with SIGTERM: the binary stops
/// serving and exits cleanly.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn sigterm_stops_the_server() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = write_config(dir.path(), 0, true)?;
    let (child, issuer) = spawn_binary(&boot(&path)).await?;
    discovery(issuer).await?;
    let pid = child.id().ok_or("the server already exited")?;
    let killed = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()?;
    assert!(killed.success());
    let output = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output()).await??;
    assert!(output.status.success(), "{output:?}");
    // Stdout carries audit lines only: serve prints no report there.
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut events = Vec::new();
    for line in stdout.lines() {
        let line: serde_json::Value = serde_json::from_str(line)?;
        events.push(line.get("event").cloned());
    }
    // The first load is audited, so at least that line came through.
    assert!(
        events.contains(&Some(serde_json::json!("config_reload"))),
        "{stdout}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_runs_the_issuer_and_gateway_until_shut_down() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = write_config(dir.path(), 0, true)?;
    let (listening, stop, server) = serving(boot(&path)).await?;
    assert_eq!(listening.admin, None);
    assert_eq!(listening.health, None);
    assert_ne!(listening.issuer.port(), 0);
    assert_ne!(listening.gateway.port(), 0);

    let discovery = discovery(listening.issuer).await?;
    assert_eq!(
        discovery.get("issuer"),
        Some(&json!("https://tsong.example.com"))
    );
    let unrouted = reqwest::get(format!("http://{}/", listening.gateway)).await?;
    assert_eq!(unrouted.status().as_u16(), 404);
    let token = reqwest::Client::new()
        .post(format!("http://{}/token", listening.issuer))
        .form(&[("grant_type", "password")])
        .send()
        .await?;
    assert_eq!(token.status().as_u16(), 400);
    let body: Value = token.json().await?;
    assert_eq!(body.get("error"), Some(&json!("unsupported_grant_type")));

    stop.send(()).map_err(|()| "the server stopped early")?;
    server.await??;
    Ok(())
}

/// GETs `url`, and returns its status and JSON body.
async fn get_json(url: &str) -> TestResult<(u16, Value)> {
    let response = reqwest::get(url).await?;
    Ok((response.status().as_u16(), response.json().await?))
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_runs_the_admin_and_health_listeners_and_drains() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = write_config(dir.path(), 0, true)?;
    let bootstrap = boot(&path);
    std::fs::write(
        &bootstrap,
        r#"[source]
store = "file"
path = "tsong.toml"

[admin]
listen = "127.0.0.1:0"

[health]
listen = "127.0.0.1:0"
allow = ["127.0.0.0/8"]
drain = "00:00:05"
"#,
    )?;
    let (listening, stop, server) = serving(bootstrap).await?;
    let admin = listening.admin.ok_or("no admin listener")?;
    let health = listening.health.ok_or("no health listener")?;
    assert_eq!(
        listening.to_string(),
        format!(
            "listening: issuer {}, gateway {}, admin {admin}, health {health}",
            listening.issuer, listening.gateway
        )
    );

    let (code, status) = get_json(&format!("http://{admin}/status")).await?;
    assert_eq!(code, 200);
    assert_eq!(status.get("reloads"), Some(&json!(1)));
    assert_eq!(status.get("failed_reloads"), Some(&json!(0)));
    assert_eq!(status.get("tip_rejected"), Some(&json!(false)));
    let metrics = reqwest::get(format!("http://{admin}/metrics")).await?;
    assert_eq!(metrics.status().as_u16(), 200);
    let metrics = metrics.text().await?;
    assert!(
        metrics.contains("tsong_config_last_fetch_timestamp_seconds"),
        "{metrics}"
    );
    let live = format!("http://{health}/health/live");
    assert_eq!(get_json(&live).await?, (200, json!({ "live": true })));
    let ready = format!("http://{health}/health/ready");
    assert_eq!(get_json(&ready).await?, (200, json!({ "ready": true })));

    // On shutdown, readiness fails while the listeners stay open to drain.
    stop.send(()).map_err(|()| "the server stopped early")?;
    let answer = tokio::time::timeout(HANG, async {
        loop {
            let answer = get_json(&ready).await?;
            if answer.0 != 200 {
                return TestResult::Ok(answer);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    assert_eq!(answer, (503, json!({ "ready": false })));
    assert!(
        !server.is_finished(),
        "the listeners closed before the drain"
    );
    assert_eq!(get_json(&live).await?, (200, json!({ "live": true })));
    tokio::time::timeout(Duration::from_secs(20), server).await???;
    Ok(())
}

#[test]
fn the_binary_exits_by_outcome() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = write_config(dir.path(), 0, true)?;
    let good = Command::new(env!("CARGO_BIN_EXE_tsong"))
        .args(args("check", &path))
        .output()?;
    assert!(good.status.success());
    assert!(String::from_utf8(good.stdout)?.ends_with("signing with ES256 k1\n"));

    let bad = Command::new(env!("CARGO_BIN_EXE_tsong")).output()?;
    assert!(!bad.status.success());
    assert_eq!(String::from_utf8(bad.stderr)?.trim_end(), tsong::USAGE);
    Ok(())
}
