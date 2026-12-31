// Trial harness, not part of the patch: SQLite over SSH through DBX's own code path.
use dbx_drivers::agent_manager::AgentManager;
use dbx_drivers::db::{http_tunnel::HttpTunnelManager, proxy_tunnel::ProxyTunnelManager, sqlite_worker::*, ssh_prompt, ssh_tunnel::TunnelManager};
use dbx_drivers::models::connection::ConnectionConfig;
#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let dir = std::path::PathBuf::from(&a[3]);
    std::fs::create_dir_all(&dir).unwrap();
    enable_sqlite_ssh_runtime("trial");
    let (tx, mut rx) = tokio::sync::mpsc::channel::<ssh_prompt::SshPromptEnvelope>(4);
    ssh_prompt::install_ssh_prompt_gateway(tx);
    tokio::spawn(async move {
        while let Some(e) = rx.recv().await {
            println!("  prompt {:?} {:?}: accept", e.request.kind, e.request.key_type);
            let _ = e.responder.send(ssh_prompt::SshPromptAnswer::Accept { remember: true });
        }
    });
    let config: ConnectionConfig = serde_json::from_value(serde_json::json!({
        "id":"lite","name":"lite","db_type":"sqlite","host":"/home/tun/app.sqlite","port":0,"username":"","password":"",
        "transport_layers":[{"type":"ssh","id":"h","name":"h","enabled":true,"host":"127.0.0.1","port":a[1].parse::<u16>().unwrap(),
            "user":"tun","key_path":a[2],"auth_method":"key","connect_timeout_secs":10}]})).unwrap();
    match connect_sqlite_worker(&TunnelManager::new(dir.clone()), &ProxyTunnelManager::new(), &HttpTunnelManager::new(),
        &AgentManager::new_with_base_dir(dir.join("agents")), &dir, "lite", &config, &config.transport_layers).await {
        Ok(c) => { println!("connected; {:?}", c.query("select id, name from t", None).await.map(|r| r.rows));
            let t = std::time::Instant::now();
            let big = c.query("with recursive n(i) as (select 1 union all select i+1 from n where i<1000) select i, printf('%.*c', 10000, 'x') from n", None).await;
            println!("  answer of about 10 MB: {:?} in {:.2} s", big.map(|r| (r.rows.len(), serde_json::to_string(&r.rows).unwrap().len())), t.elapsed().as_secs_f64()); c.shutdown().await }
        Err(e) => println!("error: {e}"),
    }
}
