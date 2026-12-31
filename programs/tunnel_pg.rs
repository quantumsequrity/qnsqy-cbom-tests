// Trial harness, not part of the pull request: PostgreSQL through DBX's own SSH tunnel.
// usage: tunnel_pg SSHPORT KEY DATADIR MODE...
use dbx_drivers::db::{ssh_prompt, ssh_tunnel::TunnelManager};
use futures::TryStreamExt;
use std::time::{Duration, Instant};
async fn pg(port: u16) -> tokio_postgres::Client {
    let (c, conn) = tokio_postgres::connect(&format!("host=127.0.0.1 port={port} user=postgres password=pw dbname=postgres"), tokio_postgres::NoTls).await.expect("pg connect");
    tokio::spawn(async move { let _ = conn.await; });
    c
}
async fn pull(c: &tokio_postgres::Client, sql: &str) -> Result<(u64, u64, f64), String> {
    let t = Instant::now();
    let p: Vec<String> = vec![];
    let s = c.query_raw(sql, p).await.map_err(|e| format!("{e:?}"))?;
    futures::pin_mut!(s);
    let (mut n, mut b) = (0, 0);
    while let Some(r) = s.try_next().await.map_err(|e| format!("{e:?}"))? { n += 1; b += r.get::<_, &str>(1).len() as u64; }
    Ok((n, b, t.elapsed().as_secs_f64()))
}
const BIG: &str = "select id, b from big";
#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let ssh: u16 = a[1].parse().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<ssh_prompt::SshPromptEnvelope>(4);
    ssh_prompt::install_ssh_prompt_gateway(tx);
    tokio::spawn(async move { while let Some(e) = rx.recv().await { let _ = e.responder.send(ssh_prompt::SshPromptAnswer::Accept { remember: true }); } });
    std::fs::create_dir_all(&a[3]).unwrap();
    let m = TunnelManager::new(a[3].clone().into());
    let port = match m.start_tunnel("t", "127.0.0.1", ssh, "127.0.0.1", ssh, "tun", "", &a[2], "", false, "", "", "key", 10, "127.0.0.1", 55432, false, false, "").await {
        Ok(p) => p, Err(e) => { println!("tunnel error: {e}"); return; }
    };
    let lim = Duration::from_secs(90);
    for mode in &a[4..] {
        match mode.as_str() {
            "small" => { let c = pg(port).await; let r = c.query_one("select name from t", &[]).await.unwrap(); println!("small: {}", r.get::<_, String>(0)); }
            "big" => { let c = pg(port).await; println!("big: {:?}", tokio::time::timeout(lim, pull(&c, BIG)).await); }
            "two" => { let (c, d) = (pg(port).await, pg(port).await); let t = Instant::now();
                let r = tokio::time::timeout(lim, async { tokio::join!(pull(&c, BIG), pull(&d, BIG)) }).await; println!("two at once: {:?} wall {:.2}", r, t.elapsed().as_secs_f64()); }
            "cancel" => { let c = pg(port).await; let tok = c.cancel_token();
                let h = tokio::spawn(async move { let r = pull(&c, "select a.id, a.b from big a cross join generate_series(1,20) g").await; (r, c) });
                tokio::time::sleep(Duration::from_millis(700)).await; let t = Instant::now(); let x = tok.cancel_query(tokio_postgres::NoTls).await;
                let r = tokio::time::timeout(lim, h).await; match r { Ok(Ok((r, c))) => { println!("cancel: sent {x:?}, ended after {:.2} s: {}", t.elapsed().as_secs_f64(), r.err().unwrap_or("not cancelled".into()).chars().take(160).collect::<String>());
                    println!("  same connection after it: {:?}", tokio::time::timeout(lim, pull(&c, BIG)).await); } r => println!("cancel: {:?}", r.is_err()) } }
            // a reader that stops reading in the middle, with a second connection in the same SSH session
            "stall" => { let c = pg(port).await; let d = pg(port).await;
                let p: Vec<String> = vec![]; let s = c.query_raw(BIG, p).await.unwrap(); futures::pin_mut!(s); s.try_next().await.unwrap();
                tokio::time::sleep(Duration::from_secs(1)).await;
                // tokio-postgres buffers without limit, so stall at the socket instead
                println!("  (row stream paused) second connection: {:?}", tokio::time::timeout(Duration::from_secs(10), pull(&d, "select id, b from big limit 1000")).await); }
            "sockstall" => { use tokio::io::{AsyncReadExt, AsyncWriteExt};
                // raw protocol: ask for the big table, read one piece, then leave the socket unread
                let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let body = b"user\0postgres\0database\0postgres\0\0"; let mut p = ((body.len() + 8) as u32).to_be_bytes().to_vec(); p.extend(196608u32.to_be_bytes()); p.extend(body); s.write_all(&p).await.unwrap();
                let mut buf = vec![0u8; 4096]; let n = s.read(&mut buf).await.unwrap(); assert_eq!(&buf[..9], b"R\0\0\0\x08\0\0\0\0", "{:?}", &buf[..n]);
                let q = b"select id, b from big\0"; let mut p = vec![b'Q']; p.extend(((q.len() + 4) as u32).to_be_bytes()); p.extend(q); s.write_all(&p).await.unwrap();
                tokio::time::sleep(Duration::from_secs(2)).await;
                let r = tokio::time::timeout(Duration::from_secs(10), async { let d = pg(port).await; pull(&d, "select id, b from big limit 1000").await }).await;
                println!("one socket left unread, another connection through the same tunnel: {:?}", r.map_err(|_| "NO ANSWER in 10 s"));
                let t = Instant::now(); let mut total = 0usize; let mut buf = vec![0u8; 65536];
                let r = tokio::time::timeout(lim, async { loop { match s.read(&mut buf).await { Ok(0) | Err(_) => break, Ok(n) => { total += n; if total > 256_000_000 { break } } } } }).await;
                println!("  unread socket read again: {total} bytes in {:.2} s, timeout {}", t.elapsed().as_secs_f64(), r.is_err()); }
            x => panic!("{x}"),
        }
    }
    m.stop_all_tunnels().await;
}
