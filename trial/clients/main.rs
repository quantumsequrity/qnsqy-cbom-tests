use pulsar::{Pulsar, TokioExecutor};

async fn send(url: &str, ca: &str) -> Result<(), pulsar::Error> {
    let client: Pulsar<_> = Pulsar::builder(url, TokioExecutor).with_certificate_chain_file(ca).unwrap().build().await?;
    let mut producer = client.producer().with_topic("rust").build().await?;
    producer.send_non_blocking("x".to_string()).await?.await?;
    Ok(())
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    match send(&a[1], &a[2]).await {
        Ok(_) => println!("sent"),
        Err(e) => println!("FAIL {e}"),
    }
}
