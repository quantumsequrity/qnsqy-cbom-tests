// A small server with rustls and its own default cryptography (aws-lc-rs). Arguments: PORT, name of the certificate in certs/, setting.
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::{crypto::aws_lc_rs, version, ServerConfig, ServerConnection, Stream};
use std::{env, io::Write, net::TcpListener, sync::Arc, thread, time::Duration};

fn main() {
    let a: Vec<String> = env::args().collect();
    let mut provider = aws_lc_rs::default_provider();
    if a[3] == "mlkem" {
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    }
    if a[3] == "p384" {
        provider.kx_groups = vec![aws_lc_rs::kx_group::SECP384R1];
    }
    let versions = match a[3].as_str() {
        "1.2" => vec![&version::TLS12],
        "1.3" => vec![&version::TLS13],
        _ => rustls::DEFAULT_VERSIONS.to_vec(),
    };
    let certs = CertificateDer::pem_file_iter(format!("certs/{}.crt", a[2])).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    let key = PrivateKeyDer::from_pem_file(format!("certs/{}.key", a[2])).unwrap();
    let config = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(&versions).unwrap().with_no_client_auth().with_single_cert(certs, key).unwrap(),
    );
    for tcp in TcpListener::bind(format!("127.0.0.1:{}", a[1])).unwrap().incoming().flatten() {
        let config = config.clone();
        thread::spawn(move || {
            let mut tcp = tcp;
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
            let mut tls = ServerConnection::new(config).unwrap();
            let _ = Stream::new(&mut tls, &mut tcp).write_all(b"HTTP/1.0 200 OK\r\n\r\nok\n");
            tls.send_close_notify();
            let _ = tls.complete_io(&mut tcp);
        });
    }
}
