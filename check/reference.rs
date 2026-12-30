// Computes the vectors with the reference code of the working group (github.com/hpkewg/hpke-pq, crate hpke-ref),
// prints VECTOR SIDE FIELD HEX. Goes to reference-implementation/src/bin/p384.rs, so that its Cargo.lock counts.
// The crate stops with a panic where another library returns an error; a panic is "refused" here.

use hpke_ref::test_vectors::{TestVector, TestVectors};
use hpke_ref::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

fn put(n: usize, side: &str, field: &str, value: &[u8]) {
    let text = if value.is_empty() {
        "-".to_string()
    } else {
        hex::encode(value)
    };
    println!("{n} {side} {field} {text}");
}

fn refused<T>(n: usize, field: &str, f: impl FnOnce() -> T) {
    let result = if catch_unwind(AssertUnwindSafe(f)).is_ok() {
        "accepted"
    } else {
        "refused"
    };
    println!("{n} refuse {field} {result}");
}

fn changed(value: &[u8], at: usize) -> Vec<u8> {
    let mut bad = value.to_vec();
    bad[at] ^= 1;
    bad
}

// H is the KDF as HPKE uses it, C the same KDF with labeled_extract open to callers.
fn vector<K: Kem, H: Kdf, C: TwoStageKdf, A: Aead>(n: usize, v: &TestVector) {
    let suite_id = Instance::<K, H, A>::suite_id();
    let mode = if v.mode == 0 { Mode::Base } else { Mode::Psk };
    let psk = v.psk.clone().unwrap_or_default();
    let psk_id = v.psk_id.clone().unwrap_or_default();

    // The sender, from the seeds.
    let (sk_r, pk_r) = K::derive_key_pair(&v.ikm_r);
    let (sk_e, pk_e) = K::derive_key_pair(&v.ikm_e);
    put(n, "make", "skRm", &K::serialize_private_key(&sk_r));
    put(n, "make", "pkRm", &K::serialize_public_key(&pk_r));
    put(n, "make", "skEm", &K::serialize_private_key(&sk_e));
    put(n, "make", "pkEm", &K::serialize_public_key(&pk_e));
    let (shared_secret, enc) = K::encap_derand(&pk_r, &v.ikm_e);
    put(n, "make", "enc", &enc);
    put(n, "make", "shared_secret", &shared_secret);

    // combine_secrets keeps these two to itself; this is how it makes them.
    let psk_id_hash = C::labeled_extract(&suite_id, &[], b"psk_id_hash", &psk_id);
    let info_hash = C::labeled_extract(&suite_id, &[], b"info_hash", &v.info);
    put(
        n,
        "make",
        "key_schedule_context",
        &[&[v.mode][..], &psk_id_hash[..], &info_hash[..]].concat(),
    );
    put(
        n,
        "make",
        "secret",
        &C::labeled_extract(&suite_id, &shared_secret, b"secret", &psk),
    );

    let (key, base_nonce, exporter_secret) = H::combine_secrets(
        &suite_id,
        mode,
        &shared_secret,
        &v.info,
        &psk,
        &psk_id,
        A::N_K,
        A::N_N,
    );
    put(n, "make", "key", &key);
    put(n, "make", "base_nonce", &base_nonce);
    put(n, "make", "exporter_secret", &exporter_secret);
    let mut sender = Context::<A, Sender>::new(key, base_nonce, exporter_secret.clone());
    for (i, e) in v.encryptions.iter().enumerate() {
        put(
            n,
            "make",
            &format!("encryptions[{i}].nonce"),
            &sender.compute_nonce(),
        );
        put(
            n,
            "make",
            &format!("encryptions[{i}].ct"),
            &sender.seal(&e.aad, &e.pt),
        );
    }

    // The receiver, from the file.
    let sk = K::deserialize_private_key(&v.sk_rm);
    put(n, "open", "shared_secret", &K::decap(&v.enc, &sk));
    let mut receiver = match mode {
        Mode::Base => Instance::<K, H, A>::setup_base_r(&v.enc, &sk, &v.info),
        Mode::Psk => Instance::<K, H, A>::setup_psk_r(&v.enc, &sk, &v.info, &psk, &psk_id),
    };
    for (i, e) in v.encryptions.iter().enumerate() {
        // Context::open is private. EncryptionVector::verify calls it and compares the result with pt.
        let opened = e.verify(&mut receiver, &e.pt).is_ok();
        put(
            n,
            "open",
            &format!("encryptions[{i}].pt"),
            if opened { e.pt.as_slice() } else { &[] },
        );
    }
    for (i, x) in v.exports.iter().enumerate() {
        let field = format!("exports[{i}].exported_value");
        let length = x.length as usize;
        put(
            n,
            "make",
            &field,
            &H::export(&suite_id, &exporter_secret, &x.exporter_context, length),
        );
        put(
            n,
            "open",
            &field,
            &H::export(
                &suite_id,
                &receiver.exporter_secret,
                &x.exporter_context,
                length,
            ),
        );
    }

    // One byte changed.
    refused(n, "enc", || K::decap(&changed(&v.enc, 40), &sk));
    refused(n, "pkRm", || {
        K::deserialize_public_key(&changed(&v.pk_rm, 40))
    });
    if let Some(e) = v.encryptions.first() {
        let ct = changed(&e.ct, 0);
        refused(n, "ct", || match mode {
            Mode::Base => Instance::<K, H, A>::open_base(&v.enc, &sk, &v.info, &e.aad, &ct),
            Mode::Psk => {
                Instance::<K, H, A>::open_psk(&v.enc, &sk, &v.info, &e.aad, &ct, &psk, &psk_id)
            }
        });
    }
}

fn with_kdf<H: Kdf, C: TwoStageKdf>(n: usize, v: &TestVector) {
    match v.aead_id {
        0x0001 => vector::<DhkemP384HkdfSha384, H, C, Aes128Gcm>(n, v),
        0x0002 => vector::<DhkemP384HkdfSha384, H, C, Aes256Gcm>(n, v),
        0x0003 => vector::<DhkemP384HkdfSha384, H, C, ChaChaPoly>(n, v),
        0xffff => vector::<DhkemP384HkdfSha384, H, C, ExportOnly>(n, v),
        other => panic!("aead_id {other}"),
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let name = std::env::args().nth(1).expect("the name of a file");
    let text = std::fs::read_to_string(name).expect("a file");
    let vectors: TestVectors = serde_json::from_str(&text).expect("test vectors");
    for (n, v) in vectors.iter().enumerate() {
        assert_eq!(v.kem_id, 0x0011);
        match v.kdf_id {
            0x0001 => with_kdf::<HkdfSha256, HkdfSha256Core>(n, v),
            0x0002 => with_kdf::<HkdfSha384, HkdfSha384Core>(n, v),
            0x0003 => with_kdf::<HkdfSha512, HkdfSha512Core>(n, v),
            other => panic!("kdf_id {other}"),
        }
    }
}
