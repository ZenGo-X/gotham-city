use rand::rngs::mock::StepRng;
use rand::{Rng, thread_rng};
use rocket::http::Header;
use rocket::serde::{DeserializeOwned, Serialize};
use rocket::{Config, Ignite, Rocket, tokio};
use secp256k1::{ecdsa::Signature, Message, SECP256K1};
use server_lib::server;
use std::collections::HashMap;
use std::env;

use gotham_engine::client::keygen::get_master_key;
use gotham_engine::client::PrivateShare;

use gotham_engine::client::rotate::rotate_master_key;
use gotham_engine::client::sign::sign;
use gotham_engine::common::client_shim;
use gotham_engine::common::client_shim::ClientShim;
use two_party_ecdsa::curv::arithmetic::big_gmp::BigInt;
use two_party_ecdsa::curv::arithmetic::traits::Converter;
use two_party_ecdsa::curv::elliptic::curves::traits::ECPoint;
use two_party_ecdsa::curv::PK;
use two_party_ecdsa::kms::ecdsa::two_party::MasterKey2;
use crate::test_client::RocketClient;

mod test_client;

#[tokio::test]
async fn integration_test_ecdsa_keygen() {
    let settings = HashMap::<String, String>::from([
        ("db".into(), "local".into()),
        ("db_name".into(), "IntegrationTestKeygen".into()),
    ]);

    env::set_var("ELASTICACHE_URL", "127.0.0.1");


    let rocket = server::get_server(&settings);
    let client = RocketClient::new(rocket).await;

    let client_shim =
        ClientShim::new_with_client("http://localhost:8009".to_string(), None, None, client);
    for _ in 0..10 {
        let ps: PrivateShare = get_master_key(&client_shim).await;
        let _ = ps.master_key.public.q.get_element();
    }
}

#[tokio::test]
async fn integration_test_ecdsa_keygen_sign_rotate() {
    let mut rng = StepRng::new(0, 1);
    let settings = HashMap::<String, String>::from([
        ("db".into(), "local".into()),
        ("db_name".into(), "IntegrationTestKeygenSignRotate".into()),
    ]);

    env::set_var("ELASTICACHE_URL", "127.0.0.1");

    let rocket = server::get_server(&settings);
    let client = RocketClient::new(rocket).await;

    let client_shim =
        ClientShim::new_with_client("http://localhost:8008".to_string(), None, None, client);


    let mut private_share: PrivateShare = get_master_key(&client_shim).await;

    let mut derivation_path = Vec::new();

    for _ in 0..10 {
        derivation_path.push(BigInt::from(thread_rng().gen_range(0..100)));

        let child_master_key = private_share.master_key.get_child(derivation_path.clone());
        let public_key = child_master_key.public.q.get_element();

        sign_and_verify(&client_shim,
                        &child_master_key,
                        &private_share.id,
                        &public_key,
                        derivation_path.clone()).await;

        private_share = rotate_master_key(&client_shim, &private_share.master_key, private_share.id.as_str()).await;
    }
}

async fn sign_and_verify(client_shim: &ClientShim<RocketClient>,
                   child_master_key: &MasterKey2,
                   id: &str,
                   pk: &PK,
                   derivation_path: Vec<BigInt>) {
    let mut msg_buf = [0u8; 32];
    thread_rng().fill(&mut msg_buf);
    let msg: BigInt = BigInt::from(&msg_buf[..]);

    println!("Message: {}", msg);

    let signature = sign(
        &client_shim,
        msg,
        &child_master_key,
        derivation_path,
        &id,
    ).await.expect("ECDSA signature failed");

    let r = BigInt::to_vec(&signature.r);
    let s = BigInt::to_vec(&signature.s);
    let msg = Message::from_slice(&msg_buf).unwrap();

    let mut sig = [0u8; 64];
    sig[32 - r.len()..32].copy_from_slice(&r);
    sig[32 + 32 - s.len()..].copy_from_slice(&s);

    let sig = Signature::from_compact(&sig).unwrap();

    SECP256K1.verify_ecdsa(&msg, &sig, &pk).unwrap();

    println!("ECDSA signature verified: (r: {}, s: {}, recid: {})",
             signature.r.to_hex(),
             signature.s.to_hex(),
             signature.recid);
}
