#![cfg(test)]

use std::collections::HashMap;
use std::env;
use failure::format_err;
use gotham_engine::musig2::client::keygen;
use gotham_engine::musig2::MuSig2Struct::AggPublicKeyAndMusigCoeff;
use rand::distributions::Alphanumeric;
use rand::Rng;
use rocket::http::{ContentType, Header, Status};
use rocket::local::blocking::Client;
use uuid::Uuid;
use server_lib::server;
use two_party_musig2_eddsa::keypair::KeyPair;
use two_party_musig2_eddsa::aggregate::AggPublicKeyAndMusigCoeff as AggPublicKeyAndMusigCoeffStruct;
use two_party_musig2_eddsa::signature::Signature;

#[test]
fn unit_test_musig2_keygen() {
    let settings = HashMap::<String, String>::from([
        ("db".into(), "local".into()),
        ("db_name".into(), "Musig2UnitTestsKeygen".into()),
        // TODO: is take from env-vars in gotham engine, need to change it
        // ("ELASTICACHE_URL".to_string(), "127.0.0.1".to_string()),
    ]);
    let customer_id = Uuid::new_v4().to_string();
    let x_customer_header = Header::new("x-customer-id", customer_id.clone());

    let server = server::get_server(&settings);
    let client = Client::tracked(server).expect("invalid rocket instance");

    let (keypair, _secret) = KeyPair::create();

    let request: [u8; 32] = keypair.pubkey();

    let body = serde_json::to_string(&keypair.pubkey()).unwrap();

    let response = client
        .post("/musig2/keygen")
        .body(body)
        .header(ContentType::JSON)
        .header(x_customer_header.clone())
        .dispatch();
    assert_eq!(response.status(), Status::Ok);

    let res_body = response.into_string().unwrap();
    let (id, server_pubkey): (String, [u8; 32]) = serde_json::from_str(&res_body).unwrap();

    let agg_pubkey =
        AggPublicKeyAndMusigCoeffStruct::aggregate_public_keys(keypair.pubkey(), server_pubkey);

    assert!(agg_pubkey.is_ok())
}

#[test]
fn unit_test_musig2_sign() {
    let settings = HashMap::<String, String>::from([
        ("db".into(), "local".into()),
        ("db_name".into(), "Musig2UnitTestsKeygen".into()),
        // TODO: is take from env-vars in gotham engine, need to change it
        // ("ELASTICACHE_URL".to_string(), "127.0.0.1".to_string()),
    ]);
    let customer_id = Uuid::new_v4().to_string();
    let x_customer_header = Header::new("x-customer-id", customer_id.clone());

    let server = server::get_server(&settings);
    let client = Client::tracked(server).expect("invalid rocket instance");

    let (keypair, _secret) = KeyPair::create();

    let body = serde_json::to_string(&keypair.pubkey().to_vec()).unwrap();

    let response = client
        .post("/musig2/keygen")
        .body(body)
        .header(ContentType::JSON)
        .header(x_customer_header.clone())
        .dispatch();
    assert_eq!(response.status(), Status::Ok);

    let res_body = response.into_string().unwrap();
    let (id, server_pubkey): (String, [u8; 32]) = serde_json::from_str(&res_body).unwrap();

    let agg_pubkey =
        AggPublicKeyAndMusigCoeffStruct::aggregate_public_keys(keypair.pubkey(), server_pubkey);

    assert!(agg_pubkey.is_ok());

    let mut rng = rand::thread_rng();


    let message_size: usize = rng.gen_range(10..=100);
    let random_string: String = (0..message_size)
        .map(|_| rng.sample(Alphanumeric))
        .map(char::from)
        .collect();

    let message: &[u8] = random_string.as_bytes();

    let (private_nonces, public_nonces) = keypair.generate_partial_nonces(Some(message));

    let public_nonces_ser = public_nonces.serialize();

    let message_hex = hex::encode(random_string);

    let request = (hex::encode(public_nonces_ser), message_hex.clone());

    let body = serde_json::to_string(&request).unwrap();

    let response = client
        .post(format!("/musig2/sign/{}/first", id))
        .body(body)
        .header(ContentType::JSON)
        .header(x_customer_header.clone())
        .dispatch();
    assert_eq!(response.status(), Status::Ok);

}