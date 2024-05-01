// Gotham-city
//
// Copyright 2018 by Kzen Networks (kzencorp.com)
// Gotham city is free software: you can redistribute
// it and/or modify it under the terms of the GNU General Public
// License as published by the Free Software Foundation, either
// version 3 of the License, or (at your option) any later version.
//
#![cfg(test)]

use crate::keygen::keygen;
use crate::sign::{sign, SignVersion};
use gotham_engine::db_get_required;
use gotham_engine::server::traits::Db;
use log::info;
use rocket::http::{ContentType, Header, Status};
use rocket::local::blocking::Client;
use std::collections::HashMap;
use std::env;
use tokio::task;
use two_party_ecdsa::kms::ecdsa::two_party::{MasterKey1, MasterKey2};
use two_party_ecdsa::party_one::{Converter, Party1PDLFirstMessage, Party1PDLSecondMessage, Party1SignatureRecid};
use two_party_ecdsa::BigInt;
use two_party_ecdsa::curv::cryptographic_primitives::twoparty::coin_flip_optimal_rounds;
use two_party_ecdsa::kms::rotation::two_party::party1::{Rotation1, RotationParty1Message1, RotationParty1ValidMessage1};
use two_party_ecdsa::kms::rotation::two_party::party2::Rotation2;
use uuid::Uuid;
use server_lib::public_gotham::PublicGotham;
use server_lib::server;
use crate::rotate::rotate;

mod keygen;
mod sign;
mod rotate;

#[test]
fn unit_test_sign_hierarchical() {
    let settings = HashMap::<String, String>::from([
        ("db".into(), "local".into()),
        ("db_name".into(), "UnitTestsSignHierarchical".into()),
        // TODO: is take from env-vars in gotham engine, need to change it
        // ("ELASTICACHE_URL".to_string(), "127.0.0.1".to_string()),
    ]);

    let customer_id = Uuid::new_v4().to_string();

    env::set_var("ELASTICACHE_URL", "127.0.0.1");

    let server = server::get_server(&settings);

    let client = Client::tracked(server).expect("invalid rocket instance");

    let message = BigInt::from(1234u32);

    let (id, master_key): (String, MasterKey2) =
        keygen(&client, "/ecdsa/keygen_v2".to_string(), &customer_id);

    // Child = Master -> 0 -> 1
    let child_path: Vec<BigInt> = vec![BigInt::from(0u32), BigInt::from(1u32)];
    let child_key = master_key.get_child(child_path);

    // Grandchild1 = Master -> 0 -> 1 -> 2
    let full_path = vec![BigInt::from(0u32), BigInt::from(1u32), BigInt::from(2u32)];
    let grandchild1_key = master_key.get_child(full_path.clone());

    // Grandchild2 = Child -> 2
    let end_path = vec![BigInt::from(2u32)];
    let grandchild2_key = child_key.get_child(end_path.clone());

    assert_eq!(grandchild1_key.private, grandchild2_key.private);
    assert_eq!(grandchild1_key.public, grandchild2_key.public);
}

#[test]
fn unit_test_keygen_v2_sign_v1_v2_v3() {
    let settings = HashMap::<String, String>::from([
        ("db".into(), "local".into()),
        ("db_name".into(), "UnitTestsKeygen".into()),
        // TODO: is take from env-vars in gotham engine, need to change it
        // ("ELASTICACHE_URL".to_string(), "127.0.0.1".to_string()),
    ]);

    env::set_var("ELASTICACHE_URL", "127.0.0.1");

    let server = server::get_server(&settings);
    let client = Client::tracked(server).expect("invalid rocket instance");

    let message = BigInt::from(1234u32);

    let customer_id = Uuid::new_v4().to_string();

    let (id, master_key): (String, MasterKey2) =
        keygen(&client, "/ecdsa/keygen_v2".to_string(), &customer_id);

    let pos_child_key = vec![BigInt::from(0u32), BigInt::from(1u32)];
    let child_key = master_key.get_child(pos_child_key.clone());

    let sig = sign(
        &client,
        &id,
        &customer_id,
        &child_key,
        &pos_child_key,
        message.clone(),
        SignVersion::V1,
    );
    info!(
        "Sign V1: s = (r: {}, s: {}, recid: {})",
        sig.r.to_hex(),
        sig.s.to_hex(),
        sig.recid
    );

    sign(
        &client,
        &id,
        &customer_id,
        &child_key,
        &pos_child_key,
        message.clone(),
        SignVersion::V2,
    );
    info!(
        "Sign V2: s = (r: {}, s: {}, recid: {})",
        sig.r.to_hex(),
        sig.s.to_hex(),
        sig.recid
    );

    let pos_child_key = vec![BigInt::from(0u32), BigInt::from(1u32), BigInt::from(2u32)];
    let child_key = master_key.get_child(pos_child_key.clone());

    sign(
        &client,
        &id,
        &customer_id,
        &child_key,
        &pos_child_key,
        message.clone(),
        SignVersion::V3,
    );
    info!(
        "Sign V3: s = (r: {}, s: {}, recid: {})",
        sig.r.to_hex(),
        sig.s.to_hex(),
        sig.recid
    );
}

#[test]
fn authentication_test_invalid_token() {
    env::set_var("region", "us-west-2");
    env::set_var("pool_id", "us-west-2_g9jSlEaCG");
    env::set_var(
        "issuer",
        "https://cognito-idp.us-west-2.amazonaws.com/us-west-2_g9jSlEaCG",
    );
    env::set_var("audience", "4pmciu1ahrf5svmgm1hm5elbup");

    let settings = HashMap::<String, String>::from([
        ("db".into(), "local".into()),
        ("db_name".into(), "UnitTestsAuthenticationInvalid".into()),
        // TODO: is take from env-vars in gotham engine, need to change it
        // ("ELASTICACHE_URL".to_string(), "127.0.0.1".to_string()),
    ]);

    env::set_var("ELASTICACHE_URL", "127.0.0.1");

    let client = Client::tracked(server::get_server(&settings)).expect("invalid rocket instance");

    let auth_header = Header::new("Authorization", "Bearer a");
    let x_customer_header = Header::new("invalid", "xxx");

    let response = client
        .post("/ecdsa/keygen_v2/first")
        .header(ContentType::JSON)
        .header(auth_header)
        .header(x_customer_header)
        .dispatch();

    assert_eq!(401, response.status().code);
}





#[test]
fn unit_test_keygen_sign_rotate() {
    let settings = HashMap::<String, String>::from([
        ("db".to_string(), "local".to_string()),
        ("db_name".to_string(), "TestsKeyGenSignRotate".to_string()),
    ]);

    env::set_var("ELASTICACHE_URL", "127.0.0.1");


    let server = server::get_server(&settings);

    let client = Client::tracked(server).expect("invalid rocket instance");

    let message = BigInt::from(1234u32);

    let customer_id = Uuid::new_v4().to_string();

    let (id, master_key): (String, MasterKey2) = keygen(&client,
                                                        "/ecdsa/keygen_v2".to_string(),
                                                         &customer_id);


    let pos_child_key = vec![BigInt::from(0u32), BigInt::from(21u32), BigInt::from(2u32)];

    let child_key = &master_key.get_child(pos_child_key.clone());
    let signature: Party1SignatureRecid = sign(
        &client,
        &id,
        &customer_id,
        &child_key,
        &pos_child_key,
        message.clone(),
        SignVersion::V3,
    );
    info!(
        "Sign V3: s = (r: {}, s: {}, recid: {})",
            signature.r.to_hex(),
            signature.s.to_hex(),
            signature.recid
        );

    let rotated_master_key = rotate(&client,
                                    customer_id.clone(),
                                    id.clone(),
                                    &master_key);
    let child_key = &rotated_master_key.get_child(pos_child_key.clone());

    let signature: Party1SignatureRecid =  sign(
        &client,
        &id,
        &customer_id,
        &child_key,
        &pos_child_key,
        message.clone(),
        SignVersion::V3,
    );
    info!(
        "Sign V3: s = (r: {}, s: {}, recid: {})",
            signature.r.to_hex(),
            signature.s.to_hex(),
            signature.recid
        );

}

