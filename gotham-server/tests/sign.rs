use floating_duration::TimeFormat;
use log::info;
use rocket::http::{ContentType, Header, Status};
use rocket::local::blocking::Client;
use std::time::Instant;
use two_party_ecdsa::kms::ecdsa::two_party::party2::{
    Party2SignSecondMessage, Party2SignSecondMessageVector,
};
use two_party_ecdsa::kms::ecdsa::two_party::MasterKey2;
use two_party_ecdsa::party_one::{Party1EphKeyGenFirstMessage, Party1SignatureRecid};
use two_party_ecdsa::party_two::Party2EphKeyGenFirstMessage;
use two_party_ecdsa::BigInt;

#[derive(Debug)]
pub enum SignVersion {
    V1,
    V2,
    V3,
}

pub fn sign(
    client: &Client,
    id: &String,
    customer_id: &String,
    destination_key: &MasterKey2,
    full_path: &Vec<BigInt>,
    message: BigInt,
    version: SignVersion,
) -> Party1SignatureRecid {
    let x_customer_header = Header::new("x-customer-id", customer_id.clone());
    let (eph_key_gen_first_message_party_two, eph_comm_witness, eph_ec_key_pair_party2) =
        MasterKey2::sign_first_message();

    let request: Party2EphKeyGenFirstMessage = eph_key_gen_first_message_party_two;

    let body = serde_json::to_string(&request).unwrap();

    let start = Instant::now();

    let sign_first_endpoint = match version {
        SignVersion::V1 => format!("/ecdsa/sign/{}/first", id),
        SignVersion::V2 => format!("/ecdsa/sign/{}/first_v2", id),
        SignVersion::V3 => format!("/ecdsa/sign/{}/first_v3", id),
    };

    let response = client
        .post(sign_first_endpoint)
        .body(body)
        .header(ContentType::JSON)
        .header(x_customer_header.clone())
        .dispatch();
    assert_eq!(response.status(), Status::Ok);

    info!(
        "{} Network/Server: party1 sign first message",
        TimeFormat(start.elapsed())
    );

    let res_body = response.into_string().unwrap();

    let sign_party_one_first_message: (Option<String>, Party1EphKeyGenFirstMessage) = match version
    {
        SignVersion::V1 => {
            let res: Party1EphKeyGenFirstMessage = serde_json::from_str(&res_body).unwrap();
            (None, res)
        }
        SignVersion::V2 | SignVersion::V3 => {
            let res: (String, Party1EphKeyGenFirstMessage) =
                serde_json::from_str(&res_body).unwrap();
            (Some(res.0), res.1)
        }
    };

    match version {
        SignVersion::V1 | SignVersion::V2 => {
            assert_eq!(full_path.len(), 2);
        }
        SignVersion::V3 => {
            assert!(full_path.len() > 0);
        }
    }

    let start = Instant::now();

    let party_two_sign_message = destination_key.sign_second_message(
        &eph_ec_key_pair_party2,
        eph_comm_witness.clone(),
        &sign_party_one_first_message.1,
        &message,
    );

    info!(
        "{} Client: party2 sign_v3 second message",
        TimeFormat(start.elapsed())
    );

    let body = match version {
        SignVersion::V1 | SignVersion::V2 => {
            let request: Party2SignSecondMessage = Party2SignSecondMessage {
                message,
                party_two_sign_message,
                x_pos_child_key: full_path[0].clone(),
                y_pos_child_key: full_path[1].clone(),
            };
            serde_json::to_string(&request).unwrap()
        }
        SignVersion::V3 => {
            let request: Party2SignSecondMessageVector = Party2SignSecondMessageVector {
                message,
                party_two_sign_message,
                pos_child_key: full_path.clone(),
            };

            serde_json::to_string(&request).unwrap()
        }
    };

    let sign_second_endpoint = match version {
        SignVersion::V1 => format!("/ecdsa/sign/{}/second", id),
        SignVersion::V2 => {
            let sid = sign_party_one_first_message.0.unwrap();
            format!("/ecdsa/sign/{}/second_v2", sid)
        }
        SignVersion::V3 => {
            let sid = sign_party_one_first_message.0.unwrap();
            format!("/ecdsa/sign/{}/second_v3", sid)
        }
    };

    let start = Instant::now();

    let response = client
        .post(sign_second_endpoint)
        .body(body)
        .header(ContentType::JSON)
        .header(x_customer_header.clone())
        .dispatch();

    assert_eq!(response.status(), Status::Ok);

    info!(
        "{} Network/Server: party1 sign second message",
        TimeFormat(start.elapsed())
    );

    let res_body = response.into_string().unwrap();
    let signature_recid: Party1SignatureRecid = serde_json::from_str(&res_body).unwrap();

    signature_recid
}
