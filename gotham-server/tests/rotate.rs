use rocket::http::{ContentType, Header, Status};
use rocket::local::blocking::Client;
use two_party_ecdsa::curv::cryptographic_primitives::twoparty::coin_flip_optimal_rounds;
use two_party_ecdsa::kms::ecdsa::two_party::MasterKey2;
use two_party_ecdsa::kms::rotation::two_party::party1::RotationParty1ValidMessage1;
use two_party_ecdsa::kms::rotation::two_party::party2::Rotation2;
use two_party_ecdsa::party_one::{Party1PDLFirstMessage, Party1PDLSecondMessage};

pub fn rotate(
    client: &Client,
    customer_id: String,
    id: String,
    party_two_master_key: &MasterKey2
) -> MasterKey2 {
    let x_customer_header = Header::new("x-customer-id", customer_id);


    let mut coin_flip_party1_first_message: coin_flip_optimal_rounds::Party1FirstMessage;
    let mut coin_flip_party2_first_message: coin_flip_optimal_rounds::Party2FirstMessage;
    let mut rotation_party1_valid_first_message: RotationParty1ValidMessage1;

    // let mut rotate_commit_message: RotateCommitMessage1;
    // let mut rotation1: Rotation;

    loop {
        /*************** START: FIRST MESSAGE ***************/

        let response = client
            .post(format!("/ecdsa/rotate/{}/first", id))
            .header(ContentType::JSON)
            .header(x_customer_header.clone())
            .dispatch();
        assert_eq!(response.status(), Status::Ok);
        let res_body = response.into_string().unwrap();

        coin_flip_party1_first_message = serde_json::from_str(&res_body).unwrap();

        coin_flip_party2_first_message = Rotation2::key_rotate_first_message(&coin_flip_party1_first_message);

        /*************** END: FIRST MESSAGE ***************/

        /*************** START: SECOND MESSAGE ***************/

        let body = serde_json::to_string(&coin_flip_party2_first_message).unwrap();

        let response = client
            .post(format!("/ecdsa/rotate/{}/second", id))
            .body(body)
            .header(ContentType::JSON)
            .header(x_customer_header.clone())
            .dispatch();
        assert_eq!(response.status(), Status::Ok);
        let res_body = response.into_string().unwrap();

        rotation_party1_valid_first_message = serde_json::from_str(&res_body).unwrap();

        if rotation_party1_valid_first_message.is_valid {
            break;
        }
    }

    let rotation2 = Rotation2::key_rotate_second_message(
        &rotation_party1_valid_first_message.coin_flip_party1_second_message.unwrap(),
        &coin_flip_party2_first_message,
        &coin_flip_party1_first_message,
    );

    let rotation_party_two_first_message =
        party_two_master_key.rotate_first_message(
            &rotation2, &rotation_party1_valid_first_message.rotation_party1_first_message.unwrap());

    assert!(rotation_party_two_first_message.is_ok());

    let (rotation_party_two_first_message, party_two_pdl_chal, party_two_paillier) =
        rotation_party_two_first_message.unwrap();

    /*************** END: SECOND MESSAGE ***************/

    /*************** START: THIRD MESSAGE ***************/

    let body = serde_json::to_string(&rotation_party_two_first_message).unwrap();

    let response = client
        .post(format!("/ecdsa/rotate/{}/third", id))
        .body(body)
        .header(ContentType::JSON)
        .header(x_customer_header.clone())
        .dispatch();
    assert_eq!(response.status(), Status::Ok);

    let res_body = response.into_string().unwrap();

    let rotation_party1_second_message: Party1PDLFirstMessage =
        serde_json::from_str(&res_body).unwrap();

    let rotation_party_two_second_message =
        MasterKey2::rotate_second_message(&party_two_pdl_chal);

    /*************** END: THIRD MESSAGE ***************/

    /*************** START: FORTH MESSAGE ***************/

    let body = serde_json::to_string(&rotation_party_two_second_message).unwrap();


    let response = client
        .post(format!("/ecdsa/rotate/{}/forth", id))
        .body(body)
        .header(ContentType::JSON)
        .header(x_customer_header.clone())
        .dispatch();
    assert_eq!(response.status(), Status::Ok);

    let res_body = response.into_string().unwrap();

    let rotation_party1_third_message: Party1PDLSecondMessage =
        serde_json::from_str(&res_body).unwrap();

    let result_rotate_party_one_third_message = party_two_master_key.rotate_third_message(
        &rotation2,
        &party_two_paillier,
        &party_two_pdl_chal,
        &rotation_party1_second_message,
        &rotation_party1_third_message,
    );

    assert!(result_rotate_party_one_third_message.is_ok());

    /*************** END: FORTH MESSAGE ***************/

    result_rotate_party_one_third_message.unwrap()
}