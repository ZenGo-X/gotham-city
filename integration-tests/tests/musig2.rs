use std::collections::HashMap;
use std::env;
use gotham_engine::common::client_shim::ClientShim;
use server_lib::server;
use crate::test_client::RocketClient;

mod test_client;

#[test]
fn integration_test_musig2_keygen() {
    let settings = HashMap::<String, String>::from([
        ("db".into(), "local".into()),
        ("db_name".into(), "IntegrationTestKeygen".into()),
    ]);

    env::set_var("ELASTICACHE_URL", "127.0.0.1");
    let rocket = server::get_server(&settings);
    let client = RocketClient::new(rocket);

    let client_shim =
        ClientShim::new_with_client("http://localhost:8009".to_string(), None, None, client);
}