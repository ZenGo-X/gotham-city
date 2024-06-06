use gotham_engine::common::client_shim;
use rocket::http::Header;
use rocket::Rocket;
use rocket::serde::{DeserializeOwned, Serialize};



pub struct RocketClient(pub rocket::local::blocking::Client);

impl RocketClient {
    pub fn new<P: rocket::Phase>(rocket: Rocket<P>) -> Self {
        Self(rocket::local::blocking::Client::untracked(rocket).unwrap())
    }
}

impl client_shim::Client for RocketClient {
    fn post<V: DeserializeOwned, T: Serialize>(
        &self,
        _: &str,
        uri: &str,
        _: Option<String>,
        _: Option<String>,
        body: T,
    ) -> Option<V> {
        let x_customer_header = Header::new("x-customer-id", "x-customer-id");
        self.0
            .post(["/", uri].concat())
            .header(x_customer_header.clone())
            .json(&body)
            .dispatch()
            .into_string()
            .map(|s| serde_json::from_str(&s).ok())
            .flatten()
    }
}
