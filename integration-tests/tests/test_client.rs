use gotham_engine::common::client_shim;
use rocket::http::Header;
use rocket::{async_trait, Rocket};
use rocket::serde::{DeserializeOwned, Serialize};



pub struct RocketClient(pub rocket::local::asynchronous::Client);

impl RocketClient {
    pub async fn new<P: rocket::Phase>(rocket: Rocket<P>) -> Self {
        Self(rocket::local::asynchronous::Client::untracked(rocket).await.unwrap())
    }
}

#[async_trait]
impl client_shim::Client for RocketClient {
    async fn post<V: DeserializeOwned, T: Serialize + Send>(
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
            .await.into_string()
            .await.map(|s| serde_json::from_str(&s).ok())
            .flatten()
    }
}
