mod public_gotham;
mod server;

use config::{Case, Config};
use std::collections::HashMap;

#[rocket::launch]
fn rocket() -> _ {
    let settings = get_settings_as_map();
    server::get_server(&settings)
}

fn get_settings_as_map() -> HashMap<String, String> {
    let settings = Config::builder()
        .add_source(config::File::with_name("Settings").required(false))
        .add_source(config::Environment::default())
        .build()
        .unwrap();

    settings
        .try_deserialize::<HashMap<String, String>>()
        .unwrap()
}