use std::collections::HashMap;
use std::error::Error;
use std::fs::File;
use std::path::Path;

use std::sync::Arc;
use ethers::core::k256::elliptic_curve::weierstrass::add;



use ethers::prelude::transaction::eip2718::TypedTransaction;
use ethers::prelude::transaction::eip712::Eip712;
use ethers::prelude::*;
use ethers::signers::Signer;
use ethers::utils::{format_units, keccak256, parse_units};
use gotham_engine::client::keygen::get_master_key;
use gotham_engine::client::PrivateShare;
use gotham_engine::client::rotate::rotate_master_key;
use gotham_engine::client::sign::sign;
use gotham_engine::common::client_shim::{ClientShim};
use gotham_engine::common::client_shim;

use serde::{Deserialize, Serialize};
use two_party_ecdsa::{BigInt, ECPoint};
use two_party_ecdsa::party_one::Converter;

pub mod commands;

#[derive(Serialize, Deserialize)]
pub struct GothamWallet {
    /// gotham client's private share
    pub private_share: PrivateShare,

    // /// Hierarchical-Deterministic derivation path of child keys
    // pub hd_path: Vec<u32>,

    /// wallet's chain id (for EIP-155)
    pub chain_id: u64,


    // /// wallet's address
    // pub address: Address,

    pub addresses: HashMap<String, Address>,
}

impl GothamWallet {
    pub fn new_address(
        &mut self,
        hd: Vec<u32>,
    ) -> Address {
        let hd_string = get_hd_as_string(&hd);

        let derivation_path: Vec<BigInt> = hd.into_iter().map(BigInt::from).collect();
        let child_master_key = self.private_share.master_key
            .get_child(derivation_path);

        let pk = child_master_key.public.q.get_element();
        let _pk_x = child_master_key.public.q.x_coor().unwrap();
        let _pk_y = child_master_key.public.q.y_coor().unwrap();

        // Ethereum address is the last 20 bytes of the keccack256 of the uncompressed public key
        let pk = pk.serialize_uncompressed();
        debug_assert_eq!(pk[0], 0x04); // uncompressed public key has 0x04 prefix

        let hash = H256(keccak256(&pk[1..]));

        let address = Address::from_slice(&hash[12..]);

        self.addresses.insert(hd_string, address);

        address
    }


    pub async fn new_wallet<C: client_shim::Client>(
        gotham_client_shim: &ClientShim<C>,
        chain_id: u64,
    ) -> Self {
        let master_share = get_master_key(gotham_client_shim).await;

        GothamWallet {
            private_share: master_share,
            chain_id,
            addresses: HashMap::new(),
        }
    }

    pub async fn rotate<C: client_shim::Client>(
        &mut self,
        gotham_client_shim: &ClientShim<C>,
    ) -> () {
        let new_master_share = rotate_master_key(
            gotham_client_shim,
            &self.private_share.master_key,
            &self.private_share.id).await;

        self.private_share = new_master_share;

    }

    pub fn save<P: AsRef<Path>>(&self, path: &P) -> () {
        let file = File::create(path).expect("Error while creating file");
        serde_json::to_writer_pretty(&file, &self).expect("Error while serializing wallet")
    }

    pub fn load<P: AsRef<Path>>(path: &P) -> GothamWallet {
        let file = File::open(path).expect("Error while opening file");
        serde_json::from_reader(&file).expect("Error while deserializing wallet")
    }
}

pub struct GothamSigner<C: client_shim::Client> {
    /// gotham client wrapper
    pub gotham_client_shim: ClientShim<C>,

    /// gotham ethereum wallet
    pub wallet: GothamWallet,

    /// HD path
    pub hd: Vec<u32>,
}



// https://betterprogramming.pub/a-simple-guide-to-using-thiserror-crate-in-rust-eee6e442409b
#[derive(thiserror::Error, Debug)]
pub enum GothamSignerError {
    /// Error type from Eip712Error message
    #[error("error encoding eip712 struct: {0:?}")]
    Eip712Error(String),
}

impl<C: client_shim::Client> std::fmt::Debug for GothamSigner<C> {
    fn fmt(&self, _f: &mut std::fmt::Formatter) -> std::fmt::Result {
        todo!()
    }
}

impl<'w, C: client_shim::Client> GothamSigner<C> {



    pub async fn sign_hash(&self, hash: H256) -> Result<Signature, GothamSignerError> {
        let message: BigInt = BigInt::from(hash.as_ref());

        // let address = self.wallet.addresses.get(&get_hd_as_string(&self.hd)).unwrap();
        let derivation_path: Vec<BigInt> = self.hd.clone().into_iter().map(BigInt::from).collect();

        let child_master_key = self
            .wallet
            .private_share
            .master_key
            .get_child(derivation_path.clone());

        let signature = sign(
            &self.gotham_client_shim,
            message,
            &child_master_key,
            derivation_path,
            &self.wallet.private_share.id,
        )
        .await.unwrap();

        let r_bytes = BigInt::to_vec(&signature.r);
        let s_bytes = BigInt::to_vec(&signature.s);

        let signature = Signature {
            r: U256::from_big_endian(&r_bytes),
            s: U256::from_big_endian(&s_bytes),
            v: signature.recid as u64,
        };

        Ok(signature)
    }

    fn chain_id(&self) -> u64 {
        self.wallet.chain_id
    }
}

#[async_trait::async_trait]
impl<'w, C: client_shim::Client + Sync + Send> Signer for GothamSigner<C> {
    type Error = GothamSignerError;

    async fn sign_message<S: Send + Sync + AsRef<[u8]>>(
        &self,
        message: S,
    ) -> Result<Signature, Self::Error> {
        let message = message.as_ref();
        let hash: H256 = ethers::utils::hash_message(message);
        self.sign_hash(hash).await
    }

    async fn sign_transaction(&self, tx: &TypedTransaction) -> Result<Signature, Self::Error> {
        let mut tx_with_chain = tx.clone();
        if tx_with_chain.chain_id().is_none() {
            // in the case we don't have a chain_id, let's use the signer chain id instead
            tx_with_chain.set_chain_id(self.wallet.chain_id);
        }

        // rlp (for sighash) must have the same chain id as v in the signature
        let chain_id = tx_with_chain
            .chain_id()
            .map(|id| id.as_u64())
            .unwrap_or(self.wallet.chain_id);
        let mut tx_with_chain = tx_with_chain.clone();
        tx_with_chain.set_chain_id(chain_id);

        let sighash = tx_with_chain.sighash();

        let mut signature = self.sign_hash(sighash).await?;

        // Modify the v value of a signature to conform to eip155
        // signature.v = to_eip155_v(signature.v as u8, chain_id);
        signature.v = (chain_id * 2 + 35) + signature.v;

        Ok(signature)
    }

    async fn sign_typed_data<T: Eip712 + Send + Sync>(
        &self,
        payload: &T,
    ) -> Result<Signature, Self::Error> {
        let encoded = payload
            .encode_eip712()
            .map_err(|e| Self::Error::Eip712Error(e.to_string()))?;
        self.sign_hash(H256::from(encoded)).await
    }

    fn address(&self) -> Address {
        let hd_str = get_hd_as_string(&self.hd);
        self.wallet.addresses.get(&hd_str)
            .expect(&format!("First create an address for HD path '{}'", hd_str))
            .clone()
    }

    fn chain_id(&self) -> u64 {
        self.wallet.chain_id
    }

    fn with_chain_id<T: Into<u64>>(mut self, chain_id: T) -> Self {
        self.wallet.chain_id = chain_id.into();
        self
    }
}

abigen!(
    ERC20Contract,
    r#"[
        function name() public view returns (string)
        function symbol() public view returns (string)
        function decimals() public view returns (uint8)
        function totalSupply() public view returns (uint256)
        function balanceOf(address _owner) public view returns (uint256 balance)
        function transfer(address _to, uint256 _value) public returns (bool success)
        function transferFrom(address _from, address _to, uint256 _value) public returns (bool success)
        function approve(address _spender, uint256 _value) public returns (bool success)
        function allowance(address _owner, address _spender) public view returns (uint256 remaining)
        event Transfer(address indexed _from, address indexed _to, uint256 _value)
        event Approval(address indexed _owner, address indexed _spender, uint256 _value)
    ]"#,
);

pub struct TransferDetails {
    pub contract_address: String,
    pub to_address: String,
    pub amount: f64,
    pub gas_limit: Option<u128>,
    pub gas_price: Option<f64>,
    pub nonce: Option<u128>,
}

pub async fn transfer_erc20<S: Signer + 'static>(
    rpc_url: String,
    chain_id: u64,
    signer: S,
    details: TransferDetails,
) -> Result<(), Box<dyn Error>> {
    let provider =
        Arc::new(Provider::<Http>::try_from(rpc_url)?.with_signer(signer.with_chain_id(chain_id)));

    let contract = ERC20Contract::new(
        details.contract_address.parse::<Address>()?,
        Arc::clone(&provider),
    );

    let decimals = contract.decimals().call().await?;

    let float_amount = details.amount * (10.0_f64).powi(decimals.into());
    let decimal_amount = U256::from(float_amount.floor() as u128);

    let mut contract_call =
        contract.transfer(details.to_address.parse::<Address>()?, decimal_amount);

    if let Some(gas_limit) = details.gas_limit {
        contract_call.tx.set_gas(U256::from(gas_limit));
    }

    if let Some(gas_price) = details.gas_price {
        let gas_price: U256 = parse_units(gas_price, "gwei").unwrap().into();
        contract_call.tx.set_gas_price(gas_price);
    }

    if let Some(nonce) = details.nonce {
        contract_call.tx.set_nonce(U256::from(nonce));
    }

    let receipt = contract_call.send().await?.await?.unwrap();
    println!("Transaction Hash: {:?}", receipt.transaction_hash);
    Ok(())
}

#[derive(Debug)]
pub struct TransactionDetails {
    pub to_address: String,
    pub amount: f64,
    pub gas_limit: Option<u128>,
    pub gas_price: Option<f64>,
    pub nonce: Option<u128>,
}

pub async fn send_transaction<S: Signer + 'static>(
    rpc_url: String,
    chain_id: u64,
    signer: S,
    details: TransactionDetails,
) -> Result<(), Box<dyn Error>> {
    println!("{:?}", details);

    let provider = Provider::<Http>::try_from(rpc_url)?.with_signer(signer.with_chain_id(chain_id));
    let amount: U256 = parse_units(details.amount, "ether").unwrap().into();

    let mut tx: TypedTransaction = TransactionRequest::new()
        .from(provider.address())
        .chain_id(chain_id)
        .to(details.to_address.parse::<Address>()?)
        .value(amount)
        .into();

    if let Some(gas_limit) = details.gas_limit {
        tx.set_gas(U256::from(gas_limit));
    }

    if let Some(gas_price) = details.gas_price {
        let gas_price: U256 = parse_units(gas_price, "gwei").unwrap().into();
        tx.set_gas_price(gas_price);
    }

    if let Some(nonce) = details.nonce {
        tx.set_nonce(U256::from(nonce));
    }

    let receipt = provider.send_transaction(tx, None).await?.await?.unwrap();
    println!("Transaction Hash: {:?}", receipt.transaction_hash);

    Ok(())
}

pub async fn get_balance(
    rpc_url: String,
    addresses: Vec<Address>,
    contracts: Option<Vec<String>>,
) -> Result<(), Box<dyn Error>> {
    let provider = Arc::new(Provider::<Http>::try_from(rpc_url)?);

    for address in addresses {
        println!("Address: {:?}", address);

        let balance = provider.get_balance(address, None).await?;
        println!("[Native Token] = {}", format_units(balance, "ether")?);

        if let Some(contract_addresses) = contracts.clone() {
            for contract_address in contract_addresses.iter() {
                let contract =
                    ERC20Contract::new(contract_address.parse::<Address>()?, Arc::clone(&provider));

                let name = contract.name().call().await?;

                let balance = contract.balance_of(address).call().await?;
                println!("[{}] = {}", name, format_units(balance, "ether")?);
            }
        }

        println!();
    }


    Ok(())
}

pub fn create_new_address(file_path: String, hd_path: Vec<u32>) {
    let mut wallet = GothamWallet::load(&file_path);
    let address = wallet.new_address(hd_path);
    wallet.save(&file_path);
    println!("Address created: {:?}", address);
}
pub async fn create_new_wallet(file_path: String, server_url: String, chain_id: u64) {
    let client = ClientShim::new(server_url.clone(), None, Some("x-customer-id".to_string()));
    let wallet = GothamWallet::new_wallet(&client, chain_id).await;
    wallet.save(&file_path);
    println!("New wallet created in: {}", file_path);

}

pub async fn rotate_wallet_key(file_path: String, server_url: String) {
    let client = ClientShim::new(server_url.clone(), None, Some("x-customer-id".to_string()));
    let mut wallet = GothamWallet::load(&file_path);
    wallet.rotate(&client).await;
    wallet.save(&file_path);
}

pub fn get_hd_as_string(hd: &Vec<u32>) -> String {
    hd.iter()
        .map(|&num| num.to_string())
        .collect::<Vec<String>>()
        .join(" ")
}