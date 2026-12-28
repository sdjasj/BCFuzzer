use anyhow::Result;
use aptos_crypto::ed25519::Ed25519PrivateKey;
use aptos_crypto::ValidCryptoMaterialStringExt;
use aptos_sdk::rest_client::Client;
use aptos_sdk::transaction_builder::TransactionFactory;
use aptos_sdk::types::account_config::aptos_test_root_address;
use aptos_sdk::types::{AccountKey, LocalAccount};
use aptos_types::chain_id::ChainId;
use futures::StreamExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let rest_url = args.get(1).cloned().unwrap_or_else(|| "http://127.0.0.1:8080".into());
    let key_path = args.get(2).cloned().unwrap_or_else(|| "root_key".into());
    let count: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1000);
    let chain_id: u8 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(4);

    let key_hex = std::fs::read_to_string(&key_path)?;
    let key = Ed25519PrivateKey::from_encoded_string(key_hex.trim())?;
    let client = Arc::new(Client::new(url::Url::parse(&rest_url)?));
    let acct_addr = aptos_test_root_address();
    let seq = client.get_account(acct_addr).await?.inner().sequence_number;
    let acct = Arc::new(LocalAccount::new(
        acct_addr,
        AccountKey::from_private_key(key),
        seq,
    ));
    let factory = TransactionFactory::new(ChainId::new(chain_id));
    let start = Instant::now();
    let next = Arc::new(AtomicU64::new(seq));
    let ok = Arc::new(AtomicU64::new(0));
    let err = Arc::new(AtomicU64::new(0));
    let results: Vec<Result<(), String>> = futures::stream::iter(0..count)
        .map(|_| {
            let acct = acct.clone();
            let client = client.clone();
            let factory = factory.clone();
            let next = next.clone();
            let ok = ok.clone();
            let err = err.clone();
            async move {
                let _ = next.fetch_add(1, Ordering::SeqCst);
                let signed =
                    acct.sign_with_transaction_builder(factory.transfer(acct_addr, 1));
                match client.submit(&signed).await {
                    Ok(_) => { ok.fetch_add(1, Ordering::SeqCst); Ok(()) },
                    Err(e) => { err.fetch_add(1, Ordering::SeqCst); Err(e.to_string()) },
                }
            }
        })
        .buffer_unordered(16)
        .collect()
        .await;
    let first = results.iter().find_map(|r| r.as_ref().err());
    println!(
        "LOADED count={} ok={} err={} elapsed_ms={} first_error={:?}",
        count,
        ok.load(Ordering::SeqCst),
        err.load(Ordering::SeqCst),
        start.elapsed().as_millis(),
        first
    );
    Ok(())
}
