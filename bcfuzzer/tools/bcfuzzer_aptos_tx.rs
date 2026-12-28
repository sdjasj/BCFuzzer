use anyhow::{anyhow, Context, Result};
use aptos_cached_packages::aptos_stdlib;
use aptos_crypto::ed25519::Ed25519PrivateKey;
use aptos_rest_client::Client as RestClient;
use aptos_sdk::{
    transaction_builder::TransactionFactory,
    types::{
        account_config::aptos_test_root_address,
        chain_id::ChainId,
        AccountKey, LocalAccount,
    },
};
use std::{fs, time::Duration};
use url::Url;

fn parse_hex_key(hex_str: &str) -> Result<Ed25519PrivateKey> {
    let s = hex_str.trim().trim_start_matches("0x");
    if s.len() % 2 != 0 {
        return Err(anyhow!("invalid hex length"));
    }
    let mut bytes = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let b = u8::from_str_radix(&s[i..i + 2], 16)
            .with_context(|| format!("invalid hex byte at {}", i))?;
        bytes.push(b);
    }
    Ed25519PrivateKey::try_from(bytes.as_slice()).map_err(|e| anyhow!("invalid ed25519 key: {}", e))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut rest_url = String::new();
    let mut root_key_file = String::new();
    let mut mode = "plain".to_string();
    let mut count: usize = 1;
    let mut wait_enc_secs: u64 = 120;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--rest-url" => {
                i += 1;
                rest_url = args.get(i).cloned().unwrap_or_default();
            }
            "--root-key-file" => {
                i += 1;
                root_key_file = args.get(i).cloned().unwrap_or_default();
            }
            "--mode" => {
                i += 1;
                mode = args.get(i).cloned().unwrap_or_else(|| "plain".to_string());
            }
            "--count" => {
                i += 1;
                count = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(1);
            }
            "--wait-encryption-secs" => {
                i += 1;
                wait_enc_secs = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(120);
            }
            _ => {}
        }
        i += 1;
    }

    if rest_url.is_empty() || root_key_file.is_empty() {
        return Err(anyhow!(
            "usage: bcfuzzer-aptos-tx --rest-url URL --root-key-file PATH [--mode plain|encrypted] [--count N] [--wait-encryption-secs S]"
        ));
    }

    let key_hex = fs::read_to_string(&root_key_file)
        .with_context(|| format!("reading {}", root_key_file))?;
    let priv_key = parse_hex_key(&key_hex)?;
    let client = RestClient::new(Url::parse(&rest_url)?);

    // Wait for REST API readiness
    let mut ledger = None;
    for _ in 0..60 {
        if let Ok(resp) = client.get_ledger_information().await {
            ledger = Some(resp.into_inner());
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let ledger = ledger.ok_or_else(|| anyhow!("REST API did not become ready: {}", rest_url))?;
    let chain_id = ChainId::new(ledger.chain_id);
    let root_addr = aptos_test_root_address();
    let seq = client
        .get_account(root_addr)
        .await
        .map(|r| r.into_inner().sequence_number)
        .unwrap_or(0);
    let root = LocalAccount::new(root_addr, AccountKey::from_private_key(priv_key), seq);

    if mode == "encrypted" {
        let mut found = false;
        for _ in 0..wait_enc_secs {
            if let Ok(resp) = client.get_ledger_information().await {
                let st = resp.into_inner();
                if st.encryption_key.is_some() {
                    println!("ENCRYPTION_KEY_READY epoch={} version={}", st.epoch, st.version);
                    found = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        if !found {
            return Err(anyhow!("timed out waiting for epoch encryption_key"));
        }
        let st = client.get_ledger_information().await?.into_inner();
        let key = st
            .encryption_key
            .as_ref()
            .ok_or_else(|| anyhow!("missing fresh encryption_key"))?;
        let mut tf = TransactionFactory::new(chain_id)
            .with_gas_unit_price(200)
            .with_max_gas_amount(10_000);
        tf.update_encryption_key_state(st.epoch, Some(key))?;
        for idx in 0..count {
            let payload = aptos_stdlib::aptos_coin_transfer(root.address(), 1);
            let builder = tf.payload(payload);
            let signed = root.sign_with_transaction_builder(builder);
            println!(
                "TX idx={} encrypted={}",
                idx,
                signed.payload().is_encrypted_variant()
            );
            let res = client.submit_and_wait(&signed).await;
            println!("SUBMIT_RESULT idx={} ok={}", idx, res.is_ok());
            if let Err(e) = res {
                return Err(anyhow!("encrypted submit failed: {}", e));
            }
        }
    } else {
        let tf = TransactionFactory::new(chain_id)
            .with_gas_unit_price(200)
            .with_max_gas_amount(10_000);
        for idx in 0..count {
            let payload = aptos_stdlib::aptos_coin_transfer(root.address(), 1);
            let builder = tf.payload(payload);
            let signed = root.sign_with_transaction_builder(builder);
            let res = client.submit_and_wait(&signed).await;
            println!("SUBMIT_RESULT idx={} ok={}", idx, res.is_ok());
            if let Err(e) = res {
                return Err(anyhow!("plain submit failed: {}", e));
            }
        }
    }
    Ok(())
}
