use clap::{Parser, Subcommand};
use serde::Deserialize;
use std::process::Command;
use secp256k1::{Secp256k1, SecretKey, PublicKey, Message};
use sha2::{Sha256, Digest};
use bitcoin::bip32::{Xpriv, DerivationPath};
use bitcoin::Network;

#[derive(Parser)]
#[command(name = "lnurl-client")]
#[command(about = "LNURL client for channel requests, withdrawals, and authentication")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
#[command(rename_all = "snake_case")]
enum Commands {
    // Request a channel from an LNURL server
    ChannelRequest {
        server: String,
        #[arg(long, default_value = "lightning-cli")]
        cli_path: String,
        #[arg(long)]
        network: Option<String>,
    },

    // Request a withdrawal from an LNURL server
    WithdrawRequest {
        server: String,
        amount_msat: u64,
        #[arg(long, default_value = "LNURL withdrawal")]
        description: String,
        #[arg(long, default_value = "lightning-cli")]
        cli_path: String,
        #[arg(long)]
        network: Option<String>,
    },

    // Authenticate with an LNURL server (LUD-04)
    Auth {
        // Server URL (like http://localhost:3000)
        server: String,
        // Seed phrase (BIP39 mnemonic) for key derivation
        #[arg(long, env = "LNURL_SEED")]
        seed: String,
        // Action type: register, login, link, or auth
        #[arg(long, default_value = "login")]
        action: String,
    },

    // Get LNURL-auth challenge without signing (for testing)
    AuthChallenge {
        server: String,
        #[arg(long, default_value = "login")]
        action: String,
    },

    // Authenticate with teacher's server using CLN signmessage
    TeacherAuth {
        server: String,
        #[arg(long, default_value = "lightning-cli")]
        cli_path: String,
        #[arg(long)]
        network: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
struct ChannelRequestResponse {
    uri: String,
    callback: String,
    k1: String,
    tag: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WithdrawRequestResponse {
    callback: String,
    k1: String,
    tag: String,
    default_description: String,
    min_withdrawable: u64,
    max_withdrawable: u64,
}

#[derive(Debug, Deserialize)]
struct ChannelOpenResponse {
    status: String,
    reason: Option<String>,
    txid: Option<String>,
    channel_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WithdrawResponse {
    status: String,
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LnurlAuthResponse {
    tag: String,
    k1: String,
    callback: String,
    action: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuthVerifyResponse {
    status: String,
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GetInfoResponse {
    id: String,
}

#[derive(Debug, Deserialize)]
struct TeacherAuthChallengeResponse {
    k1: String,
}

#[derive(Debug, Deserialize)]
struct SignMessageResponse {
    zbase: String,
}

#[derive(Debug, Deserialize)]
struct TeacherAuthResponseResult {
    status: String,
    #[serde(default)]
    reason: Option<String>,
}

fn build_cli_cmd(cli_path: &str, network: &Option<String>) -> Command {
    let mut cmd = Command::new(cli_path);
    if let Some(net) = network {
        cmd.arg(format!("--network={}", net));
    }
    cmd
}

fn get_local_node_id(cli_path: &str, network: &Option<String>) -> Result<String, Box<dyn std::error::Error>> {
    let output = build_cli_cmd(cli_path, network)
        .arg("getinfo")
        .output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("getinfo failed: {}", stderr).into());
    }

    let info: GetInfoResponse = serde_json::from_slice(&output.stdout)?;
    Ok(info.id)
}

fn connect_to_node(cli_path: &str, network: &Option<String>, uri: &str) -> Result<(), Box<dyn std::error::Error>> {
    println!("Connecting to {}...", uri);
    
    let output = build_cli_cmd(cli_path, network)
        .arg("connect")
        .arg(uri)
        .output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stderr.contains("already connected") {
            return Err(format!("connect failed: {}", stderr).into());
        }
        println!("Already connected to peer");
    } else {
        println!("Successfully connected");
    }
    Ok(())
}

fn create_invoice(
    cli_path: &str,
    network: &Option<String>,
    amount_msat: u64,
    description: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let label = format!("lnurl-withdraw-{}", std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis());

    let output = build_cli_cmd(cli_path, network)
        .arg("invoice")
        .arg(format!("{}msat", amount_msat))
        .arg(&label)
        .arg(description)
        .output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("invoice creation failed: {}", stderr).into());
    }

    #[derive(Deserialize)]
    struct InvoiceResponse {
        bolt11: String,
    }

    let resp: InvoiceResponse = serde_json::from_slice(&output.stdout)?;
    Ok(resp.bolt11)
}

// Derive the linkingKey for LNURL-auth according to spec
// The derivation path is: m/138'/0/<domain-specific-path>
// where domain-specific-path is derived from hashing the domain name.
fn derive_linking_key(
    seed_phrase: &str,
    domain: &str,
) -> Result<(SecretKey, PublicKey), Box<dyn std::error::Error>> {
    use bip39::Mnemonic;
    
    // Parse mnemonic and derive seed
    let mnemonic = Mnemonic::parse(seed_phrase)
        .map_err(|e| format!("Invalid mnemonic: {}", e))?;
    
    let seed = mnemonic.to_seed("");
    
    // Create master key
    let master = Xpriv::new_master(Network::Bitcoin, &seed)
        .map_err(|e| format!("Failed to create master key: {}", e))?;
    
    // Hash the domain to get derivation material
    // LUD-04 specifies using the full domain for derivation
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    let domain_hash = hasher.finalize();
    
    // Use first 16 bytes of hash for 4 path components
    // Each component is a 32-bit value (hardened)
    let path_indices: Vec<u32> = (0..4)
        .map(|i| {
            let start = i * 4;
            let bytes: [u8; 4] = domain_hash[start..start + 4].try_into().unwrap();
            u32::from_be_bytes(bytes) & 0x7FFFFFFF // Ensure < 2^31
        })
        .collect();
    
    // Build derivation path: m/138'/<domain-derived-path>
    let path_str = format!(
        "m/138'/{}'/{}'/{}'/{}'",
        path_indices[0], path_indices[1], path_indices[2], path_indices[3]
    );
    
    let path: DerivationPath = path_str.parse()
        .map_err(|e| format!("Failed to parse derivation path: {}", e))?;
    
    // Derive the key
    let secp = Secp256k1::new();
    let derived = master.derive_priv(&secp, &path)
        .map_err(|e| format!("Failed to derive key: {}", e))?;
    
    let secret_key = SecretKey::from_slice(&derived.private_key.secret_bytes())
        .map_err(|e| format!("Failed to create secret key: {}", e))?;
    
    let public_key = PublicKey::from_secret_key(&secp, &secret_key);
    
    println!("Derived linkingKey for domain '{}' using path: {}", domain, path_str);
    
    Ok((secret_key, public_key))
}

// Extract domain from URL for key derivation
fn extract_domain(url: &str) -> Result<String, Box<dyn std::error::Error>> {
    let parsed = url::Url::parse(url)
        .map_err(|e| format!("Failed to parse URL: {}", e))?;
    
    let host = parsed.host_str()
        .ok_or("URL has no host")?;
    
    // Include port if non-standard
    let port = parsed.port();
    if let Some(p) = port {
        if (parsed.scheme() == "http" && p != 80) || (parsed.scheme() == "https" && p != 443) {
            return Ok(format!("{}:{}", host, p));
        }
    }
    
    Ok(host.to_string())
}

async fn channel_request(server: &str, cli_path: &str, network: &Option<String>) -> Result<(), Box<dyn std::error::Error>> {
    let client = reqwest::Client::new();
    let server = server.trim_end_matches('/');

    println!("Requesting channel info from {}...", server);
    let url = format!("{}/request-channel", server);
    let resp: ChannelRequestResponse = client.get(&url).send().await?.json().await?;

    println!("Received channel request:");
    println!("  URI: {}", resp.uri);
    println!("  Callback: {}", resp.callback);
    println!("  k1: {}", resp.k1);

    connect_to_node(cli_path, network, &resp.uri)?;

    let local_node_id = get_local_node_id(cli_path, network)?;
    println!("Local node ID: {}", local_node_id);

    // Use original server URL with the callback path
    // (the callback in the response may point to an internal IP)
    let callback_path = url::Url::parse(&resp.callback)?;
    let path = callback_path.path();

    println!("Requesting channel open...");
    let open_url = format!(
        "{}{}?remoteid={}&k1={}",
        server, path,
        local_node_id,
        resp.k1
    );
    
    let open_resp: ChannelOpenResponse = client.get(&open_url).send().await?.json().await?;
    
    if open_resp.status == "OK" {
        println!("Channel opened successfully!");
        if let Some(txid) = open_resp.txid {
            println!("  Transaction ID: {}", txid);
        }
        if let Some(channel_id) = open_resp.channel_id {
            println!("  Channel ID: {}", channel_id);
        }
    } else {
        println!("Channel open failed: {}", open_resp.reason.unwrap_or_default());
    }

    Ok(())
}

async fn withdraw_request(
    server: &str,
    amount_msat: u64,
    description: &str,
    cli_path: &str,
    network: &Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let client = reqwest::Client::new();
    let server = server.trim_end_matches('/');

    println!("Requesting withdrawal info from {}...", server);
    let url = format!("{}/request-withdraw", server);
    let resp: WithdrawRequestResponse = client.get(&url).send().await?.json().await?;

    println!("Received withdraw request:");
    println!("  Min withdrawable: {} msat", resp.min_withdrawable);
    println!("  Max withdrawable: {} msat", resp.max_withdrawable);
    println!("  Default description: {}", resp.default_description);

    if amount_msat < resp.min_withdrawable || amount_msat > resp.max_withdrawable {
        return Err(format!(
            "Amount {} msat is outside allowed range [{}, {}]",
            amount_msat, resp.min_withdrawable, resp.max_withdrawable
        ).into());
    }

    println!("Creating invoice for {} msat...", amount_msat);
    let bolt11 = create_invoice(cli_path, network, amount_msat, description)?;
    println!("Invoice created: {}...", &bolt11[..50.min(bolt11.len())]);

    // Use original server URL with the callback path
    let callback_path = url::Url::parse(&resp.callback)?;
    let path = callback_path.path();

    println!("Submitting withdrawal request...");
    let withdraw_url = format!(
        "{}{}?k1={}&pr={}",
        server, path,
        resp.k1,
        bolt11
    );
    
    let withdraw_resp: WithdrawResponse = client.get(&withdraw_url).send().await?.json().await?;
    
    if withdraw_resp.status == "OK" {
        println!("Withdrawal successful! Payment received.");
    } else {
        println!("Withdrawal failed: {}", withdraw_resp.reason.unwrap_or_default());
    }

    Ok(())
}

async fn auth_challenge(server: &str, action: &str) -> Result<(), Box<dyn std::error::Error>> {
    let client = reqwest::Client::new();
    
    println!("Requesting auth challenge from {}...", server);
    let url = format!("{}/lnurl-auth?action={}", server.trim_end_matches('/'), action);
    let resp: LnurlAuthResponse = client.get(&url).send().await?.json().await?;
    
    println!("Received LNURL-auth challenge:");
    println!("  Tag: {}", resp.tag);
    println!("  k1: {}", resp.k1);
    println!("  Callback: {}", resp.callback);
    if let Some(action) = resp.action {
        println!("  Action: {}", action);
    }
    
    Ok(())
}

async fn auth(server: &str, seed: &str, action: &str) -> Result<(), Box<dyn std::error::Error>> {
    let client = reqwest::Client::new();
    let secp = Secp256k1::new();
    
    // Step 1: Get the auth challenge
    println!("Step 1: Requesting auth challenge from {}...", server);
    let url = format!("{}/lnurl-auth?action={}", server.trim_end_matches('/'), action);
    let resp: LnurlAuthResponse = client.get(&url).send().await?.json().await?;
    
    println!("Received LNURL-auth challenge:");
    println!("  k1: {}", resp.k1);
    println!("  Callback: {}", resp.callback);
    if let Some(ref action) = resp.action {
        println!("  Action: {}", action);
    }
    
    // Step 2: Derive the linking key based on the callback domain
    let domain = extract_domain(&resp.callback)?;
    println!("\nStep 2: Deriving linkingKey for domain '{}'...", domain);
    
    let (secret_key, public_key) = derive_linking_key(seed, &domain)?;
    let pubkey_hex = hex::encode(public_key.serialize());
    println!("  linkingKey (pubkey): {}", pubkey_hex);
    
    // Step 3: Sign the k1 challenge
    println!("\nStep 3: Signing k1 challenge...");
    let k1_bytes = hex::decode(&resp.k1)?;
    if k1_bytes.len() != 32 {
        return Err(format!("Invalid k1 length: expected 32 bytes, got {}", k1_bytes.len()).into());
    }
    
    let message = Message::from_digest_slice(&k1_bytes)
        .map_err(|e| format!("Failed to create message: {}", e))?;
    
    let signature = secp.sign_ecdsa(&message, &secret_key);
    let sig_der = signature.serialize_der();
    let sig_hex = hex::encode(&sig_der);
    println!("  Signature (DER): {}...", &sig_hex[..40.min(sig_hex.len())]);
    
    // Step 4: Send the verification request
    println!("\nStep 4: Verifying signature with server...");
    
    // Parse callback URL and add parameters
    let mut callback = url::Url::parse(&resp.callback)?;
    callback.query_pairs_mut()
        .append_pair("k1", &resp.k1)
        .append_pair("sig", &sig_hex)
        .append_pair("key", &pubkey_hex);
    
    let verify_url = callback.to_string();
    println!("  Request URL: {}", verify_url);
    
    let verify_resp: AuthVerifyResponse = client.get(&verify_url).send().await?.json().await?;
    
    if verify_resp.status == "OK" {
        println!("\n✓ Authentication successful!");
        println!("  You are now logged in with linkingKey: {}", pubkey_hex);
    } else {
        println!("\n✗ Authentication failed: {}", verify_resp.reason.unwrap_or_default());
    }
    
    Ok(())
}

fn sign_message(cli_path: &str, network: &Option<String>, message: &str) -> Result<String, Box<dyn std::error::Error>> {
    let output = build_cli_cmd(cli_path, network)
        .arg("signmessage")
        .arg(message)
        .output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("signmessage failed: {}", stderr).into());
    }

    let resp: SignMessageResponse = serde_json::from_slice(&output.stdout)?;
    Ok(resp.zbase)
}

async fn teacher_auth(server: &str, cli_path: &str, network: &Option<String>) -> Result<(), Box<dyn std::error::Error>> {
    let client = reqwest::Client::new();
    let server = server.trim_end_matches('/');

    // Step 1: Get k1 from /auth-challenge
    println!("Step 1: Requesting auth challenge from {}...", server);
    let url = format!("{}/auth-challenge", server);
    let resp: TeacherAuthChallengeResponse = client.get(&url).send().await?.json().await?;
    println!("  k1: {}", resp.k1);

    // Step 2: Get our node pubkey
    println!("\nStep 2: Getting node pubkey...");
    let pubkey = get_local_node_id(cli_path, network)?;
    println!("  pubkey: {}", pubkey);

    // Step 3: Sign k1 with our node key using lightning-cli signmessage
    println!("\nStep 3: Signing k1 with node key (signmessage)...");
    let zbase = sign_message(cli_path, network, &resp.k1)?;
    println!("  zbase signature: {}", zbase);

    // Step 4: Call /auth-response with k1, signature (zbase), pubkey
    println!("\nStep 4: Sending auth response...");
    let auth_url = format!(
        "{}/auth-response?k1={}&signature={}&pubkey={}",
        server, resp.k1, zbase, pubkey
    );
    println!("  URL: {}", auth_url);

    let auth_resp: TeacherAuthResponseResult = client.get(&auth_url).send().await?.json().await?;

    if auth_resp.status == "OK" {
        println!("\nAuthentication successful!");
    } else {
        println!("\nAuthentication failed: {}", auth_resp.reason.unwrap_or_default());
    }

    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::ChannelRequest { server, cli_path, network } => {
            channel_request(&server, &cli_path, &network).await
        }
        Commands::WithdrawRequest { server, amount_msat, description, cli_path, network } => {
            withdraw_request(&server, amount_msat, &description, &cli_path, &network).await
        }
        Commands::Auth { server, seed, action } => {
            auth(&server, &seed, &action).await
        }
        Commands::AuthChallenge { server, action } => {
            auth_challenge(&server, &action).await
        }
        Commands::TeacherAuth { server, cli_path, network } => {
            teacher_auth(&server, &cli_path, &network).await
        }
    };

    if let Err(e) = result {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}