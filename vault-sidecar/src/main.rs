use anyhow::{anyhow, Context, Result};
use hmac::{Hmac, Mac};
use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey};
use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs_rust_crypto::HpkeRustCrypto;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};

type HmacSha256 = Hmac<Sha256>;

const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

#[derive(Debug, Serialize)]
struct SpikeReport {
    ciphersuite: &'static str,
    steps: Vec<&'static str>,
    alice_group_id_len: usize,
    bob_membership_confirmed: bool,
}

fn generate_credential_with_key(
    identity: Vec<u8>,
    provider: &impl OpenMlsProvider,
) -> Result<(CredentialWithKey, SignatureKeyPair)> {
    let credential = BasicCredential::new(identity);
    let signature_keys = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())?;
    signature_keys
        .store(provider.storage())
        .map_err(|e| anyhow!("store signature keys: {e:?}"))?;
    Ok((
        CredentialWithKey {
            credential: credential.into(),
            signature_key: signature_keys.public().into(),
        },
        signature_keys,
    ))
}

fn generate_key_package(
    provider: &impl OpenMlsProvider,
    signer: &SignatureKeyPair,
    credential_with_key: CredentialWithKey,
) -> Result<KeyPackageBundle> {
    Ok(KeyPackage::builder().build(CIPHERSUITE, provider, signer, credential_with_key)?)
}

fn run_spike() -> Result<()> {
    let alice_provider = OpenMlsRustCrypto::default();
    let bob_provider = OpenMlsRustCrypto::default();
    let (alice_credential, alice_signer) =
        generate_credential_with_key(b"Alice".to_vec(), &alice_provider)?;
    let (bob_credential, bob_signer) =
        generate_credential_with_key(b"Bob".to_vec(), &bob_provider)?;
    let bob_key_package = generate_key_package(&bob_provider, &bob_signer, bob_credential.clone())?;
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .build();
    let mut alice_group = MlsGroup::new(&alice_provider, &alice_signer, &config, alice_credential)?;
    let (_commit, welcome, _group_info) = alice_group.add_members(
        &alice_provider,
        &alice_signer,
        core::slice::from_ref(bob_key_package.key_package()),
    )?;
    alice_group.merge_pending_commit(&alice_provider)?;
    let welcome_body = match MlsMessageIn::from(welcome).extract() {
        MlsMessageBodyIn::Welcome(welcome) => welcome,
        _ => anyhow::bail!("expected welcome message"),
    };
    let bob_group = StagedWelcome::new_from_welcome(
        &bob_provider,
        config.join_config(),
        welcome_body,
        None,
    )?
    .into_group(&bob_provider)?;
    let report = SpikeReport {
        ciphersuite: "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519",
        steps: vec![
            "generate_credentials",
            "build_key_package",
            "create_group",
            "add_member",
            "merge_pending_commit",
            "join_from_welcome",
        ],
        alice_group_id_len: alice_group.group_id().as_slice().len(),
        bob_membership_confirmed: bob_group.members().count() == 2,
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

#[derive(Deserialize)]
struct WireIn {
    id: String,
    op: String,
    nonce: String,
    ts: String,
    payload: String,
    mac: String,
}

struct IdentityState {
    hpke_sk: Option<HpkePrivateKey>,
    hpke_pk: Option<Vec<u8>>,
    provider: OpenMlsRustCrypto,
    credential: Option<CredentialWithKey>,
    signer: Option<SignatureKeyPair>,
    groups: HashMap<String, MlsGroup>,
}

struct Sidecar {
    token: String,
    seen_nonces: HashSet<String>,
    identities: HashMap<String, IdentityState>,
    state_dir: PathBuf,
}

fn chmod600(path: &PathBuf) -> Result<()> {
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(path, perms)?;
    Ok(())
}

fn hex_decode(text: &str) -> Result<Vec<u8>> {
    fn nibble(c: u8) -> Result<u8> {
        Ok(match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => anyhow::bail!("invalid hex"),
        })
    }
    if text.len() % 2 != 0 {
        anyhow::bail!("odd hex length");
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        out.push((nibble(bytes[i])? << 4) | nibble(bytes[i + 1])?);
        i += 2;
    }
    Ok(out)
}

fn hex_encode(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn b64e(data: &[u8]) -> String {
    use std::io::Write;
    let mut buf = Vec::new();
    {
        let mut enc = base64_encode_writer(&mut buf);
        let _ = enc.write_all(data);
    }
    String::from_utf8(buf).unwrap()
}

fn base64_encode_writer(buf: &mut Vec<u8>) -> impl Write + '_ {
    struct B64<'a>(&'a mut Vec<u8>);
    impl Write for B64<'_> {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            const T: &[u8] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut tmp = Vec::with_capacity(((data.len() + 2) / 3) * 4);
            for chunk in data.chunks(3) {
                let a = chunk[0] as u32;
                let b = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
                let c = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
                let n = (a << 16) | (b << 8) | c;
                tmp.push(T[((n >> 18) & 63) as usize]);
                tmp.push(T[((n >> 12) & 63) as usize]);
                tmp.push(if chunk.len() > 1 {
                    T[((n >> 6) & 63) as usize]
                } else {
                    b'='
                });
                tmp.push(if chunk.len() > 2 {
                    T[(n & 63) as usize]
                } else {
                    b'='
                });
            }
            self.0.extend_from_slice(&tmp);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    B64(buf)
}

fn b64d(text: &str) -> Result<Vec<u8>> {
    fn val(c: u8) -> Result<u8> {
        Ok(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => anyhow::bail!("invalid base64"),
        })
    }
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            break;
        }
        let a = val(bytes[i])?;
        let b = val(bytes[i + 1])?;
        out.push((a << 2) | (b >> 4));
        if i + 2 < bytes.len() && bytes[i + 2] != b'=' {
            let c = val(bytes[i + 2])?;
            out.push((b << 4) | (c >> 2));
            if i + 3 < bytes.len() && bytes[i + 3] != b'=' {
                let d = val(bytes[i + 3])?;
                out.push((c << 6) | d);
            }
        }
        i += 4;
    }
    Ok(out)
}

fn hpke() -> Hpke<HpkeRustCrypto> {
    Hpke::<HpkeRustCrypto>::new(
        hpke_rs::Mode::Base,
        KemAlgorithm::DhKem25519,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::ChaCha20Poly1305,
    )
}

impl Sidecar {
    fn new(token: String, state_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&state_dir)?;
        let mut s = Self {
            token,
            seen_nonces: HashSet::new(),
            identities: HashMap::new(),
            state_dir,
        };
        s.load_hpke_keys()?;
        s.load_mls_state()?;
        Ok(s)
    }

    fn identity(&mut self, identity_id: &str) -> &mut IdentityState {
        self.identities
            .entry(identity_id.to_string())
            .or_insert_with(|| IdentityState {
                hpke_sk: None,
                hpke_pk: None,
                provider: OpenMlsRustCrypto::default(),
                credential: None,
                signer: None,
                groups: HashMap::new(),
            })
    }

    fn hpke_path(&self, identity_id: &str) -> PathBuf {
        self.state_dir.join(format!("{identity_id}.hpke.json"))
    }

    fn load_hpke_keys(&mut self) -> Result<()> {
        if !self.state_dir.exists() {
            return Ok(());
        }
        for entry in fs::read_dir(&self.state_dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(identity_id) = name.strip_suffix(".hpke.json") {
                let raw = fs::read_to_string(entry.path())?;
                let v: Value = serde_json::from_str(&raw)?;
                let sk = b64d(v["sk"].as_str().unwrap_or(""))?;
                let pk = b64d(v["pk"].as_str().unwrap_or(""))?;
                let ident = self.identity(identity_id);
                ident.hpke_sk = Some(HpkePrivateKey::from(sk));
                ident.hpke_pk = Some(pk);
            }
        }
        Ok(())
    }

    fn persist_hpke(&self, identity_id: &str, sk: &[u8], pk: &[u8]) -> Result<()> {
        let path = self.hpke_path(identity_id);
        let body = json!({"sk": b64e(sk), "pk": b64e(pk)});
        fs::write(&path, serde_json::to_vec(&body)?)?;
        chmod600(&path)?;
        Ok(())
    }

    fn mls_path(&self, identity_id: &str) -> PathBuf {
        self.state_dir.join(format!("{identity_id}.mls.json"))
    }

    fn persist_mls(&self, identity_id: &str) -> Result<()> {
        let ident = self
            .identities
            .get(identity_id)
            .ok_or_else(|| anyhow!("identity not loaded"))?;
        let mut storage = serde_json::Map::new();
        {
            let map = ident
                .provider
                .storage()
                .values
                .read()
                .map_err(|e| anyhow!("storage lock: {e}"))?;
            for (k, v) in map.iter() {
                storage.insert(b64e(k), json!(b64e(v)));
            }
        }
        let body = json!({
            "storage": storage,
            "signer": ident.signer.as_ref().map(serde_json::to_value).transpose()?,
            "credential": ident.credential.as_ref().map(serde_json::to_value).transpose()?,
            "group_ids": ident.groups.keys().cloned().collect::<Vec<_>>(),
        });
        let path = self.mls_path(identity_id);
        fs::write(&path, serde_json::to_vec(&body)?)?;
        chmod600(&path)
    }

    fn load_mls_state(&mut self) -> Result<()> {
        if !self.state_dir.exists() {
            return Ok(());
        }
        let files: Vec<_> = fs::read_dir(&self.state_dir)?
            .filter_map(|e| e.ok())
            .collect();
        for entry in files {
            let name = entry.file_name().to_string_lossy().to_string();
            let Some(identity_id) = name.strip_suffix(".mls.json") else {
                continue;
            };
            let identity_id = identity_id.to_string();
            let v: Value = serde_json::from_str(&fs::read_to_string(entry.path())?)?;
            self.identity(&identity_id);
            let ident = self.identities.get_mut(&identity_id).unwrap();
            if let Some(obj) = v.get("storage").and_then(|x| x.as_object()) {
                let mut map = ident
                    .provider
                    .storage()
                    .values
                    .write()
                    .map_err(|e| anyhow!("storage lock: {e}"))?;
                for (k, val) in obj {
                    map.insert(b64d(k)?, b64d(val.as_str().unwrap_or(""))?);
                }
            }
            if let Some(signer_v) = v.get("signer").filter(|x| !x.is_null()) {
                let signer: SignatureKeyPair = serde_json::from_value(signer_v.clone())?;
                signer
                    .store(ident.provider.storage())
                    .map_err(|e| anyhow!("restore signer: {e:?}"))?;
                ident.signer = Some(signer);
            }
            if let Some(cred_v) = v.get("credential").filter(|x| !x.is_null()) {
                ident.credential = Some(serde_json::from_value(cred_v.clone())?);
            }
            let group_ids: Vec<String> = v
                .get("group_ids")
                .and_then(|x| x.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            for gid in group_ids {
                let bytes = hex_decode(&gid)?;
                let group_id = GroupId::from_slice(&bytes);
                match MlsGroup::load(ident.provider.storage(), &group_id) {
                    Ok(Some(group)) => {
                        ident.groups.insert(gid, group);
                    }
                    Ok(None) => {}
                    Err(e) => anyhow::bail!("mls load: {e:?}"),
                }
            }
        }
        Ok(())
    }

    fn backup_export(&self, dest: &str) -> Result<Value> {
        let dest = PathBuf::from(dest);
        fs::create_dir_all(&dest)?;
        let mut files = vec![];
        for entry in fs::read_dir(&self.state_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if name_s.ends_with(".hpke.json") || name_s.ends_with(".mls.json") {
                let target = dest.join(&name);
                fs::copy(entry.path(), &target)?;
                chmod600(&target)?;
                files.push(name_s.to_string());
            }
        }
        Ok(json!({"ok": true, "files": files, "note": "endpoint-local backup; not sent to control plane"}))
    }

    fn backup_import(&mut self, src: &str) -> Result<Value> {
        let src = PathBuf::from(src);
        let mut files = vec![];
        for entry in fs::read_dir(&src)? {
            let entry = entry?;
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if name_s.ends_with(".hpke.json") || name_s.ends_with(".mls.json") {
                let target = self.state_dir.join(&name);
                fs::copy(entry.path(), &target)?;
                chmod600(&target)?;
                files.push(name_s.to_string());
            }
        }
        self.identities.clear();
        self.load_hpke_keys()?;
        self.load_mls_state()?;
        Ok(json!({"ok": true, "files": files}))
    }

    fn verify(&mut self, msg: &WireIn) -> Result<()> {
        if self.seen_nonces.contains(&msg.nonce) {
            anyhow::bail!("replay_rejected");
        }
        let ts: i64 = msg.ts.parse().map_err(|_| anyhow!("stale_or_invalid_ts"))?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
        if (now - ts).abs() > 120 {
            anyhow::bail!("stale_ts");
        }
        let mut mac = HmacSha256::new_from_slice(self.token.as_bytes())?;
        mac.update(msg.id.as_bytes());
        mac.update(b"\n");
        mac.update(msg.op.as_bytes());
        mac.update(b"\n");
        mac.update(msg.nonce.as_bytes());
        mac.update(b"\n");
        mac.update(msg.ts.as_bytes());
        mac.update(b"\n");
        mac.update(msg.payload.as_bytes());
        let expected = hex_encode(&mac.finalize().into_bytes());
        if expected != msg.mac {
            anyhow::bail!("mac_rejected");
        }
        self.seen_nonces.insert(msg.nonce.clone());
        Ok(())
    }

    fn handle(&mut self, msg: &WireIn) -> Result<Value> {
        self.verify(msg)?;
        if matches!(
            msg.op.as_str(),
            "vault.server_decrypt" | "control_plane.decrypt_user_message" | "server.open"
        ) {
            anyhow::bail!("server_decrypt_forbidden");
        }
        let payload: Value = serde_json::from_str(&msg.payload).unwrap_or(json!({}));
        match msg.op.as_str() {
            "ping" => Ok(json!({"ok": true, "role": "endpoint-crypto-sidecar"})),
            "hpke.generate" => self.hpke_generate(payload),
            "hpke.seal" => self.hpke_seal(payload),
            "hpke.open" => self.hpke_open(payload),
            "mls.create" => self.mls_create(payload),
            "mls.key_package" => self.mls_key_package(payload),
            "mls.add" => self.mls_add(payload),
            "mls.join" => self.mls_join(payload),
            "mls.encrypt" => self.mls_encrypt(payload),
            "mls.decrypt" => self.mls_decrypt(payload),
            "mls.remove" => self.mls_remove(payload),
            "backup.export" => {
                let dest = payload["dest_dir"].as_str().context("dest_dir")?;
                self.backup_export(dest)
            }
            "backup.import" => {
                let src = payload["src_dir"].as_str().context("src_dir")?;
                self.backup_import(src)
            }
            other => anyhow::bail!("unknown_op:{other}"),
        }
    }

    fn hpke_generate(&mut self, payload: Value) -> Result<Value> {
        let identity_id = payload["identity_id"].as_str().context("identity_id")?;
        let mut hpke = hpke();
        let (sk, pk) = hpke.generate_key_pair()?.into_keys();
        self.persist_hpke(identity_id, sk.as_slice(), pk.as_slice())?;
        let ident = self.identity(identity_id);
        ident.hpke_sk = Some(sk);
        ident.hpke_pk = Some(pk.as_slice().to_vec());
        Ok(json!({"ok": true, "public_key": b64e(pk.as_slice()), "algorithm": "X25519"}))
    }

    fn hpke_seal(&mut self, payload: Value) -> Result<Value> {
        let recipient_pk = b64d(payload["recipient_public_key"].as_str().context("pk")?)?;
        let aad = b64d(payload["aad"].as_str().unwrap_or(""))?;
        let plaintext = b64d(payload["plaintext"].as_str().context("plaintext")?)?;
        let info = b"vf-vault/0.1";
        let mut hpke = hpke();
        let pk = HpkePublicKey::new(recipient_pk);
        let (enc, ct) = hpke
            .seal(&pk, info, &aad, &plaintext, None, None, None)
            .map_err(|e| anyhow!("hpke seal: {e:?}"))?;
        Ok(json!({
            "ok": true,
            "encapsulated_key": b64e(&enc),
            "ciphertext": b64e(&ct),
            "nonce": hex_encode(&SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos().to_le_bytes()),
        }))
    }

    fn hpke_open(&mut self, payload: Value) -> Result<Value> {
        let identity_id = payload["identity_id"].as_str().context("identity_id")?;
        let enc = b64d(payload["encapsulated_key"].as_str().context("enc")?)?;
        let aad = b64d(payload["aad"].as_str().unwrap_or(""))?;
        let ct = b64d(payload["ciphertext"].as_str().context("ct")?)?;
        let sk = self
            .identity(identity_id)
            .hpke_sk
            .as_ref()
            .ok_or_else(|| anyhow!("no hpke private key for identity"))?;
        let hpke = hpke();
        let pt = hpke
            .open(&enc, sk, b"vf-vault/0.1", &aad, &ct, None, None, None)
            .map_err(|e| anyhow!("hpke open failed: {e:?}"))?;
        Ok(json!({"ok": true, "plaintext": b64e(&pt)}))
    }

    fn ensure_mls_identity(&mut self, identity_id: &str) -> Result<()> {
        let created = {
            let ident = self.identity(identity_id);
            if ident.signer.is_some() {
                false
            } else {
                let (cred, signer) =
                    generate_credential_with_key(identity_id.as_bytes().to_vec(), &ident.provider)?;
                ident.credential = Some(cred);
                ident.signer = Some(signer);
                true
            }
        };
        if created {
            self.persist_mls(identity_id)?;
        }
        Ok(())
    }

    fn mls_create(&mut self, payload: Value) -> Result<Value> {
        let identity_id = payload["identity_id"].as_str().context("identity_id")?.to_string();
        self.ensure_mls_identity(&identity_id)?;
        let group_id = {
            let ident = self.identity(&identity_id);
            let config = MlsGroupCreateConfig::builder()
                .ciphersuite(CIPHERSUITE)
                .use_ratchet_tree_extension(true)
                .build();
            let group = MlsGroup::new(
                &ident.provider,
                ident.signer.as_ref().unwrap(),
                &config,
                ident.credential.clone().unwrap(),
            )?;
            let group_id = hex_encode(group.group_id().as_slice());
            ident.groups.insert(group_id.clone(), group);
            group_id
        };
        self.persist_mls(&identity_id)?;
        Ok(json!({"ok": true, "group_id": group_id, "epoch": 0}))
    }

    fn mls_key_package(&mut self, payload: Value) -> Result<Value> {
        let identity_id = payload["identity_id"].as_str().context("identity_id")?.to_string();
        self.ensure_mls_identity(&identity_id)?;
        let bytes = {
            let ident = self.identity(&identity_id);
            let bundle = generate_key_package(
                &ident.provider,
                ident.signer.as_ref().unwrap(),
                ident.credential.clone().unwrap(),
            )?;
            bundle
                .key_package()
                .tls_serialize_detached()
                .map_err(|e| anyhow!("{e:?}"))?
        };
        self.persist_mls(&identity_id)?;
        Ok(json!({"ok": true, "key_package": b64e(&bytes)}))
    }

    fn mls_add(&mut self, payload: Value) -> Result<Value> {
        let identity_id = payload["identity_id"].as_str().context("identity_id")?.to_string();
        let group_id = payload["group_id"].as_str().context("group_id")?.to_string();
        let kp_bytes = b64d(payload["key_package"].as_str().context("key_package")?)?;
        let kp = KeyPackageIn::tls_deserialize(&mut kp_bytes.as_slice())
            .map_err(|e| anyhow!("{e:?}"))?
            .validate(OpenMlsRustCrypto::default().crypto(), ProtocolVersion::Mls10)
            .map_err(|e| anyhow!("{e:?}"))?;
        let (commit, welcome, epoch) = {
            let ident = self.identity(&identity_id);
            let group = ident
                .groups
                .get_mut(&group_id)
                .ok_or_else(|| anyhow!("group not found"))?;
            let (commit, welcome, _) = group.add_members(
                &ident.provider,
                ident.signer.as_ref().unwrap(),
                core::slice::from_ref(&kp),
            )?;
            group.merge_pending_commit(&ident.provider)?;
            (
                b64e(&commit.tls_serialize_detached().map_err(|e| anyhow!("{e:?}"))?),
                b64e(&welcome.tls_serialize_detached().map_err(|e| anyhow!("{e:?}"))?),
                group.epoch().as_u64(),
            )
        };
        self.persist_mls(&identity_id)?;
        Ok(json!({"ok": true, "commit": commit, "welcome": welcome, "epoch": epoch}))
    }

    fn mls_join(&mut self, payload: Value) -> Result<Value> {
        let identity_id = payload["identity_id"].as_str().context("identity_id")?.to_string();
        let welcome_bytes = b64d(payload["welcome"].as_str().context("welcome")?)?;
        self.ensure_mls_identity(&identity_id)?;
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build();
        let msg = MlsMessageIn::tls_deserialize(&mut welcome_bytes.as_slice())
            .map_err(|e| anyhow!("{e:?}"))?;
        let welcome_body = match msg.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => anyhow::bail!("expected welcome"),
        };
        let group_id = {
            let ident = self.identity(&identity_id);
            let group = StagedWelcome::new_from_welcome(
                &ident.provider,
                config.join_config(),
                welcome_body,
                None,
            )?
            .into_group(&ident.provider)?;
            let group_id = hex_encode(group.group_id().as_slice());
            ident.groups.insert(group_id.clone(), group);
            group_id
        };
        self.persist_mls(&identity_id)?;
        Ok(json!({"ok": true, "group_id": group_id}))
    }

    fn mls_encrypt(&mut self, payload: Value) -> Result<Value> {
        let identity_id = payload["identity_id"].as_str().context("identity_id")?.to_string();
        let group_id = payload["group_id"].as_str().context("group_id")?.to_string();
        let plaintext = b64d(payload["plaintext"].as_str().context("plaintext")?)?;
        let (ciphertext, epoch) = {
            let ident = self.identity(&identity_id);
            let group = ident
                .groups
                .get_mut(&group_id)
                .ok_or_else(|| anyhow!("group not found"))?;
            let msg = group
                .create_message(&ident.provider, ident.signer.as_ref().unwrap(), &plaintext)
                .map_err(|e| anyhow!("{e:?}"))?;
            (
                b64e(&msg.tls_serialize_detached().map_err(|e| anyhow!("{e:?}"))?),
                group.epoch().as_u64(),
            )
        };
        self.persist_mls(&identity_id)?;
        Ok(json!({"ok": true, "ciphertext": ciphertext, "epoch": epoch}))
    }

    fn mls_decrypt(&mut self, payload: Value) -> Result<Value> {
        let identity_id = payload["identity_id"].as_str().context("identity_id")?.to_string();
        let group_id = payload["group_id"].as_str().context("group_id")?.to_string();
        let ct = b64d(payload["ciphertext"].as_str().context("ciphertext")?)?;
        let result = {
            let ident = self.identity(&identity_id);
            let group = ident
                .groups
                .get_mut(&group_id)
                .ok_or_else(|| anyhow!("group not found"))?;
            let msg = MlsMessageIn::tls_deserialize(&mut ct.as_slice()).map_err(|e| anyhow!("{e:?}"))?;
            let processed = group
                .process_message(&ident.provider, msg.try_into_protocol_message().map_err(|e| anyhow!("{e:?}"))?)
                .map_err(|e| anyhow!("mls decrypt rejected: {e:?}"))?;
            match processed.into_content() {
                ProcessedMessageContent::ApplicationMessage(app) => {
                    json!({"ok": true, "plaintext": b64e(&app.into_bytes())})
                }
                ProcessedMessageContent::StagedCommitMessage(staged) => {
                    group
                        .merge_staged_commit(&ident.provider, *staged)
                        .map_err(|e| anyhow!("{e:?}"))?;
                    json!({"ok": true, "commit_merged": true, "epoch": group.epoch().as_u64()})
                }
                _ => anyhow::bail!("unsupported mls content"),
            }
        };
        self.persist_mls(&identity_id)?;
        Ok(result)
    }

    fn mls_remove(&mut self, payload: Value) -> Result<Value> {
        let identity_id = payload["identity_id"].as_str().context("identity_id")?.to_string();
        let group_id = payload["group_id"].as_str().context("group_id")?.to_string();
        let target = payload["target_identity_id"].as_str().context("target")?.as_bytes().to_vec();
        let (commit, epoch) = {
            let ident = self.identity(&identity_id);
            let group = ident
                .groups
                .get_mut(&group_id)
                .ok_or_else(|| anyhow!("group not found"))?;
            let mut leaf = None;
            for member in group.members() {
                if member.credential.serialized_content() == target.as_slice() {
                    leaf = Some(member.index);
                }
            }
            let leaf = leaf.ok_or_else(|| anyhow!("target member not found"))?;
            let (commit, _, _) = group.remove_members(
                &ident.provider,
                ident.signer.as_ref().unwrap(),
                &[leaf],
            )?;
            group.merge_pending_commit(&ident.provider)?;
            (
                b64e(&commit.tls_serialize_detached().map_err(|e| anyhow!("{e:?}"))?),
                group.epoch().as_u64(),
            )
        };
        self.persist_mls(&identity_id)?;
        Ok(json!({"ok": true, "commit": commit, "epoch": epoch}))
    }
}

fn peer_uid(stream: &UnixStream) -> Result<u32> {
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            anyhow::bail!("peercred_unavailable");
        }
        Ok(cred.uid)
    }
    #[cfg(target_os = "macos")]
    {
        #[repr(C)]
        struct Xucred {
            cr_version: u32,
            cr_uid: u32,
            cr_ngroups: i16,
            cr_groups: [u32; 16],
        }
        let mut cred = Xucred {
            cr_version: 0,
            cr_uid: 0,
            cr_ngroups: 0,
            cr_groups: [0; 16],
        };
        let mut len = std::mem::size_of::<Xucred>() as libc::socklen_t;
        const LOCAL_PEERCRED: libc::c_int = 0x001;
        const SOL_LOCAL: libc::c_int = 0;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                SOL_LOCAL,
                LOCAL_PEERCRED,
                &mut cred as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            anyhow::bail!("peercred_unavailable");
        }
        Ok(cred.cr_uid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = stream;
        Ok(unsafe { libc::geteuid() })
    }
}

fn listen(socket: PathBuf, token: String, state_dir: PathBuf) -> Result<()> {
    if socket.exists() {
        fs::remove_file(&socket)?;
    }
    if let Some(parent) = socket.parent() {
        fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(&socket)?;
    let mut perms = fs::metadata(&socket)?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(&socket, perms)?;
    let mut sidecar = Sidecar::new(token, state_dir)?;
    let expected_uid = unsafe { libc::geteuid() };
    eprintln!("vault-sidecar listening on {}", socket.display());
    for stream in listener.incoming() {
        let stream = stream?;
        match peer_uid(&stream) {
            Ok(uid) if uid == expected_uid => {}
            Ok(_) => {
                let mut writer = stream;
                let _ = writeln!(
                    writer,
                    "{}",
                    json!({"ok": false, "error": "peer_uid_rejected"})
                );
                continue;
            }
            Err(e) => {
                let mut writer = stream;
                let _ = writeln!(writer, "{}", json!({"ok": false, "error": e.to_string()}));
                continue;
            }
        }
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut writer = stream;
        let mut line = String::new();
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            continue;
        }
        let reply = match serde_json::from_str::<WireIn>(line.trim()) {
            Ok(msg) => match sidecar.handle(&msg) {
                Ok(value) => json!({"id": msg.id, "ok": true, "result": value}),
                Err(e) => json!({"id": msg.id, "ok": false, "error": e.to_string()}),
            },
            Err(e) => json!({"ok": false, "error": format!("invalid json: {e}")}),
        };
        writeln!(writer, "{}", serde_json::to_string(&reply)?)?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--spike" || a == "spike") || args.len() == 1 {
        return run_spike();
    }
    let mut socket = None;
    let mut token = None;
    let mut state_dir = PathBuf::from("data/vault-sidecar-state");
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => {
                socket = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--token" => {
                token = Some(args[i + 1].clone());
                i += 2;
            }
            "--state-dir" => {
                state_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            other => anyhow::bail!("unknown arg {other}"),
        }
    }
    listen(
        socket.context("--listen required")?,
        token.context("--token required")?,
        state_dir,
    )
}
