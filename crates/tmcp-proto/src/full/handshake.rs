//! FULL handshake with signed transcript (spec §5, model proofs/full.pv).
//!
//! ONE transcript, the LITE one (`lite::handshake::transcript_hash`) plus an `ext` member:
//! `ext = H(canon({agent_cert, user_cert, delegation, server_identity}))`,
//! `h = H(T)`, `sid = hex(h[0..16])`.
//! sig_s = Sign(sk_s, typed_bytes({"h": hex(h)}, TAG_HS)), so the server signs the agent cert,
//! user cert, delegation and server identity it saw;
//! sig_c = Sign(sk_agent, typed_bytes({"h": hex(H(h ‖ H(canon(ctx))))}, TAG_FIN)).
//! Session keys are HKDF(salt = nc‖ns, ikm = dh, info = INFO_dir ‖ h) as in LITE.

use super::context::{FullError, FullSession, SecurityContext};
use crate::lite::handshake::{
    check_hello_format, client_hello, finish_core, parse_wire, respond_core, select_tier, Hello,
    ServerHello, Tier,
};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tmcp_core::canon::{canon, from_hex, sha256, to_hex, typed_bytes, TAG_FIN};
use tmcp_core::cert::{
    CapabilityCert, DelegationToken, IdentityCert, IdentityKind, Risk, ToolRecord, TrustStore,
};
use tmcp_core::crypto::{self, SigningKey, StaticSecret};
use tmcp_core::error::Error as CoreError;

/// The FULL client hello: the LITE hello plus the agent and user identities and the
/// delegation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullHello {
    /// The LITE hello.
    pub lite: Hello,
    /// The agent's identity certificate.
    pub agent_cert: IdentityCert,
    /// The delegating user's identity certificate.
    pub user_cert: IdentityCert,
    /// Delegation tokens (v1 accepts exactly one).
    pub delegation: Vec<DelegationToken>,
}

/// The FULL server hello: the LITE server hello plus the server identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullServerHello {
    /// The LITE server hello.
    pub lite: ServerHello,
    /// The server's identity certificate.
    pub server_identity: IdentityCert,
}

/// The client's closing message: its security context and a signature over it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finish {
    /// The security context the client commits to.
    pub ctx: SecurityContext,
    /// Hex signature by the agent key over the transcript hash and the context hash.
    pub sig_c: String,
}

impl FullHello {
    /// Parse the wire bytes.
    ///
    /// # Errors
    /// [`FullError::Lite`] wrapping `LiteError::Malformed` if the bytes are not JSON, repeat a
    /// key, or are not exactly this message (unknown or missing members).
    pub fn parse(bytes: &[u8]) -> Result<Self, FullError> {
        Ok(parse_wire(bytes)?)
    }
}

impl FullServerHello {
    /// Parse the wire bytes.
    ///
    /// # Errors
    /// [`FullError::Lite`] wrapping `LiteError::Malformed` if the bytes are not JSON, repeat a
    /// key, or are not exactly this message (unknown or missing members).
    pub fn parse(bytes: &[u8]) -> Result<Self, FullError> {
        Ok(parse_wire(bytes)?)
    }
}

impl Finish {
    /// Parse the wire bytes.
    ///
    /// # Errors
    /// [`FullError::Lite`] wrapping `LiteError::Malformed` if the bytes are not JSON, repeat a
    /// key, or are not exactly this message (unknown or missing members).
    pub fn parse(bytes: &[u8]) -> Result<Self, FullError> {
        Ok(parse_wire(bytes)?)
    }
}

fn h_of<T: Serialize>(t: &T) -> Result<[u8; 32], FullError> {
    let v = serde_json::to_value(t).map_err(|e| CoreError::Json(e.to_string()))?;
    Ok(sha256(&canon(&v)?))
}

fn pk32(hex: &str) -> Result<[u8; 32], FullError> {
    Ok(from_hex(hex)?.try_into().map_err(|_| CoreError::BadKey)?)
}

fn delegation_hashes(tokens: &[DelegationToken]) -> Result<Vec<String>, FullError> {
    tokens.iter().map(|t| Ok(to_hex(&h_of(t)?))).collect()
}

/// ext = H(canon({agent_cert, user_cert, delegation, server_identity})): the FULL material that
/// joins the transcript, so sig_s covers what the server saw of the agent, user and delegation.
fn ext_hash(fh: &FullHello, server_identity: &IdentityCert) -> Result<[u8; 32], FullError> {
    h_of(&json!({
        "agent_cert": fh.agent_cert,
        "user_cert": fh.user_cert,
        "delegation": fh.delegation,
        "server_identity": server_identity,
    }))
}

/// The FULL end of the session: the earliest of the server identity, the agent and user certs
/// and every delegation token (the LITE end, the capability cert, is already in the session).
fn session_end(fh: &FullHello, server_identity: &IdentityCert) -> u64 {
    [
        server_identity.expires_at,
        fh.agent_cert.expires_at,
        fh.user_cert.expires_at,
    ]
    .into_iter()
    .chain(fh.delegation.iter().map(|t| t.exp))
    .fold(u64::MAX, u64::min)
}

/// The bytes sig_c covers: `typed_bytes({"h": hex(H(h ‖ H(canon(ctx))))}, TAG_FIN)`.
fn fin_input(h: &[u8; 32], ctx: &SecurityContext) -> Result<Vec<u8>, FullError> {
    let mut m = h.to_vec();
    m.extend_from_slice(&ctx.hash());
    Ok(typed_bytes(&json!({"h": to_hex(&sha256(&m))}), TAG_FIN)?)
}

fn fin_sig(sk: &SigningKey, h: &[u8; 32], ctx: &SecurityContext) -> Result<String, FullError> {
    Ok(to_hex(&crypto::sign(sk, &fin_input(h, ctx)?)))
}

fn check_identity(
    c: &IdentityCert,
    kind: IdentityKind,
    trust: &TrustStore,
    now: u64,
) -> Result<(), FullError> {
    if c.kind != kind {
        return Err(FullError::WrongKind);
    }
    Ok(trust.check_identity_cert(c, now)?)
}

/// Shape of the delegation, before any signature work: exactly one token (v1 is single hop;
/// multi-hop would need the intermediate certs) that does not delegate to its own issuer.
fn check_delegation_shape(tokens: &[DelegationToken]) -> Result<(), FullError> {
    match tokens {
        [] => Err(FullError::NoDelegation),
        [t] if t.to == t.from => Err(FullError::SelfDelegation),
        [_] => Ok(()),
        _ => Err(FullError::MultiHopDelegation),
    }
}

/// user -> agent: the single token is issued by the user, unexpired, signed by the user key,
/// and names the presenting agent.
fn check_delegation(
    token: &DelegationToken,
    user: &IdentityCert,
    agent_id: &str,
    now: u64,
) -> Result<(), FullError> {
    if token.from != user.id {
        return Err(FullError::BrokenChain);
    }
    if now >= token.exp {
        return Err(FullError::DelegationExpired);
    }
    token
        .verify(&pk32(&user.pk)?)
        .map_err(|_| FullError::BadDelegationSig)?;
    if token.to != agent_id {
        return Err(FullError::WrongDelegate);
    }
    Ok(())
}

/// Client: build the hello (FULL only; a LITE downgrade is not offered).
pub fn full_client_hello<R: RngCore + CryptoRng>(
    agent_cert: IdentityCert,
    user_cert: IdentityCert,
    delegation: Vec<DelegationToken>,
    rng: &mut R,
) -> (FullHello, StaticSecret) {
    let (lite, secret) = client_hello(vec![Tier::Full], rng);
    (
        FullHello {
            lite,
            agent_cert,
            user_cert,
            delegation,
        },
        secret,
    )
}

/// Server state between `full_respond` and `full_accept_finish`.
#[derive(Debug)]
pub struct PendingFull {
    session: crate::lite::session::Session,
    h: [u8; 32],
    agent_pk: [u8; 32],
    user_id: String,
    agent_id: String,
    delegation: Vec<String>,
    scopes: Vec<Vec<String>>,
}

/// Server: check agent and user certs and the delegation chain, then answer the hello.
/// Delegation is single-hop (user -> agent) in v1; multi-hop needs intermediate certs
/// (documented limit).
///
/// # Errors
/// In this order: the cheap checks, [`FullError::Lite`] for an unsupported version, no FULL
/// tier offered or a badly formatted nonce or key; [`FullError::NoDelegation`],
/// [`FullError::SelfDelegation`], [`FullError::MultiHopDelegation`]; the agent certificate,
/// then the user certificate: [`FullError::WrongKind`], or `Lite(Core(_))` with
/// `UnknownIssuer`, `Hex`, `BadKey`, `SelfSigned`, `BadSignature`, `IdMismatch`, `Expired`,
/// `NotYetValid` or `Revoked`; the token: [`FullError::BrokenChain`],
/// [`FullError::DelegationExpired`], [`FullError::BadDelegationSig`],
/// [`FullError::WrongDelegate`]; last, `Lite(Core(WeakSecret))` for a degenerate shared
/// secret.
#[allow(clippy::too_many_arguments)] // LITE `respond` already takes 6; identity adds the trust store and time
pub fn full_respond<R: RngCore + CryptoRng>(
    fh: &FullHello,
    cert: &CapabilityCert,
    sk_server: &SigningKey,
    tool_records: Vec<ToolRecord>,
    server_identity: &IdentityCert,
    trust: &TrustStore,
    now: u64,
    rng: &mut R,
) -> Result<(FullServerHello, PendingFull), FullError> {
    // cheap checks first (version, tier, hello format, delegation shape), then signatures
    let tier = select_tier(&fh.lite, &[Tier::Full])?;
    check_hello_format(&fh.lite)?;
    check_delegation_shape(&fh.delegation)?;
    check_identity(&fh.agent_cert, IdentityKind::Agent, trust, now)?;
    check_identity(&fh.user_cert, IdentityKind::User, trust, now)?;
    check_delegation(&fh.delegation[0], &fh.user_cert, &fh.agent_cert.id, now)?;
    let ext = ext_hash(fh, server_identity)?;
    let (lite, mut session, h) = respond_core(
        &fh.lite,
        tier,
        Some(&ext),
        cert,
        sk_server,
        tool_records,
        rng,
    )?;
    let sh = FullServerHello {
        lite,
        server_identity: server_identity.clone(),
    };
    session.lower_not_after(session_end(fh, server_identity));
    let pending = PendingFull {
        h,
        agent_pk: pk32(&fh.agent_cert.pk)?,
        user_id: fh.user_cert.id.clone(),
        agent_id: fh.agent_cert.id.clone(),
        delegation: delegation_hashes(&fh.delegation)?,
        scopes: fh.delegation.iter().map(|t| t.scope.clone()).collect(),
        session,
    };
    Ok((sh, pending))
}

/// Server: check sig_c and that the context matches the handshake.
///
/// # Errors
/// [`FullError::BadFinish`] if `sig_c` is malformed or does not verify under the agent key;
/// [`FullError::CtxMismatch`] if the session id, user id, agent id or delegation hashes
/// differ from the handshake's (the declared risk is not compared; `sig_c` covers it).
pub fn full_accept_finish(p: PendingFull, fin: &Finish) -> Result<FullSession, FullError> {
    let sig: [u8; 64] = from_hex(&fin.sig_c)
        .ok()
        .and_then(|s| s.try_into().ok())
        .ok_or(FullError::BadFinish)?;
    crypto::verify(&p.agent_pk, &fin_input(&p.h, &fin.ctx)?, &sig)
        .map_err(|_| FullError::BadFinish)?;
    let c = &fin.ctx;
    if c.sid != p.session.sid()
        || c.user_id != p.user_id
        || c.agent_id != p.agent_id
        || c.delegation != p.delegation
    {
        return Err(FullError::CtxMismatch);
    }
    Ok(FullSession::new(p.session, fin.ctx.clone(), p.scopes))
}

/// Client: LITE checks, server identity, then build the finish message.
///
/// # Errors
/// [`FullError::Lite`] for any failure of the LITE checks (certificate, server id,
/// capabilities, tier offered, transcript signature, tool records); [`FullError::NotFull`]
/// if the server chose LITE although the hello also offered it (a hello offering only FULL
/// gets `Lite(TierNotOffered)` instead); [`FullError::WrongKind`] or a wrapped core error for the
/// server identity certificate, including one that does not match the capability certificate.
#[allow(clippy::too_many_arguments)] // LITE `finish` already takes 7; FULL adds the agent key and risk
pub fn full_finish(
    fh: &FullHello,
    client_secret: &StaticSecret,
    sh: &FullServerHello,
    trust: &TrustStore,
    expected_server_id: &str,
    advertised_caps: &[String],
    sk_agent: &SigningKey,
    risk: Risk,
    now: u64,
) -> Result<(Finish, FullSession), FullError> {
    // FULL transcripts carry ext; a LITE-tier reply is verified as LITE and then refused below
    let ext = if sh.lite.tier == Tier::Full {
        Some(ext_hash(fh, &sh.server_identity)?)
    } else {
        None
    };
    let (mut session, h) = finish_core(
        &fh.lite,
        client_secret,
        &sh.lite,
        trust,
        expected_server_id,
        advertised_caps,
        now,
        ext.as_ref(),
    )?;
    if sh.lite.tier != Tier::Full {
        return Err(FullError::NotFull);
    }
    check_identity(&sh.server_identity, IdentityKind::Server, trust, now)?;
    if sh.server_identity.id != sh.lite.cert.server_id || sh.server_identity.pk != sh.lite.cert.pk {
        return Err(CoreError::ServerMismatch.into());
    }
    session.lower_not_after(session_end(fh, &sh.server_identity));
    let ctx = SecurityContext {
        sid: session.sid().to_owned(),
        user_id: fh.user_cert.id.clone(),
        agent_id: fh.agent_cert.id.clone(),
        delegation: delegation_hashes(&fh.delegation)?,
        risk,
    };
    let fin = Finish {
        sig_c: fin_sig(sk_agent, &h, &ctx)?,
        ctx: ctx.clone(),
    };
    let scopes = fh.delegation.iter().map(|t| t.scope.clone()).collect();
    Ok((fin, FullSession::new(session, ctx, scopes)))
}

#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;
    use crate::lite::handshake::fixtures::{world, World};
    use crate::lite::handshake::{sig_input, transcript_hash};
    use rand::rngs::OsRng;
    use tmcp_core::canon::id_of;

    pub use crate::lite::handshake::fixtures::{key, NOW};

    pub struct Env {
        pub w: World,
        pub reg: SigningKey,
        pub user: SigningKey,
        pub agent: SigningKey,
        pub user_cert: IdentityCert,
        pub agent_cert: IdentityCert,
        pub server_identity: IdentityCert,
        pub token: DelegationToken,
    }

    pub fn id_cert(reg: &SigningKey, sk: &SigningKey, kind: IdentityKind) -> IdentityCert {
        let pk = sk.verifying_key().to_bytes();
        let mut c = IdentityCert {
            id: id_of(&pk),
            kind,
            pk: to_hex(&pk),
            registry: "reg".into(),
            issued_at: 100,
            expires_at: 200,
            sig: String::new(),
        };
        c.sign(reg).unwrap();
        c
    }

    pub fn token(
        from: &SigningKey,
        to: &IdentityCert,
        scope: &[&str],
        exp: u64,
    ) -> DelegationToken {
        let mut t = DelegationToken {
            from: id_of(&from.verifying_key().to_bytes()),
            to: to.id.clone(),
            scope: scope.iter().map(|s| s.to_string()).collect(),
            exp,
            sig: String::new(),
        };
        t.sign(from).unwrap();
        t
    }

    pub fn env() -> Env {
        let mut w = world();
        let (reg, user, agent) = (key(3), key(4), key(5));
        w.trust.add_registry("reg", reg.verifying_key().to_bytes());
        let user_cert = id_cert(&reg, &user, IdentityKind::User);
        let agent_cert = id_cert(&reg, &agent, IdentityKind::Agent);
        let server_identity = id_cert(&reg, &w.srv, IdentityKind::Server);
        let token = token(&user, &agent_cert, &["echo"], 200);
        Env {
            w,
            reg,
            user,
            agent,
            user_cert,
            agent_cert,
            server_identity,
            token,
        }
    }

    pub fn hello(e: &Env) -> (FullHello, StaticSecret) {
        full_client_hello(
            e.agent_cert.clone(),
            e.user_cert.clone(),
            vec![e.token.clone()],
            &mut OsRng,
        )
    }

    pub fn server(e: &Env, fh: &FullHello) -> Result<(FullServerHello, PendingFull), FullError> {
        full_respond(
            fh,
            &e.w.cert,
            &e.w.srv,
            e.w.records.clone(),
            &e.server_identity,
            &e.w.trust,
            NOW,
            &mut OsRng,
        )
    }

    pub fn client(
        e: &Env,
        fh: &FullHello,
        secret: &StaticSecret,
        sh: &FullServerHello,
    ) -> Result<(Finish, FullSession), FullError> {
        full_finish(
            fh,
            secret,
            sh,
            &e.w.trust,
            &e.w.cert.server_id,
            &["tools".into()],
            &e.agent,
            Risk::Low,
            NOW,
        )
    }

    /// h of a FULL handshake, recomputed from the messages.
    pub fn bind(fh: &FullHello, sh: &FullServerHello) -> [u8; 32] {
        let ext = ext_hash(fh, &sh.server_identity).unwrap();
        transcript_hash(
            &fh.lite,
            sh.lite.tier,
            &sh.lite.ns,
            &sh.lite.epk_s,
            &sh.lite.cert,
            &sh.lite.tool_records,
            Some(&ext),
        )
        .unwrap()
    }

    /// Re-sign sig_s with the server key over the transcript of the (modified) messages, so a
    /// test can isolate the check that fires after sig_s.
    pub fn resign_s(e: &Env, fh: &FullHello, sh: &mut FullServerHello) {
        let h = bind(fh, sh);
        sh.lite.sig_s = to_hex(&crypto::sign(&e.w.srv, &sig_input(&h).unwrap()));
    }

    pub fn full_pair() -> (FullSession, FullSession) {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        let s = full_accept_finish(pending, &fin).unwrap();
        (c, s)
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use crate::lite::session::LiteError;
    use rand::rngs::OsRng;

    fn err<T>(r: Result<T, FullError>) -> FullError {
        r.err().expect("expected an error")
    }

    fn resign(c: &mut IdentityCert, reg: &SigningKey) {
        c.sign(reg).unwrap();
    }

    #[test]
    fn full_handshake_and_messages() {
        let (mut c, mut s) = full_pair();
        assert_eq!(c.ctx(), s.ctx());
        assert_eq!(c.lite().sid(), s.lite().sid());
        let m = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}});
        let b = c.seal(&m, NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, NOW).unwrap(), m);
        s.check_scope("echo").unwrap();
    }

    #[test]
    fn wire_roundtrip_and_duplicate_keys() {
        let e = env();
        let (fh, secret) = hello(&e);
        let bytes = canon(&serde_json::to_value(&fh).unwrap()).unwrap();
        let fh2 = FullHello::parse(&bytes).unwrap();
        assert_eq!(fh2, fh);
        let (sh, pending) = server(&e, &fh2).unwrap();
        let sh2 =
            FullServerHello::parse(&canon(&serde_json::to_value(&sh).unwrap()).unwrap()).unwrap();
        let (fin, _) = client(&e, &fh, &secret, &sh2).unwrap();
        let fin2 = Finish::parse(&canon(&serde_json::to_value(&fin).unwrap()).unwrap()).unwrap();
        full_accept_finish(pending, &fin2).unwrap();
        assert_eq!(
            err(FullHello::parse(br#"{"lite":1,"lite":2}"#)),
            FullError::Lite(LiteError::Malformed("duplicate key"))
        );
        assert!(Finish::parse(b"{}").is_err());
        assert!(Finish::parse(b"nope").is_err());
    }

    #[test]
    fn unregistered_agent_rejected() {
        let e = env();
        let rogue = key(9);
        let mut cert = id_cert(&e.reg, &e.agent, IdentityKind::Agent);
        cert.registry = "unknown".into();
        resign(&mut cert, &rogue);
        let (mut fh, _) = hello(&e);
        fh.agent_cert = cert;
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::UnknownIssuer))
        );
    }

    #[test]
    fn wrong_kind_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.agent_cert = id_cert(&e.reg, &e.agent, IdentityKind::Tool);
        assert_eq!(err(server(&e, &fh)), FullError::WrongKind);
        let (mut fh, _) = hello(&e);
        fh.user_cert = id_cert(&e.reg, &e.user, IdentityKind::Agent);
        assert_eq!(err(server(&e, &fh)), FullError::WrongKind);
    }

    #[test]
    fn agent_id_not_id_of_pk_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.agent_cert.id = "00".repeat(16);
        resign(&mut fh.agent_cert, &e.reg);
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::IdMismatch))
        );
    }

    #[test]
    fn revoked_and_expired_identity_rejected() {
        let mut e = env();
        e.w.trust.revoke(&e.agent_cert.id);
        let (fh, _) = hello(&e);
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::Revoked))
        );
        let mut e = env();
        e.w.trust.revoke(&e.user_cert.id);
        let (fh, _) = hello(&e);
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::Revoked))
        );
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.agent_cert.expires_at = NOW;
        resign(&mut fh.agent_cert, &e.reg);
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::Expired))
        );
    }

    #[test]
    fn tampered_identity_cert_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.agent_cert.expires_at += 1;
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::BadSignature))
        );
    }

    #[test]
    fn bad_sig_c_rejected() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let mut sig = from_hex(&fin.sig_c).unwrap();
        sig[0] ^= 1;
        fin.sig_c = to_hex(&sig);
        assert_eq!(err(full_accept_finish(pending, &fin)), FullError::BadFinish);
        let (_, pending) = server(&e, &fh).unwrap();
        fin.sig_c = "zz".into();
        assert_eq!(err(full_accept_finish(pending, &fin)), FullError::BadFinish);
    }

    #[test]
    fn sig_c_by_another_agent_rejected() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let b = bind(&fh, &sh);
        fin.sig_c = fin_sig(&key(77), &b, &fin.ctx).unwrap();
        assert_eq!(err(full_accept_finish(pending, &fin)), FullError::BadFinish);
    }

    #[test]
    fn sig_c_does_not_cover_another_session() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let (fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        // the same finish replayed into a second handshake of the same peers
        let (fh2, _) = hello(&e);
        let (_, pending2) = server(&e, &fh2).unwrap();
        let r = full_accept_finish(pending2, &fin);
        assert_eq!(err(r), FullError::BadFinish);
    }

    #[test]
    fn expired_delegation_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![token(&e.user, &e.agent_cert, &["echo"], NOW)];
        assert_eq!(err(server(&e, &fh)), FullError::DelegationExpired);
    }

    #[test]
    fn no_or_forged_delegation_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![];
        assert_eq!(err(server(&e, &fh)), FullError::NoDelegation);
        // signed by the agent itself instead of the user
        let (mut fh, _) = hello(&e);
        let mut t = e.token.clone();
        t.sign(&e.agent).unwrap();
        fh.delegation = vec![t];
        assert_eq!(err(server(&e, &fh)), FullError::BadDelegationSig);
        // token not from the user at all
        let (mut fh, _) = hello(&e);
        let a2 = id_cert(&e.reg, &key(6), IdentityKind::Agent);
        fh.delegation = vec![token(&e.agent, &a2, &["echo"], 200)];
        assert_eq!(err(server(&e, &fh)), FullError::BrokenChain);
    }

    #[test]
    fn scope_without_tool_denied_per_call() {
        let e = env();
        let (mut fh, secret) = hello(&e);
        fh.delegation = vec![token(&e.user, &e.agent_cert, &["other"], 200)];
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        let s = full_accept_finish(pending, &fin).unwrap();
        assert_eq!(s.check_scope("echo"), Err(FullError::ScopeDenied));
        assert_eq!(c.check_scope("echo"), Err(FullError::ScopeDenied));
        s.check_scope("other").unwrap();
    }

    #[test]
    fn star_scope_is_a_literal_and_grants_no_tool() {
        let e = env();
        let (mut fh, secret) = hello(&e);
        fh.delegation = vec![token(&e.user, &e.agent_cert, &["*"], 200)];
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        let s = full_accept_finish(pending, &fin).unwrap();
        for side in [&s, &c] {
            for tool in ["echo", "any", ""] {
                assert_eq!(
                    side.check_scope(tool),
                    Err(FullError::ScopeDenied),
                    "{tool:?}"
                );
            }
            side.check_scope("*").unwrap(); // only a tool literally named "*"
        }
    }

    #[test]
    fn two_token_chain_with_a_foreign_hop_rejected() {
        let e = env();
        let other = key(8);
        let b_cert = id_cert(&e.reg, &other, IdentityKind::Agent);
        let (mut fh, _) = hello(&e);
        // U -> B, then C -> A where C is not B
        fh.delegation = vec![
            token(&e.user, &b_cert, &["echo"], 200),
            token(&key(10), &e.agent_cert, &["echo"], 200),
        ];
        assert_eq!(err(server(&e, &fh)), FullError::MultiHopDelegation);
    }

    #[test]
    fn multi_hop_without_delegator_cert_rejected() {
        let e = env();
        let b = key(8);
        let b_cert = id_cert(&e.reg, &b, IdentityKind::Agent);
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![
            token(&e.user, &b_cert, &["echo"], 200),
            token(&b, &e.agent_cert, &["echo"], 200),
        ];
        assert_eq!(err(server(&e, &fh)), FullError::MultiHopDelegation);
    }

    #[test]
    fn delegation_to_another_agent_rejected() {
        let e = env();
        let a2 = id_cert(&e.reg, &key(6), IdentityKind::Agent);
        let (mut fh, _) = hello(&e);
        // agent A presents the token the user issued to A2
        fh.delegation = vec![token(&e.user, &a2, &["echo"], 200)];
        assert_eq!(err(server(&e, &fh)), FullError::WrongDelegate);
    }

    #[test]
    fn ctx_field_mismatch_rejected() {
        let e = env();
        type Mutate = fn(&mut SecurityContext);
        let muts: [Mutate; 4] = [
            |c| c.sid.push('0'),
            |c| c.user_id = "00".repeat(16),
            |c| c.agent_id = "00".repeat(16),
            |c| c.delegation = vec!["00".repeat(32)],
        ];
        for (i, f) in muts.iter().enumerate() {
            let (fh, secret) = hello(&e);
            let (sh, pending) = server(&e, &fh).unwrap();
            let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
            f(&mut fin.ctx);
            // validly signed by the real agent: only the context check can fire
            let b = bind(&fh, &sh);
            fin.sig_c = fin_sig(&e.agent, &b, &fin.ctx).unwrap();
            assert_eq!(
                err(full_accept_finish(pending, &fin)),
                FullError::CtxMismatch,
                "mutation {i}"
            );
        }
    }

    #[test]
    fn ctx_changed_after_signing_rejected() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        fin.ctx.risk = Risk::High;
        assert_eq!(err(full_accept_finish(pending, &fin)), FullError::BadFinish);
    }

    #[test]
    fn client_rejects_bad_server_identity() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        // wrong kind
        let mut bad = sh.clone();
        bad.server_identity = id_cert(&e.reg, &e.w.srv, IdentityKind::Agent);
        resign_s(&e, &fh, &mut bad);
        assert_eq!(err(client(&e, &fh, &secret, &bad)), FullError::WrongKind);
        // identity of another key
        let mut bad = sh.clone();
        bad.server_identity = id_cert(&e.reg, &key(11), IdentityKind::Server);
        resign_s(&e, &fh, &mut bad);
        assert_eq!(
            err(client(&e, &fh, &secret, &bad)),
            FullError::Lite(LiteError::Core(CoreError::ServerMismatch))
        );
        // revoked
        let mut e2 = env();
        e2.w.trust.revoke(&e2.server_identity.id);
        assert_eq!(
            err(client(&e2, &fh, &secret, &sh)),
            // the server id is revoked, so the LITE cert check fires first
            FullError::Lite(LiteError::Core(CoreError::Revoked))
        );
    }

    #[test]
    fn client_runs_lite_checks_and_tier() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (mut sh, _) = server(&e, &fh).unwrap();
        sh.lite.ns = "00".repeat(16);
        assert!(client(&e, &fh, &secret, &sh).is_err());
        // a LITE-only hello gets no FULL server
        let (mut fh, _) = hello(&e);
        fh.lite.tiers_offered = vec![Tier::Lite];
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::NoCommonTier)
        );
    }
}

#[cfg(test)]
mod edge_tests {
    use super::fixtures::*;
    use super::*;
    use crate::lite::session::LiteError;
    use rand::rngs::OsRng;
    use serde_json::Value;

    fn err<T>(r: Result<T, FullError>) -> FullError {
        r.err().expect("expected an error")
    }

    /// Full run with a custom hello; returns the server session.
    fn run(e: &Env, fh: &FullHello, secret: &StaticSecret) -> Result<FullSession, FullError> {
        let (sh, pending) = server(e, fh)?;
        let (fin, _) = client(e, fh, secret, &sh)?;
        full_accept_finish(pending, &fin)
    }

    // --- identity certs ---

    #[test]
    fn a2_presenting_the_u_to_a_token_rejected() {
        let e = env();
        let a2 = key(6);
        let (mut fh, _) = hello(&e);
        fh.agent_cert = id_cert(&e.reg, &a2, IdentityKind::Agent);
        // delegation is still the fixture token U -> A
        assert_eq!(err(server(&e, &fh)), FullError::WrongDelegate);
    }

    #[test]
    fn swapped_user_and_agent_certs_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        std::mem::swap(&mut fh.agent_cert, &mut fh.user_cert);
        assert_eq!(err(server(&e, &fh)), FullError::WrongKind);
        // user cert re-issued with kind=agent, agent cert with kind=user
        let (mut fh, _) = hello(&e);
        fh.user_cert = id_cert(&e.reg, &e.user, IdentityKind::Agent);
        fh.agent_cert = id_cert(&e.reg, &e.agent, IdentityKind::User);
        assert_eq!(err(server(&e, &fh)), FullError::WrongKind);
        // server-kind cert in the user slot
        let (mut fh, _) = hello(&e);
        fh.user_cert = id_cert(&e.reg, &e.user, IdentityKind::Server);
        assert_eq!(err(server(&e, &fh)), FullError::WrongKind);
    }

    #[test]
    fn agent_cert_signed_by_non_registry_key_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        // claims registry "reg" but is signed by the LITE capability CA key
        fh.agent_cert.sign(&key(1)).unwrap();
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::BadSignature))
        );
    }

    /// ADR-025: the capability issuer "ca" is not an identity registry.
    #[test]
    fn capability_issuer_cannot_mint_identity_certs() {
        let e = env();
        let mut cert = id_cert(&e.reg, &e.agent, IdentityKind::Agent);
        cert.registry = "ca".into();
        cert.sign(&key(1)).unwrap();
        let (mut fh, _) = hello(&e);
        fh.agent_cert = cert;
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::UnknownIssuer))
        );
    }

    #[test]
    fn user_cert_validity_boundaries() {
        let e = env();
        // expires exactly now -> expired
        let (mut fh, _) = hello(&e);
        fh.user_cert.expires_at = NOW;
        fh.user_cert.sign(&e.reg).unwrap();
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::Expired))
        );
        // one second later -> valid
        let (mut fh, secret) = hello(&e);
        fh.user_cert.expires_at = NOW + 1;
        fh.user_cert.sign(&e.reg).unwrap();
        run(&e, &fh, &secret).unwrap();
        // not yet valid
        let (mut fh, _) = hello(&e);
        fh.user_cert.issued_at = NOW + 1;
        fh.user_cert.sign(&e.reg).unwrap();
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::NotYetValid))
        );
        // issued exactly now -> valid
        let (mut fh, secret) = hello(&e);
        fh.user_cert.issued_at = NOW;
        fh.user_cert.sign(&e.reg).unwrap();
        run(&e, &fh, &secret).unwrap();
    }

    #[test]
    fn revoked_user_only_rejected_unrelated_revocation_ignored() {
        let mut e = env();
        e.w.trust.revoke(&e.user_cert.id);
        let (fh, _) = hello(&e);
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Core(CoreError::Revoked))
        );
        let mut e = env();
        e.w.trust.revoke(&"00".repeat(16));
        let (fh, secret) = hello(&e);
        run(&e, &fh, &secret).unwrap();
    }

    #[test]
    fn user_cert_with_empty_pk_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.user_cert.pk = String::new();
        fh.user_cert.sign(&e.reg).unwrap();
        assert!(server(&e, &fh).is_err());
    }

    // --- delegation ---

    #[test]
    fn token_expiry_boundaries() {
        let e = env();
        for (exp, ok) in [(NOW - 1, false), (NOW, false), (NOW + 1, true), (0, false)] {
            let (mut fh, secret) = hello(&e);
            fh.delegation = vec![token(&e.user, &e.agent_cert, &["echo"], exp)];
            let r = run(&e, &fh, &secret);
            if ok {
                r.unwrap();
            } else {
                assert_eq!(err(r), FullError::DelegationExpired, "exp {exp}");
            }
        }
    }

    #[test]
    fn duplicate_u_to_a_tokens_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![e.token.clone(), e.token.clone()];
        assert_eq!(err(server(&e, &fh)), FullError::MultiHopDelegation);
    }

    #[test]
    fn token_field_tamper_rejected() {
        let e = env();
        type Mutate = fn(&mut DelegationToken);
        let muts: [Mutate; 3] = [
            |t| t.scope = vec!["*".into()],
            |t| t.exp += 1,
            |t| t.sig = String::new(),
        ];
        for (i, f) in muts.iter().enumerate() {
            let (mut fh, _) = hello(&e);
            let mut t = e.token.clone();
            f(&mut t);
            fh.delegation = vec![t];
            assert_eq!(
                err(server(&e, &fh)),
                FullError::BadDelegationSig,
                "mutation {i}"
            );
        }
    }

    #[test]
    fn empty_scope_handshake_ok_but_every_call_denied() {
        let e = env();
        let (mut fh, secret) = hello(&e);
        fh.delegation = vec![token(&e.user, &e.agent_cert, &[], 200)];
        let s = run(&e, &fh, &secret).unwrap();
        for tool in ["echo", "", "*"] {
            assert_eq!(s.check_scope(tool), Err(FullError::ScopeDenied), "{tool:?}");
        }
    }

    #[test]
    fn star_tool_name_is_not_a_wildcard_on_the_call_side() {
        let e = env();
        let (fh, secret) = hello(&e);
        let s = run(&e, &fh, &secret).unwrap();
        assert_eq!(s.check_scope("*"), Err(FullError::ScopeDenied));
    }

    // --- finish / sig_c ---

    /// Records behaviour: risk is chosen by the agent and only bound by sig_c; the server has
    /// no reference value to compare it to in F1. A client/server risk split makes every
    /// later message fail with BadCtx.
    #[test]
    fn agent_signed_other_risk_accepted_then_messages_fail() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, mut c) = client(&e, &fh, &secret, &sh).unwrap();
        fin.ctx.risk = Risk::High;
        let b = bind(&fh, &sh);
        fin.sig_c = fin_sig(&e.agent, &b, &fin.ctx).unwrap();
        let mut s = full_accept_finish(pending, &fin).unwrap();
        assert_eq!(s.ctx().risk, Risk::High);
        let m = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}});
        let bytes = c.seal(&m, NOW, &mut OsRng).unwrap();
        assert_eq!(s.open(&bytes, NOW).unwrap_err(), FullError::BadCtx);
    }

    #[test]
    fn sig_c_replay_with_rewritten_sid_rejected() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let (fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let (fh2, secret2) = hello(&e);
        let (sh2, pending2) = server(&e, &fh2).unwrap();
        let (fin2, _) = client(&e, &fh2, &secret2, &sh2).unwrap();
        let mut replay = fin.clone();
        replay.ctx.sid = fin2.ctx.sid.clone();
        assert_eq!(
            err(full_accept_finish(pending2, &replay)),
            FullError::BadFinish
        );
    }

    #[test]
    fn same_hello_answered_twice_finish_does_not_cross() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh1, _) = server(&e, &fh).unwrap();
        let (_, pending2) = server(&e, &fh).unwrap();
        let (fin1, _) = client(&e, &fh, &secret, &sh1).unwrap();
        assert_eq!(
            err(full_accept_finish(pending2, &fin1)),
            FullError::BadFinish
        );
    }

    #[test]
    fn sig_c_by_user_key_rejected() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let b = bind(&fh, &sh);
        fin.sig_c = fin_sig(&e.user, &b, &fin.ctx).unwrap();
        assert_eq!(err(full_accept_finish(pending, &fin)), FullError::BadFinish);
    }

    #[test]
    fn sig_c_bad_lengths_rejected() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let (fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        for sig in [
            String::new(),
            "00".repeat(63),
            "00".repeat(65),
            "0".repeat(127),
        ] {
            // a fresh pending of the same hello: sid differs, but the length check comes first
            let (_, pending) = server(&e, &fh).unwrap();
            let mut f = fin.clone();
            f.sig_c = sig;
            assert_eq!(err(full_accept_finish(pending, &f)), FullError::BadFinish);
        }
    }

    /// from_hex is lowercase-only, so an uppercased sig_c does not decode.
    #[test]
    fn uppercase_sig_c_hex_rejected() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        fin.sig_c = fin.sig_c.to_uppercase();
        assert!(matches!(
            full_accept_finish(pending, &fin),
            Err(FullError::BadFinish)
        ));
    }

    fn resigned_ctx_mismatch(e: &Env, f: fn(&mut SecurityContext)) -> FullError {
        let (fh, secret) = hello(e);
        let (sh, pending) = server(e, &fh).unwrap();
        let (mut fin, _) = client(e, &fh, &secret, &sh).unwrap();
        f(&mut fin.ctx);
        // validly signed by the real agent: only the context check can fire
        let b = bind(&fh, &sh);
        fin.sig_c = fin_sig(&e.agent, &b, &fin.ctx).unwrap();
        err(full_accept_finish(pending, &fin))
    }

    #[test]
    fn ctx_uppercase_hex_fields_rejected() {
        let e = env();
        type Mutate = fn(&mut SecurityContext);
        let muts: [Mutate; 4] = [
            |c| c.sid = c.sid.to_uppercase(),
            |c| c.user_id = c.user_id.to_uppercase(),
            |c| c.agent_id = c.agent_id.to_uppercase(),
            |c| c.delegation = c.delegation.iter().map(|d| d.to_uppercase()).collect(),
        ];
        for (i, f) in muts.iter().enumerate() {
            assert_eq!(
                resigned_ctx_mismatch(&e, *f),
                FullError::CtxMismatch,
                "mutation {i}"
            );
        }
    }

    #[test]
    fn ctx_empty_or_duplicated_delegation_rejected() {
        let e = env();
        type Mutate = fn(&mut SecurityContext);
        let muts: [Mutate; 4] = [
            |c| c.delegation.clear(),
            |c| {
                let d = c.delegation[0].clone();
                c.delegation.push(d)
            },
            |c| c.sid.clear(),
            |c| std::mem::swap(&mut c.user_id, &mut c.agent_id),
        ];
        for (i, f) in muts.iter().enumerate() {
            assert_eq!(
                resigned_ctx_mismatch(&e, *f),
                FullError::CtxMismatch,
                "mutation {i}"
            );
        }
    }

    // --- wire parsing of Finish ---

    fn fin_value() -> (PendingFull, Value) {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        (pending, serde_json::to_value(&fin).unwrap())
    }

    #[test]
    fn finish_missing_field_rejected() {
        for k in ["sid", "user_id", "agent_id", "delegation", "risk"] {
            let (_, mut v) = fin_value();
            v["ctx"].as_object_mut().unwrap().remove(k);
            assert_eq!(
                err(Finish::parse(&canon(&v).unwrap())),
                FullError::Lite(LiteError::Malformed("bad handshake message")),
                "{k}"
            );
        }
        for k in ["ctx", "sig_c"] {
            let (_, mut v) = fin_value();
            v.as_object_mut().unwrap().remove(k);
            assert!(Finish::parse(&canon(&v).unwrap()).is_err(), "{k}");
        }
    }

    #[test]
    fn finish_bad_types_rejected() {
        let bad: [(&str, Value); 4] = [
            ("risk", json!("critical")),
            ("risk", json!("LOW")),
            ("sid", json!(null)),
            ("delegation", json!("abc")),
        ];
        for (k, x) in bad {
            let (_, mut v) = fin_value();
            v["ctx"][k] = x;
            assert!(Finish::parse(&canon(&v).unwrap()).is_err(), "{k}");
        }
        for raw in [&b""[..], b"null", b"[]", b"{\"ctx\":null,\"sig_c\":\"\"}"] {
            assert!(Finish::parse(raw).is_err());
        }
    }

    #[test]
    fn finish_duplicate_key_inside_ctx_rejected() {
        let raws: [&[u8]; 2] = [
            br#"{"ctx":{"sid":"a","sid":"b","user_id":"u","agent_id":"g","delegation":[],"risk":"low"},"sig_c":""}"#,
            br#"{"ctx":{"sid":"a","user_id":"u","agent_id":"g","delegation":[],"risk":"low","risk":"high"},"sig_c":""}"#,
        ];
        for raw in raws {
            assert_eq!(
                err(Finish::parse(raw)),
                FullError::Lite(LiteError::Malformed("duplicate key"))
            );
        }
    }

    /// Unknown members are rejected (deny_unknown_fields), in the ctx and at the top level;
    /// the unmodified message is still accepted.
    #[test]
    fn finish_unknown_ctx_field_rejected() {
        let (pending, v) = fin_value();
        let fin = Finish::parse(&canon(&v).unwrap()).unwrap();
        full_accept_finish(pending, &fin).unwrap();
        let bad = FullError::Lite(LiteError::Malformed("bad handshake message"));
        let mut w = v.clone();
        w["ctx"]["role"] = json!("admin");
        assert_eq!(err(Finish::parse(&canon(&w).unwrap())), bad);
        let mut w = v;
        w["extra"] = json!(1);
        assert_eq!(err(Finish::parse(&canon(&w).unwrap())), bad);
    }

    // --- downgrade ---

    #[test]
    fn tampered_lite_tier_in_server_hello_rejected() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (mut sh, _) = server(&e, &fh).unwrap();
        sh.lite.tier = Tier::Lite;
        assert_eq!(
            err(client(&e, &fh, &secret, &sh)),
            FullError::Lite(LiteError::TierNotOffered)
        );
    }

    #[test]
    fn genuine_lite_answer_to_full_hello_rejected() {
        let e = env();
        let (mut fh, secret) = hello(&e);
        fh.lite.tiers_offered = vec![Tier::Full, Tier::Lite];
        let (lite_sh, _) = crate::lite::handshake::respond(
            &fh.lite,
            &e.w.cert,
            &e.w.srv,
            e.w.records.clone(),
            &[Tier::Lite],
            &mut OsRng,
        )
        .unwrap();
        assert_eq!(lite_sh.tier, Tier::Lite);
        let sh = FullServerHello {
            lite: lite_sh,
            server_identity: e.server_identity.clone(),
        };
        assert_eq!(err(client(&e, &fh, &secret, &sh)), FullError::NotFull);
    }

    #[test]
    fn full_finish_requires_the_exact_server_id() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let id = e.w.cert.server_id.clone();
        let with = |expected: &str| {
            full_finish(
                &fh,
                &secret,
                &sh,
                &e.w.trust,
                expected,
                &["tools".into()],
                &e.agent,
                Risk::Low,
                NOW,
            )
        };
        assert!(with(&id).is_ok());
        for bad in ["", id.to_uppercase().as_str(), "other"] {
            assert_eq!(err(with(bad)), FullError::Lite(LiteError::ServerIdMismatch));
        }
    }

    #[test]
    fn server_identity_expiry_boundary() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (mut sh, _) = server(&e, &fh).unwrap();
        sh.server_identity.expires_at = NOW;
        sh.server_identity.sign(&e.reg).unwrap();
        resign_s(&e, &fh, &mut sh);
        assert_eq!(
            err(client(&e, &fh, &secret, &sh)),
            FullError::Lite(LiteError::Core(CoreError::Expired))
        );
        sh.server_identity.expires_at = NOW + 1;
        sh.server_identity.sign(&e.reg).unwrap();
        resign_s(&e, &fh, &mut sh);
        client(&e, &fh, &secret, &sh).unwrap();
    }
}

#[cfg(test)]
mod edge_tests_fw1_02 {
    use super::fixtures::*;
    use super::*;
    use crate::lite::handshake::edge_tests_fw1_02::small_order_points;
    use crate::lite::session::LiteError;

    // AC M3: FULL still completes and both sides derive the same keys.
    #[test]
    fn full_handshake_derives_mirrored_keys() {
        let (c, s) = full_pair();
        assert_eq!(c.lite().sid(), s.lite().sid());
        assert_eq!(c.lite().k_send(), s.lite().k_recv());
        assert_eq!(c.lite().k_recv(), s.lite().k_send());
        assert_eq!(c.ctx_hash(), s.ctx_hash());
    }

    // AC m2: a small-order epk_c in a FULL hello -> FullError::Lite(Core(WeakSecret)).
    #[test]
    fn full_small_order_epk_c_rejected_by_server() {
        let e = env();
        for pt in small_order_points() {
            let (mut fh, _) = hello(&e);
            fh.lite.epk_c = to_hex(&pt);
            assert_eq!(
                server(&e, &fh).unwrap_err(),
                FullError::Lite(LiteError::Core(CoreError::WeakSecret)),
                "{}",
                fh.lite.epk_c
            );
        }
    }

    // AC m2: a small-order epk_s, validly signed by the server -> client WeakSecret.
    #[test]
    fn full_small_order_epk_s_rejected_by_client() {
        let e = env();
        for pt in small_order_points() {
            let (fh, secret) = hello(&e);
            let (mut sh, _) = server(&e, &fh).unwrap();
            sh.lite.epk_s = to_hex(&pt);
            resign_s(&e, &fh, &mut sh);
            assert_eq!(
                client(&e, &fh, &secret, &sh).unwrap_err(),
                FullError::Lite(LiteError::Core(CoreError::WeakSecret)),
                "{}",
                sh.lite.epk_s
            );
        }
    }
}

#[cfg(test)]
mod edge_tests_fw1_30 {
    use super::fixtures::*;
    use super::*;
    use crate::lite::handshake::edge_tests_fw1_30::variants_for;
    use crate::lite::handshake::respond;
    use crate::lite::session::LiteError;
    use rand::rngs::OsRng;

    fn finish_with(
        e: &Env,
        fh: &FullHello,
        secret: &StaticSecret,
        sh: &FullServerHello,
        expected: &str,
    ) -> Result<(Finish, FullSession), FullError> {
        full_finish(
            fh,
            secret,
            sh,
            &e.w.trust,
            expected,
            &["tools".into()],
            &e.agent,
            Risk::Low,
            NOW,
        )
    }

    // AC M4: full_* still completes end to end, whatever order the hello lists the tiers in;
    // the server answers FULL because full_respond supports only FULL.
    #[test]
    fn full_handshake_completes_for_every_offer_containing_full() {
        let e = env();
        for offered in [
            vec![Tier::Full],
            vec![Tier::Full, Tier::Lite],
            vec![Tier::Lite, Tier::Full],
        ] {
            let (mut fh, secret) = hello(&e);
            fh.lite.tiers_offered = offered.clone();
            let (sh, pending) = server(&e, &fh).unwrap();
            assert_eq!(sh.lite.tier, Tier::Full, "{offered:?}");
            let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
            let s = full_accept_finish(pending, &fin).unwrap();
            assert_eq!(c.lite().sid(), s.lite().sid());
            assert_eq!(c.lite().k_send(), s.lite().k_recv());
        }
    }

    // full_respond never falls back to LITE.
    #[test]
    fn full_respond_rejects_lite_only_and_empty_offers() {
        let e = env();
        for offered in [vec![Tier::Lite], vec![]] {
            let (mut fh, _) = hello(&e);
            fh.lite.tiers_offered = offered;
            assert_eq!(
                server(&e, &fh).unwrap_err(),
                FullError::Lite(LiteError::NoCommonTier)
            );
        }
    }

    // full_finish rejects a genuine LITE reply even when the hello offered both tiers
    // (the TierNotOffered check passes, so NotFull is what stops it).
    #[test]
    fn full_finish_rejects_genuine_lite_reply_with_any_both_tier_offer() {
        let e = env();
        for offered in [vec![Tier::Lite, Tier::Full], vec![Tier::Full, Tier::Lite]] {
            let (mut fh, secret) = hello(&e);
            fh.lite.tiers_offered = offered;
            let (lite, _) = respond(
                &fh.lite,
                &e.w.cert,
                &e.w.srv,
                e.w.records.clone(),
                &[Tier::Lite],
                &mut OsRng,
            )
            .unwrap();
            let sh = FullServerHello {
                lite,
                server_identity: e.server_identity.clone(),
            };
            assert_eq!(
                client(&e, &fh, &secret, &sh).unwrap_err(),
                FullError::NotFull
            );
        }
    }

    // AC M10: full_finish compares the expected id exactly.
    #[test]
    fn full_finish_expected_server_id_is_exact() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let id = e.w.cert.server_id.clone();
        assert!(finish_with(&e, &fh, &secret, &sh, &id).is_ok());
        for bad in variants_for(&id, &e.w) {
            assert_eq!(
                finish_with(&e, &fh, &secret, &sh, &bad).unwrap_err(),
                FullError::Lite(LiteError::ServerIdMismatch),
                "{bad:?}"
            );
        }
    }
}

#[cfg(test)]
mod edge_tests_fw1_31 {
    use super::fixtures::*;
    use super::*;
    use crate::lite::session::LiteError;
    use rand::rngs::OsRng;
    use serde_json::Value;

    fn err<T>(r: Result<T, FullError>) -> FullError {
        r.err().expect("expected an error")
    }

    // m1: exactly one delegation token, user -> agent, to != from.
    #[test]
    fn zero_and_two_delegation_tokens_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![];
        assert_eq!(err(server(&e, &fh)), FullError::NoDelegation);
        fh.delegation = vec![e.token.clone(), e.token.clone()];
        assert_eq!(err(server(&e, &fh)), FullError::MultiHopDelegation);
        fh.delegation = vec![e.token.clone(); 3];
        assert_eq!(err(server(&e, &fh)), FullError::MultiHopDelegation);
        fh.delegation = vec![e.token.clone()];
        server(&e, &fh).unwrap();
    }

    #[test]
    fn self_delegation_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        // user -> user: validly signed, but to == from
        fh.delegation = vec![token(&e.user, &e.user_cert, &["echo"], 200)];
        assert_eq!(err(server(&e, &fh)), FullError::SelfDelegation);
        // agent -> agent likewise (shape is checked before the issuer)
        fh.delegation = vec![token(&e.agent, &e.agent_cert, &["echo"], 200)];
        assert_eq!(err(server(&e, &fh)), FullError::SelfDelegation);
    }

    // m1: the cheap respond checks come first, the delegation shape before any signature work.
    #[test]
    fn cheap_checks_run_before_the_delegation_shape() {
        let e = env();
        let two = vec![e.token.clone(), e.token.clone()];
        let (mut fh, _) = hello(&e);
        fh.delegation = two.clone();
        fh.lite.v = 2;
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Malformed("unsupported version"))
        );
        let (mut fh, _) = hello(&e);
        fh.delegation = two.clone();
        fh.lite.tiers_offered = vec![Tier::Lite];
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::NoCommonTier)
        );
        let (mut fh, _) = hello(&e);
        fh.delegation = two.clone();
        fh.lite.nc = "00".into();
        assert!(matches!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Malformed(_))
        ));
        let (mut fh, _) = hello(&e);
        fh.delegation = two.clone();
        fh.lite.epk_c = "00".into();
        assert!(matches!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Malformed(_))
        ));
        // shape before signatures: a broken agent cert signature does not mask it
        let (mut fh, _) = hello(&e);
        fh.delegation = two;
        fh.agent_cert.sig = "00".repeat(64);
        assert_eq!(err(server(&e, &fh)), FullError::MultiHopDelegation);
        let (mut fh, _) = hello(&e);
        fh.agent_cert.sig = "00".repeat(64);
        assert!(!matches!(
            err(server(&e, &fh)),
            FullError::MultiHopDelegation
        ));
    }

    // Token binding: `from` is the user cert id (which the cert check ties to the user cert
    // key, cert.rs IdMismatch), the signature is verified against that cert key (the token
    // carries no key), and `to` must be the presenting agent cert id.
    #[test]
    fn token_from_names_user_but_signed_by_another_key_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        let mut t = token(&e.user, &e.agent_cert, &["echo"], 200);
        assert_eq!(t.from, e.user_cert.id);
        t.sign(&key(11)).unwrap(); // from still names the user, signature is by another key
        fh.delegation = vec![t];
        assert_eq!(err(server(&e, &fh)), FullError::BadDelegationSig);
    }

    #[test]
    fn token_to_another_agent_rejected() {
        let e = env();
        let (mut fh, _) = hello(&e);
        let other = id_cert(&e.reg, &key(6), IdentityKind::Agent);
        assert_ne!(other.id, e.agent_cert.id);
        fh.delegation = vec![token(&e.user, &other, &["echo"], 200)];
        assert_eq!(err(server(&e, &fh)), FullError::WrongDelegate);
    }

    // m12: the server identity key must be the capability cert key, even with valid signatures.
    // Both cert checks tie id to pk (IdMismatch), so a different pk is already caught by them
    // (same id) or by the id comparison (own id); the explicit pk comparison is a third guard.
    #[test]
    fn server_identity_pk_must_equal_cert_pk() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        client(&e, &fh, &secret, &sh).unwrap();
        // same id, other pk, valid registry signature
        let mut same_id = sh.clone();
        same_id.server_identity.pk = to_hex(&key(9).verifying_key().to_bytes());
        same_id.server_identity.sign(&e.reg).unwrap();
        resign_s(&e, &fh, &mut same_id);
        assert_eq!(
            err(client(&e, &fh, &secret, &same_id)),
            FullError::Lite(LiteError::Core(CoreError::IdMismatch))
        );
        // a fully valid identity cert of another key
        let mut other = sh;
        other.server_identity = id_cert(&e.reg, &key(9), IdentityKind::Server);
        resign_s(&e, &fh, &mut other);
        assert_eq!(
            err(client(&e, &fh, &secret, &other)),
            FullError::Lite(LiteError::Core(CoreError::ServerMismatch))
        );
    }

    // m13: unknown members are rejected on every handshake wire type.
    #[test]
    fn unknown_member_rejected_per_wire_type() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _pending) = server(&e, &fh).unwrap();
        let (fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let bad = FullError::Lite(LiteError::Malformed("bad handshake message"));
        let with_extra = |v: &Value, path: &[&str]| -> Vec<u8> {
            let mut v = v.clone();
            let mut at = &mut v;
            for k in path {
                at = &mut at[*k];
            }
            at["x"] = serde_json::json!(1);
            canon(&v).unwrap()
        };
        let v = serde_json::to_value(&fh).unwrap();
        FullHello::parse(&canon(&v).unwrap()).unwrap();
        for path in [&[][..], &["lite"][..]] {
            assert_eq!(
                err(FullHello::parse(&with_extra(&v, path))),
                bad,
                "{path:?}"
            );
        }
        let v = serde_json::to_value(&sh).unwrap();
        FullServerHello::parse(&canon(&v).unwrap()).unwrap();
        for path in [&[][..], &["lite"][..]] {
            assert_eq!(
                err(FullServerHello::parse(&with_extra(&v, path))),
                bad,
                "{path:?}"
            );
        }
        let v = serde_json::to_value(&fin).unwrap();
        Finish::parse(&canon(&v).unwrap()).unwrap();
        for path in [&[][..], &["ctx"][..]] {
            assert_eq!(err(Finish::parse(&with_extra(&v, path))), bad, "{path:?}");
        }
        let mut c = serde_json::to_value(&fin.ctx).unwrap();
        assert!(serde_json::from_value::<SecurityContext>(c.clone()).is_ok());
        c["x"] = serde_json::json!(1);
        assert!(serde_json::from_value::<SecurityContext>(c).is_err());
    }

    fn garbage_sigs(fh: &mut FullHello) {
        fh.agent_cert.sig = "00".repeat(64);
        fh.user_cert.sig = "00".repeat(64);
        for t in &mut fh.delegation {
            t.sig = "00".repeat(64);
        }
    }

    // Agent B replays a token the user issued to agent A, presenting B's own valid cert.
    #[test]
    fn token_for_agent_a_replayed_by_agent_b_is_wrong_delegate() {
        let e = env();
        let b_cert = id_cert(&e.reg, &key(6), IdentityKind::Agent);
        assert_eq!(e.token.to, e.agent_cert.id);
        let (fh, _) = full_client_hello(
            b_cert,
            e.user_cert.clone(),
            vec![e.token.clone()],
            &mut OsRng,
        );
        assert_eq!(err(server(&e, &fh)), FullError::WrongDelegate);
    }

    // exp is exclusive (now >= exp is expired); u64::MAX never expires the token itself.
    #[test]
    fn token_expiry_exact_boundary_and_max() {
        let e = env();
        for (exp, ok) in [
            (NOW, false),
            (NOW - 1, false),
            (NOW + 1, true),
            (u64::MAX, true),
        ] {
            let (mut fh, _) = hello(&e);
            fh.delegation = vec![token(&e.user, &e.agent_cert, &["echo"], exp)];
            let r = server(&e, &fh);
            if ok {
                r.unwrap();
            } else {
                assert_eq!(err(r), FullError::DelegationExpired, "exp {exp}");
            }
        }
    }

    // Scope comes from the server-verified token (PendingFull), never from the client ctx,
    // which has no scope member at all; every call is checked against the token scope.
    #[test]
    fn server_session_scope_is_the_token_scope() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let s = full_accept_finish(pending, &fin).unwrap();
        assert_eq!(s.scopes(), vec![vec!["echo".to_string()]]);
        s.check_scope("echo").unwrap();
        assert_eq!(s.check_scope("rm"), Err(FullError::ScopeDenied));
        assert_eq!(s.check_scope("*"), Err(FullError::ScopeDenied));
        // a client cannot widen scope through the ctx: no such member is accepted
        let mut v = serde_json::to_value(&fin).unwrap();
        v["ctx"]["scope"] = serde_json::json!(["*"]);
        assert!(Finish::parse(&canon(&v).unwrap()).is_err());
    }

    // A user cert from an untrusted registry whose id matches token.from: the identity check
    // rejects it (UnknownIssuer) before the delegation is looked at, even with a garbage token
    // signature; the agent cert is checked before the user cert.
    #[test]
    fn untrusted_user_registry_rejected_before_delegation() {
        let e = env();
        let evil = key(12);
        let mut u = e.user_cert.clone();
        u.registry = "evil".into();
        u.sign(&evil).unwrap();
        assert_eq!(u.id, e.token.from);
        let (mut fh, _) = hello(&e);
        fh.user_cert = u;
        let unknown = FullError::Lite(LiteError::Core(CoreError::UnknownIssuer));
        assert_eq!(err(server(&e, &fh)), unknown);
        fh.delegation[0].sig = "00".repeat(64);
        assert_eq!(err(server(&e, &fh)), unknown);
        fh.agent_cert.registry = "evil".into();
        fh.agent_cert.sign(&evil).unwrap();
        fh.user_cert.sig = "00".repeat(64);
        assert_eq!(err(server(&e, &fh)), unknown);
    }

    // Every signature garbage plus a shape error: the shape error wins, no signature error.
    #[test]
    fn shape_error_wins_over_all_garbage_signatures() {
        let e = env();
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![];
        garbage_sigs(&mut fh);
        assert_eq!(err(server(&e, &fh)), FullError::NoDelegation);
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![e.token.clone(), e.token.clone()];
        garbage_sigs(&mut fh);
        assert_eq!(err(server(&e, &fh)), FullError::MultiHopDelegation);
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![token(&e.user, &e.user_cert, &["echo"], 200)];
        garbage_sigs(&mut fh);
        assert_eq!(err(server(&e, &fh)), FullError::SelfDelegation);
        // a version error beats both a shape error and garbage signatures
        let (mut fh, _) = hello(&e);
        fh.delegation = vec![];
        garbage_sigs(&mut fh);
        fh.lite.v = 0;
        assert_eq!(
            err(server(&e, &fh)),
            FullError::Lite(LiteError::Malformed("unsupported version"))
        );
    }

    // Valid shape, garbage signatures: a signature error, in check order.
    #[test]
    fn valid_shape_with_garbage_signatures_is_a_signature_error() {
        let e = env();
        let bad_sig = FullError::Lite(LiteError::Core(CoreError::BadSignature));
        let (mut fh, _) = hello(&e);
        garbage_sigs(&mut fh);
        assert_eq!(err(server(&e, &fh)), bad_sig);
        let (mut fh, _) = hello(&e);
        fh.user_cert.sig = "00".repeat(64);
        fh.delegation[0].sig = "00".repeat(64);
        assert_eq!(err(server(&e, &fh)), bad_sig);
        let (mut fh, _) = hello(&e);
        fh.delegation[0].sig = "00".repeat(64);
        assert_eq!(err(server(&e, &fh)), FullError::BadDelegationSig);
    }

    // Nested members of the FULL wire types are strict too (certs, token, records, ctx, enums).
    #[test]
    fn unknown_member_rejected_in_nested_full_types() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let (fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let bad = FullError::Lite(LiteError::Malformed("bad handshake message"));
        let extra = |v: &Value, p: &str, k: &str, x: Value| -> Vec<u8> {
            let mut v = v.clone();
            v.pointer_mut(p).unwrap()[k] = x;
            canon(&v).unwrap()
        };
        let v = serde_json::to_value(&fh).unwrap();
        for p in ["/agent_cert", "/user_cert", "/delegation/0"] {
            let b = extra(&v, p, "x", 1.into());
            assert_eq!(err(FullHello::parse(&b)), bad, "{p}");
        }
        let b = extra(&v, "/agent_cert", "kind", "root".into());
        assert_eq!(err(FullHello::parse(&b)), bad);
        let v = serde_json::to_value(&sh).unwrap();
        assert!(!sh.lite.tool_records.is_empty());
        for p in ["/server_identity", "/lite/cert", "/lite/tool_records/0"] {
            let b = extra(&v, p, "x", 1.into());
            assert_eq!(err(FullServerHello::parse(&b)), bad, "{p}");
        }
        let v = serde_json::to_value(&fin).unwrap();
        let b = extra(&v, "/ctx", "risk", "extreme".into());
        assert_eq!(err(Finish::parse(&b)), bad);
    }
}

#[cfg(test)]
mod edge_tests_fw1_32 {
    use super::fixtures::*;
    use super::*;
    use crate::lite::session::LiteError;
    use tmcp_core::canon::{INFO_C2S, INFO_S2C, TAG_HS};
    use tmcp_core::error::Error as CE;

    fn err<T>(r: Result<T, FullError>) -> FullError {
        r.err().expect("expected an error")
    }

    // (1) The unknown-key-share attack of proofs/full.pv: agent A2 forwards the honest
    // client's LITE hello to the honest server with its OWN agent cert, user cert and
    // delegation. The server answers for A2; the honest client must not accept that.
    #[test]
    fn relay_with_another_agent_identity_fails_sig_s() {
        let e = env();
        let (fh, secret) = hello(&e);
        let a2 = id_cert(&e.reg, &key(6), IdentityKind::Agent);
        let u2 = id_cert(&e.reg, &key(7), IdentityKind::User);
        let mut fh2 = fh.clone();
        fh2.agent_cert = a2.clone();
        fh2.user_cert = u2;
        fh2.delegation = vec![token(&key(7), &a2, &["echo"], 200)];
        let (sh2, _) = server(&e, &fh2).unwrap(); // the server happily serves A2
        assert_eq!(
            err(client(&e, &fh, &secret, &sh2)),
            FullError::Lite(LiteError::Core(CE::BadSignature))
        );
        // single members swapped: the honest server's outcome is explicit per variant (the
        // client side of every variant is in edge_tests_fw1_32_tw::each_single_ext_member_*)
        let mut agent_only = fh.clone();
        agent_only.agent_cert = id_cert(&e.reg, &key(6), IdentityKind::Agent);
        assert_eq!(err(server(&e, &agent_only)), FullError::WrongDelegate);
        let mut user_only = fh.clone();
        user_only.user_cert = id_cert(&e.reg, &key(7), IdentityKind::User);
        assert_eq!(err(server(&e, &user_only)), FullError::BrokenChain);
        let mut deleg_only = fh.clone();
        deleg_only.delegation = vec![token(&e.user, &e.agent_cert, &["other"], 200)];
        let (sh3, _) = server(&e, &deleg_only).unwrap();
        assert_eq!(
            err(client(&e, &fh, &secret, &sh3)),
            FullError::Lite(LiteError::Core(CE::BadSignature))
        );
    }

    // (2) server_identity swapped for another object (same key): sig_s covers it.
    #[test]
    fn swapped_server_identity_object_fails_sig_s() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (mut sh, _) = server(&e, &fh).unwrap();
        client(&e, &fh, &secret, &sh).unwrap();
        sh.server_identity.expires_at += 1; // same id and key, different object
        sh.server_identity.sign(&e.reg).unwrap(); // a valid registry signature
        assert_eq!(
            err(client(&e, &fh, &secret, &sh)),
            FullError::Lite(LiteError::Core(CE::BadSignature))
        );
        // re-signed sig_s (what only the server could do) makes it pass again
        resign_s(&e, &fh, &mut sh);
        client(&e, &fh, &secret, &sh).unwrap();
    }

    // (6) cross-protocol: sig_c under TAG_HS and sig_s under TAG_FIN are refused.
    #[test]
    fn sig_c_under_the_hs_tag_refused() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let h = bind(&fh, &sh);
        let mut m = h.to_vec();
        m.extend_from_slice(&fin.ctx.hash());
        let body = typed_bytes(&json!({"h": to_hex(&sha256(&m))}), TAG_HS).unwrap();
        fin.sig_c = to_hex(&crypto::sign(&e.agent, &body));
        assert_eq!(err(full_accept_finish(pending, &fin)), FullError::BadFinish);
        // the server's sig_s is not a valid sig_c shape either: sign h itself under TAG_FIN
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        let body = typed_bytes(&json!({"h": to_hex(&bind(&fh, &sh))}), TAG_FIN).unwrap();
        fin.sig_c = to_hex(&crypto::sign(&e.agent, &body));
        assert_eq!(err(full_accept_finish(pending, &fin)), FullError::BadFinish);
    }

    #[test]
    fn sig_s_under_the_fin_tag_refused() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (mut sh, _) = server(&e, &fh).unwrap();
        let body = typed_bytes(&json!({"h": to_hex(&bind(&fh, &sh))}), TAG_FIN).unwrap();
        sh.lite.sig_s = to_hex(&crypto::sign(&e.w.srv, &body));
        assert_eq!(
            err(client(&e, &fh, &secret, &sh)),
            FullError::Lite(LiteError::Core(CE::BadSignature))
        );
    }

    // (3) ctx altered after sig_c: BadFinish (sig_c covers h and H(ctx)).
    #[test]
    fn ctx_altered_after_sig_c_is_bad_finish() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
        fin.ctx.risk = Risk::High;
        assert_eq!(err(full_accept_finish(pending, &fin)), FullError::BadFinish);
    }

    // (7) FULL end to end: equal keys, equal to HKDF(nc||ns, dh, INFO || h) with the FULL h,
    // and sid = hex(h[0..16]).
    #[test]
    fn full_keys_are_hkdf_with_info_and_the_full_transcript_hash() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        let s = full_accept_finish(pending, &fin).unwrap();
        let h = bind(&fh, &sh);
        assert_eq!(c.lite().sid(), to_hex(&h[..16]));
        assert_eq!(s.lite().sid(), c.lite().sid());
        let mut salt = from_hex(&fh.lite.nc).unwrap();
        salt.extend(from_hex(&sh.lite.ns).unwrap());
        let dh = crypto::x25519_shared(&secret, &pk32(&sh.lite.epk_s).unwrap()).unwrap();
        let k = |dir: &[u8]| {
            crypto::hkdf_sha256(&salt, &dh, &[dir, h.as_slice()].concat(), 32).unwrap()
        };
        assert_eq!(c.lite().k_send().to_vec(), k(INFO_C2S));
        assert_eq!(c.lite().k_recv().to_vec(), k(INFO_S2C));
        assert_eq!(
            (c.lite().k_send(), c.lite().k_recv()),
            (s.lite().k_recv(), s.lite().k_send())
        );
        // the FULL h differs from the LITE-style hash without ext
        let lite_h = crate::lite::handshake::transcript_hash(
            &fh.lite,
            sh.lite.tier,
            &sh.lite.ns,
            &sh.lite.epk_s,
            &sh.lite.cert,
            &sh.lite.tool_records,
            None,
        )
        .unwrap();
        assert_ne!(h, lite_h);
    }
}

/// FW1-32 test-writer cases: the C1 unknown-key-share attack and q7 of proofs/full.pv with
/// explicit expected outcomes per variant, transcript-bound keys, cross-tag refusal with
/// positive controls, and the FULL/LITE downgrade paths around `ext`.
#[cfg(test)]
mod edge_tests_fw1_32_tw {
    use super::fixtures::*;
    use super::*;
    use crate::lite::handshake::{finish_core, respond_core, respond_with_tier};
    use crate::lite::session::{LiteError, Session};
    use rand::rngs::{OsRng, StdRng};
    use rand::SeedableRng;
    use tmcp_core::canon::TAG_HS;
    use tmcp_core::error::Error as CE;

    const BAD_SIG: FullError = FullError::Lite(LiteError::Core(CE::BadSignature));

    fn err<T>(r: Result<T, FullError>) -> FullError {
        r.err().expect("expected an error")
    }

    /// The compromised agent A2 (key 6) and user U2 (key 7), with registry certs.
    struct Adv {
        a2k: SigningKey,
        a2: IdentityCert,
        u2k: SigningKey,
        u2: IdentityCert,
    }

    fn adv(e: &Env) -> Adv {
        let (a2k, u2k) = (key(6), key(7));
        Adv {
            a2: id_cert(&e.reg, &a2k, IdentityKind::Agent),
            u2: id_cert(&e.reg, &u2k, IdentityKind::User),
            a2k,
            u2k,
        }
    }

    /// A's hello relayed with A2's own agent cert, user cert and delegation.
    fn relayed_as_a2(fh: &FullHello, x: &Adv) -> FullHello {
        let mut r = fh.clone();
        r.agent_cert = x.a2.clone();
        r.user_cert = x.u2.clone();
        r.delegation = vec![token(&x.u2k, &x.a2, &["echo"], 200)];
        r
    }

    /// The finish an agent holding `sk` builds for the transcript of (`fh`, `sh`) without
    /// the client's ephemeral secret (sig_c needs only h and ctx).
    fn finish_as(sk: &SigningKey, fh: &FullHello, sh: &FullServerHello) -> Finish {
        let h = bind(fh, sh);
        let ctx = SecurityContext {
            sid: to_hex(&h[..16]),
            user_id: fh.user_cert.id.clone(),
            agent_id: fh.agent_cert.id.clone(),
            delegation: delegation_hashes(&fh.delegation).unwrap(),
            risk: Risk::Low,
        };
        Finish {
            sig_c: fin_sig(sk, &h, &ctx).unwrap(),
            ctx,
        }
    }

    /// A reply signed by the honest server key over ext(`signed_fh`, `signed_si`) for the
    /// LITE hello of `signed_fh`, sent with `sent_si`: models a server that accepted any
    /// variant (its acceptance checks bypassed) and an attacker swapping in transit.
    fn reply_over(
        e: &Env,
        signed_fh: &FullHello,
        signed_si: &IdentityCert,
        sent_si: &IdentityCert,
    ) -> FullServerHello {
        let ext = ext_hash(signed_fh, signed_si).unwrap();
        let (lite, _, _) = respond_core(
            &signed_fh.lite,
            Tier::Full,
            Some(&ext),
            &e.w.cert,
            &e.w.srv,
            e.w.records.clone(),
            &mut OsRng,
        )
        .unwrap();
        FullServerHello {
            lite,
            server_identity: sent_si.clone(),
        }
    }

    fn keys(s: &Session) -> [[u8; 32]; 2] {
        [*s.k_send(), *s.k_recv()]
    }

    // C1 (a): A2 relays honest A's hello with its own identity. S accepts A2; A fails at
    // sig_s; S's A2 session shares neither sid nor keys with the session A finishes.
    #[test]
    fn c1_relay_server_accepts_a2_but_a_fails_and_nothing_is_shared() {
        let e = env();
        let x = adv(&e);
        let (fh, secret) = hello(&e);
        let fh2 = relayed_as_a2(&fh, &x);
        assert_eq!(fh2.lite, fh.lite, "the relay keeps A's nc and epk_c");
        // S serves A2 and accepts A2's own finish
        let (sh2, pending2) = server(&e, &fh2).unwrap();
        let s2 = full_accept_finish(pending2, &finish_as(&x.a2k, &fh2, &sh2)).unwrap();
        assert_eq!(s2.ctx().agent_id, x.a2.id);
        assert_eq!(s2.ctx().user_id, x.u2.id);
        // the honest client A must not finish on that reply
        assert_eq!(err(client(&e, &fh, &secret, &sh2)), BAD_SIG);
        // A's honest session with S on the same hello
        let (sh1, pending1) = server(&e, &fh).unwrap();
        let (fin1, c1) = client(&e, &fh, &secret, &sh1).unwrap();
        let s1 = full_accept_finish(pending1, &fin1).unwrap();
        assert_eq!(s1.ctx().agent_id, e.agent_cert.id);
        assert_eq!(c1.lite().sid(), s1.lite().sid());
        // nothing of S's A2 session is shared with A's session
        assert_ne!(s2.lite().sid(), c1.lite().sid());
        for k in keys(s2.lite()) {
            assert!(!keys(c1.lite()).contains(&k));
        }
        // A2 cannot move A's finish onto a session S runs for A2
        let (_, pending2b) = server(&e, &fh2).unwrap();
        assert_eq!(
            err(full_accept_finish(pending2b, &fin1)),
            FullError::BadFinish
        );
    }

    // q7: ServerAcceptAgent(a, S, sid) && ClientFinish(A, S, sid) ==> a = A, over honest and
    // relay runs on one hello; the honest pair makes the check non-vacuous.
    #[test]
    fn q7_server_agent_equals_client_agent_at_every_shared_sid() {
        let e = env();
        let x = adv(&e);
        let (fh, secret) = hello(&e);
        let mut accepted: Vec<(String, String, [[u8; 32]; 2])> = Vec::new();
        let mut finished: Vec<(String, [[u8; 32]; 2])> = Vec::new();
        let mut accept = |p: PendingFull, f: &Finish| -> Result<(), FullError> {
            let s = full_accept_finish(p, f)?;
            accepted.push((
                s.ctx().agent_id.clone(),
                s.lite().sid().to_owned(),
                keys(s.lite()),
            ));
            Ok(())
        };

        // 1. honest A with S
        let (sh1, p1) = server(&e, &fh).unwrap();
        let (fin1, c1) = client(&e, &fh, &secret, &sh1).unwrap();
        finished.push((c1.lite().sid().to_owned(), keys(c1.lite())));
        accept(p1, &fin1).unwrap();

        // 2. relay as A2 (A2's agent, user and delegation): S accepts A2, A does not finish
        let fh2 = relayed_as_a2(&fh, &x);
        let (sh2, p2) = server(&e, &fh2).unwrap();
        assert_eq!(err(client(&e, &fh, &secret, &sh2)), BAD_SIG);
        accept(p2, &finish_as(&x.a2k, &fh2, &sh2)).unwrap();
        // A's finish replayed onto another A2 session: refused
        let (_, p2b) = server(&e, &fh2).unwrap();
        assert_eq!(err(accept(p2b, &fin1)), FullError::BadFinish);

        // 3. A's agent cert, but the compromised U2 delegating to A: S answers, A does not
        //    finish, and nobody can produce A's sig_c over that transcript
        let mut fh3 = fh.clone();
        fh3.user_cert = x.u2.clone();
        fh3.delegation = vec![token(&x.u2k, &e.agent_cert, &["echo"], 200)];
        let (sh3, p3) = server(&e, &fh3).unwrap();
        assert_eq!(err(client(&e, &fh, &secret, &sh3)), BAD_SIG);
        assert_eq!(err(accept(p3, &fin1)), FullError::BadFinish);
        let (_, p3b) = server(&e, &fh3).unwrap();
        assert_eq!(
            err(accept(p3b, &finish_as(&x.a2k, &fh3, &sh3))),
            FullError::BadFinish
        );

        // 4. A2 claims A's agent cert with its own key on A's own transcript: BadFinish
        let (sh4, p4) = server(&e, &fh).unwrap();
        assert_eq!(
            err(accept(p4, &finish_as(&x.a2k, &fh, &sh4))),
            FullError::BadFinish
        );

        assert_eq!(accepted.len(), 2);
        assert_eq!(finished.len(), 1);
        let mut shared = 0;
        for (a, sid, sk) in &accepted {
            for (csid, ck) in &finished {
                if sid == csid {
                    shared += 1;
                    assert_eq!(a, &e.agent_cert.id, "q7 violated at sid {sid}");
                    assert_eq!([sk[1], sk[0]], *ck, "mirrored keys at the shared sid");
                } else {
                    for k in sk {
                        assert!(!ck.contains(k), "keys shared across sids");
                    }
                }
            }
        }
        assert_eq!(shared, 1, "exactly the honest pair shares a sid");
    }

    // C1 (c): each single ext member swapped. The server's own outcome is pinned per variant;
    // independent of it, a reply signed over the swapped member never finishes for A.
    #[test]
    fn each_single_ext_member_swapped_fails_a_finish() {
        let e = env();
        let x = adv(&e);
        let (fh, secret) = hello(&e);
        // control: a reply over A's own ext finishes
        let ok = reply_over(&e, &fh, &e.server_identity, &e.server_identity);
        client(&e, &fh, &secret, &ok).unwrap();

        let mut agent = fh.clone();
        agent.agent_cert = x.a2.clone();
        let mut user = fh.clone();
        user.user_cert = x.u2.clone();
        let mut deleg = fh.clone();
        deleg.delegation = vec![token(&e.user, &e.agent_cert, &["other"], 200)];
        let variants: [(&str, &FullHello, Result<(), FullError>); 3] = [
            ("agent_cert", &agent, Err(FullError::WrongDelegate)),
            ("user_cert", &user, Err(FullError::BrokenChain)),
            ("delegation", &deleg, Ok(())),
        ];
        for (name, v, server_outcome) in variants {
            assert_eq!(server(&e, v).map(|_| ()), server_outcome, "{name}");
            let sh = reply_over(&e, v, &e.server_identity, &e.server_identity);
            assert_eq!(err(client(&e, &fh, &secret, &sh)), BAD_SIG, "{name}");
        }

        // server_identity: another valid registry cert of the same id and key
        let mut si2 = e.server_identity.clone();
        si2.expires_at -= 1;
        si2.sign(&e.reg).unwrap();
        assert_eq!(si2.id, e.server_identity.id);
        assert_eq!(si2.pk, e.server_identity.pk);
        // S itself accepts serving under si2 ...
        full_respond(
            &fh,
            &e.w.cert,
            &e.w.srv,
            e.w.records.clone(),
            &si2,
            &e.w.trust,
            NOW,
            &mut OsRng,
        )
        .unwrap();
        // ... and a reply signed over si2 finishes only when si2 is what A receives
        let sh = reply_over(&e, &fh, &si2, &si2);
        client(&e, &fh, &secret, &sh).unwrap();
        // swapped in transit, either direction
        let sh = reply_over(&e, &fh, &si2, &e.server_identity);
        assert_eq!(err(client(&e, &fh, &secret, &sh)), BAD_SIG);
        let sh = reply_over(&e, &fh, &e.server_identity, &si2);
        assert_eq!(err(client(&e, &fh, &secret, &sh)), BAD_SIG);
    }

    // m15: same dh, nc and ns; only h differs (via ext) -> different keys and sids.
    #[test]
    fn same_dh_and_nonces_different_h_give_different_keys() {
        let e = env();
        let (fh, secret) = hello(&e);
        let run = |ext: Option<&[u8; 32]>| {
            respond_core(
                &fh.lite,
                Tier::Full,
                ext,
                &e.w.cert,
                &e.w.srv,
                e.w.records.clone(),
                &mut StdRng::seed_from_u64(9),
            )
            .unwrap()
        };
        let ext = ext_hash(&fh, &e.server_identity).unwrap();
        let (a, b, c) = (run(Some(&ext)), run(Some(&[0u8; 32])), run(None));
        // same server ephemeral and nonce, hence the same dh
        for o in [&b, &c] {
            assert_eq!((&o.0.ns, &o.0.epk_s), (&a.0.ns, &a.0.epk_s));
        }
        let all = [&a, &b, &c];
        for (i, p) in all.iter().enumerate() {
            for q in &all[i + 1..] {
                assert_ne!(p.2, q.2);
                assert_ne!(p.1.sid(), q.1.sid());
                assert_ne!(p.1.k_send(), q.1.k_send());
                assert_ne!(p.1.k_recv(), q.1.k_recv());
            }
        }
        // the honest one is what the client derives
        let sh = FullServerHello {
            lite: a.0.clone(),
            server_identity: e.server_identity.clone(),
        };
        let (_, cs) = client(&e, &fh, &secret, &sh).unwrap();
        assert_eq!(cs.lite().sid(), a.1.sid());
        assert_eq!(
            (cs.lite().k_send(), cs.lite().k_recv()),
            (a.1.k_recv(), a.1.k_send())
        );
    }

    // FULL T layout pinned byte for byte: "ext" sorts between "epk_s" and "hc".
    #[test]
    fn full_transcript_bytes_are_the_documented_layout() {
        let e = env();
        let (fh, _) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let hx = |v: serde_json::Value| to_hex(&sha256(&canon(&v).unwrap()));
        let ext = hx(json!({
            "agent_cert": fh.agent_cert,
            "user_cert": fh.user_cert,
            "delegation": fh.delegation,
            "server_identity": sh.server_identity,
        }));
        let t = format!(
            concat!(
                r#"{{"epk_s":"{}","ext":"{}","hc":"{}","#,
                r#""hello":{{"epk_c":"{}","nc":"{}","tiers_offered":["full"],"v":1}},"#,
                r#""ht":"{}","ns":"{}","tier":"full"}}"#
            ),
            sh.lite.epk_s,
            ext,
            hx(serde_json::to_value(&sh.lite.cert).unwrap()),
            fh.lite.epk_c,
            fh.lite.nc,
            hx(serde_json::to_value(&sh.lite.tool_records).unwrap()),
            sh.lite.ns,
        );
        assert_eq!(sha256(t.as_bytes()), bind(&fh, &sh));
    }

    // Cross-tag both directions, with a positive control on the same digest.
    #[test]
    fn sig_c_and_sig_s_bound_to_their_tags() {
        let e = env();
        let (fh, secret) = hello(&e);
        // sig_c: same digest H(h || H(ctx)); only the tag differs
        let sign_c = |tag: &str| {
            let (sh, p) = server(&e, &fh).unwrap();
            let (mut fin, _) = client(&e, &fh, &secret, &sh).unwrap();
            let mut m = bind(&fh, &sh).to_vec();
            m.extend_from_slice(&fin.ctx.hash());
            let d = to_hex(&sha256(&m));
            let body = typed_bytes(&json!({ "h": d }), tag).unwrap();
            let literal = format!("{{\"h\":\"{d}\",\"t\":\"{tag}\"}}");
            assert_eq!(body, literal.into_bytes());
            fin.sig_c = to_hex(&crypto::sign(&e.agent, &body));
            full_accept_finish(p, &fin).map(|_| ())
        };
        assert_eq!(sign_c(TAG_FIN), Ok(()));
        assert_eq!(sign_c(TAG_HS), Err(FullError::BadFinish));
        // sig_s: same h; only the tag differs
        let sign_s = |tag: &str| {
            let (mut sh, _) = server(&e, &fh).unwrap();
            let body = typed_bytes(&json!({"h": to_hex(&bind(&fh, &sh))}), tag).unwrap();
            sh.lite.sig_s = to_hex(&crypto::sign(&e.w.srv, &body));
            client(&e, &fh, &secret, &sh).map(|_| ())
        };
        assert_eq!(sign_s(TAG_HS), Ok(()));
        assert_eq!(sign_s(TAG_FIN), Err(BAD_SIG));
    }

    // Downgrade: a genuine LITE reply to a FULL-only hello stops at the tier check.
    #[test]
    fn lite_reply_to_full_only_hello_is_tier_not_offered() {
        let e = env();
        let (fh, secret) = hello(&e);
        assert_eq!(fh.lite.tiers_offered, vec![Tier::Full]);
        let (lite, _) = respond_with_tier(
            &fh.lite,
            Tier::Lite,
            &e.w.cert,
            &e.w.srv,
            e.w.records.clone(),
            &mut OsRng,
        )
        .unwrap();
        let sh = FullServerHello {
            lite,
            server_identity: e.server_identity.clone(),
        };
        assert_eq!(
            err(client(&e, &fh, &secret, &sh)),
            FullError::Lite(LiteError::TierNotOffered)
        );
    }

    // full_finish computes ext only for a Full reply. Server included ext, tier rewritten to
    // Lite (client skips ext): fails at sig_s, before NotFull, for both offer orders.
    #[test]
    fn full_reply_rewritten_to_lite_fails_closed_at_sig_s() {
        let e = env();
        for offered in [vec![Tier::Full, Tier::Lite], vec![Tier::Lite, Tier::Full]] {
            let (mut fh, secret) = hello(&e);
            fh.lite.tiers_offered = offered.clone();
            let (mut sh, _) = server(&e, &fh).unwrap();
            assert_eq!(sh.lite.tier, Tier::Full, "{offered:?}");
            sh.lite.tier = Tier::Lite;
            assert_eq!(err(client(&e, &fh, &secret, &sh)), BAD_SIG, "{offered:?}");
        }
    }

    // ... and the reverse: server skipped ext (LITE reply), tier rewritten to Full (client
    // includes ext): fails at sig_s.
    #[test]
    fn lite_reply_rewritten_to_full_fails_closed_at_sig_s() {
        let e = env();
        let (mut fh, secret) = hello(&e);
        fh.lite.tiers_offered = vec![Tier::Full, Tier::Lite];
        let (mut lite, _) = crate::lite::handshake::respond(
            &fh.lite,
            &e.w.cert,
            &e.w.srv,
            e.w.records.clone(),
            &[Tier::Lite],
            &mut OsRng,
        )
        .unwrap();
        lite.tier = Tier::Full;
        let sh = FullServerHello {
            lite,
            server_identity: e.server_identity.clone(),
        };
        assert_eq!(err(client(&e, &fh, &secret, &sh)), BAD_SIG);
    }

    // ext is not forgeable from the LITE path: a server signature over the LITE transcript
    // (no ext) even with tier Full never verifies as FULL, and a FULL transcript never
    // verifies on the no-ext path.
    #[test]
    fn lite_path_signature_never_verifies_as_full_and_back() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (lite, _) = respond_with_tier(
            &fh.lite,
            Tier::Full,
            &e.w.cert,
            &e.w.srv,
            e.w.records.clone(),
            &mut OsRng,
        )
        .unwrap();
        let sh = FullServerHello {
            lite,
            server_identity: e.server_identity.clone(),
        };
        assert_eq!(err(client(&e, &fh, &secret, &sh)), BAD_SIG);
        // a genuine FULL reply: verifies with ext, never without
        let (sh, _) = server(&e, &fh).unwrap();
        let ext = ext_hash(&fh, &sh.server_identity).unwrap();
        let fin = |x: Option<&[u8; 32]>| {
            finish_core(
                &fh.lite,
                &secret,
                &sh.lite,
                &e.w.trust,
                &e.w.cert.server_id,
                &[],
                NOW,
                x,
            )
            .map(|(_, h)| h)
        };
        assert_eq!(fin(Some(&ext)), Ok(bind(&fh, &sh)));
        assert_eq!(fin(None), Err(LiteError::Core(CE::BadSignature)));
    }

    // No wire message can carry an "ext" member: the transcript's ext comes only from the
    // FULL certs, never from attacker-supplied JSON.
    #[test]
    fn ext_member_on_the_wire_is_rejected() {
        let e = env();
        let (fh, _) = hello(&e);
        let (sh, _) = server(&e, &fh).unwrap();
        let bad = LiteError::Malformed("bad handshake message");
        let with_ext = |v: serde_json::Value| {
            let mut v = v;
            v["ext"] = json!("00".repeat(32));
            canon(&v).unwrap()
        };
        let hv = serde_json::to_value(&fh.lite).unwrap();
        assert_eq!(Hello::parse(&with_ext(hv)).unwrap_err(), bad);
        let shv = serde_json::to_value(&sh.lite).unwrap();
        assert_eq!(ServerHello::parse(&with_ext(shv)).unwrap_err(), bad);
        let fhv = serde_json::to_value(&fh).unwrap();
        assert_eq!(
            FullHello::parse(&with_ext(fhv)).unwrap_err(),
            FullError::Lite(LiteError::Malformed("bad handshake message"))
        );
        let fshv = serde_json::to_value(&sh).unwrap();
        assert_eq!(
            FullServerHello::parse(&with_ext(fshv)).unwrap_err(),
            FullError::Lite(bad)
        );
    }
}

#[cfg(test)]
mod edge_tests_fw1_33 {
    use super::fixtures::*;
    use super::*;
    use crate::lite::session::LiteError;
    use rand::rngs::OsRng;

    const END: u64 = 170; // the minimum under test; every other input expires at 200

    fn call() -> serde_json::Value {
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}})
    }

    /// A FULL handshake where only `which` expires at END.
    fn pair_with(which: usize) -> (FullSession, FullSession) {
        let mut e = env();
        match which {
            0 => {
                e.w.cert.expires_at = END;
                e.w.cert.sign(&key(1)).unwrap();
            }
            1 => {
                e.server_identity.expires_at = END;
                e.server_identity.sign(&e.reg).unwrap();
            }
            2 => {
                e.agent_cert.expires_at = END;
                e.agent_cert.sign(&e.reg).unwrap();
            }
            3 => {
                e.user_cert.expires_at = END;
                e.user_cert.sign(&e.reg).unwrap();
            }
            _ => e.token = token(&e.user, &e.agent_cert, &["echo"], END),
        }
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        (c, full_accept_finish(pending, &fin).unwrap())
    }

    // M8: not_after is the minimum of the five inputs; each one is the minimum in turn.
    // open and seal both refuse at now >= not_after, one tick earlier both work.
    #[test]
    fn not_after_is_the_minimum_of_the_five_inputs() {
        let expired = FullError::Lite(LiteError::SessionExpired);
        for which in 0..5 {
            let (mut c, mut s) = pair_with(which);
            assert_eq!(
                (c.lite().not_after(), s.lite().not_after()),
                (END, END),
                "input {which}"
            );
            let b = c.seal(&call(), END - 1, &mut OsRng).unwrap();
            assert_eq!(s.open(&b, END - 1).unwrap(), call(), "input {which}");
            let r = json!({"jsonrpc":"2.0","id":1,"result":{}});
            let b = s.seal(&r, END - 1, &mut OsRng).unwrap();
            assert_eq!(c.open(&b, END - 1).unwrap(), r, "input {which}");
            // at not_after: seal refused on both ends ...
            assert_eq!(
                err(c.seal(&call(), END, &mut OsRng)),
                expired,
                "input {which}"
            );
            assert_eq!(err(s.seal(&r, END, &mut OsRng)), expired, "input {which}");
            // ... and a message sealed in time is refused when opened at or after not_after
            let b = c.seal(&call(), END - 1, &mut OsRng).unwrap();
            assert_eq!(err(s.open(&b, END)), expired, "input {which}");
            assert_eq!(err(s.open(&b, END + 100)), expired, "input {which}");
            // refusal burned no nonce: still opens while the session lives
            assert_eq!(s.open(&b, END - 1).unwrap(), call(), "input {which}");
        }
    }

    fn err<T>(r: Result<T, FullError>) -> FullError {
        r.err().expect("expected an error")
    }

    // all inputs equal: the session ends at 200
    #[test]
    fn not_after_without_a_lower_input_is_200() {
        let (c, s) = full_pair();
        assert_eq!((c.lite().not_after(), s.lite().not_after()), (200, 200));
    }

    // m18: a core error reaches FullError by exactly one path, through LiteError::Core.
    #[test]
    fn core_errors_map_through_lite_error() {
        let e: FullError = CoreError::Expired.into();
        assert_eq!(e, FullError::Lite(LiteError::Core(CoreError::Expired)));
    }
}

#[cfg(test)]
mod edge_tests_fw1_33_tw {
    use super::fixtures::*;
    use super::*;
    use crate::lite::session::LiteError;
    use rand::rngs::OsRng;
    use serde_json::Value;

    const EXPIRED: FullError = FullError::Lite(LiteError::SessionExpired);

    fn call() -> Value {
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}})
    }

    fn fail<T: std::fmt::Debug>(r: Result<T, FullError>) -> FullError {
        r.expect_err("expected an error")
    }

    /// Set the five session-end inputs and re-sign each (cap cert, server identity, agent
    /// cert, user cert, delegation exp).
    fn set_ends(e: &mut Env, ends: [u64; 5]) {
        e.w.cert.expires_at = ends[0];
        e.w.cert.sign(&key(1)).unwrap();
        e.server_identity.expires_at = ends[1];
        e.server_identity.sign(&e.reg).unwrap();
        e.agent_cert.expires_at = ends[2];
        e.agent_cert.sign(&e.reg).unwrap();
        e.user_cert.expires_at = ends[3];
        e.user_cert.sign(&e.reg).unwrap();
        e.token = token(&e.user, &e.agent_cert, &["echo"], ends[4]);
    }

    fn handshake(e: &Env) -> (FullSession, FullSession) {
        let (fh, secret) = hello(e);
        let (sh, pending) = server(e, &fh).unwrap();
        let (fin, c) = client(e, &fh, &secret, &sh).unwrap();
        (c, full_accept_finish(pending, &fin).unwrap())
    }

    /// Seal at `now - 1` works both ways and opens; at `end` both seal and open refuse.
    fn assert_ends_at(c: &mut FullSession, s: &mut FullSession, end: u64, why: &str) {
        assert_eq!(
            (c.lite().not_after(), s.lite().not_after()),
            (end, end),
            "{why}"
        );
        let b = c.seal(&call(), end - 1, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, end - 1).unwrap(), call(), "{why}");
        let r = json!({"jsonrpc":"2.0","id":1,"result":{}});
        let b = s.seal(&r, end - 1, &mut OsRng).unwrap();
        assert_eq!(c.open(&b, end - 1).unwrap(), r, "{why}");
        assert_eq!(fail(c.seal(&call(), end, &mut OsRng)), EXPIRED, "{why}");
        assert_eq!(fail(s.seal(&r, end, &mut OsRng)), EXPIRED, "{why}");
        let b = c.seal(&call(), end - 1, &mut OsRng).unwrap();
        assert_eq!(fail(s.open(&b, end)), EXPIRED, "{why}");
    }

    // M8: a delegation exp lower than every cert, one second after the handshake: the
    // session lives exactly one second (NOW works, NOW + 1 is refused).
    #[test]
    fn delegation_exp_just_after_the_handshake_bounds_the_session() {
        let mut e = env();
        set_ends(&mut e, [200, 200, 200, 200, NOW + 1]);
        let (mut c, mut s) = handshake(&e);
        assert_ends_at(&mut c, &mut s, NOW + 1, "delegation NOW+1");
    }

    // Order at the handshake: inputs already expired at handshake time are refused by the
    // handshake itself (the session never exists). The delegation at exp = NOW and the
    // agent/user certs at expires_at = NOW (and 0) are refused by full_respond.
    #[test]
    fn client_inputs_expired_at_handshake_are_refused_by_full_respond() {
        for end in [0, NOW] {
            let mut e = env();
            set_ends(&mut e, [200, 200, 200, 200, end]);
            let (fh, _) = hello(&e);
            assert_eq!(fail(server(&e, &fh)), FullError::DelegationExpired, "{end}");
            for which in [2, 3] {
                let mut e = env();
                let mut ends = [200; 5];
                ends[which] = end;
                set_ends(&mut e, ends);
                let (fh, _) = hello(&e);
                assert_eq!(
                    fail(server(&e, &fh)),
                    FullError::Lite(LiteError::Core(CoreError::Expired)),
                    "input {which} at {end}"
                );
            }
        }
    }

    // Order at the handshake for the server's own inputs: full_respond does not check its own
    // capability cert or identity, so the pending server session exists with not_after <= now
    // (dead on arrival); the client's full_finish refuses with Expired.
    #[test]
    fn server_inputs_expired_at_handshake_refused_by_the_client() {
        for which in [0, 1] {
            for end in [0, NOW] {
                let mut e = env();
                let mut ends = [200; 5];
                ends[which] = end;
                set_ends(&mut e, ends);
                let (fh, secret) = hello(&e);
                let (sh, pending) = server(&e, &fh).unwrap();
                assert_eq!(pending.session.not_after(), end, "input {which} at {end}");
                assert_eq!(
                    fail(client(&e, &fh, &secret, &sh)),
                    FullError::Lite(LiteError::Core(CoreError::Expired)),
                    "input {which} at {end}"
                );
            }
        }
    }

    // Equal expires_at across inputs: all five at 170, and a tie of two at the minimum.
    #[test]
    fn equal_expiries_across_inputs() {
        let mut e = env();
        set_ends(&mut e, [170; 5]);
        let (mut c, mut s) = handshake(&e);
        assert_ends_at(&mut c, &mut s, 170, "all equal");
        for (i, j) in [(0, 4), (1, 2), (2, 3), (3, 4)] {
            let mut e = env();
            let mut ends = [190; 5];
            (ends[i], ends[j]) = (170, 170);
            set_ends(&mut e, ends);
            let (mut c, mut s) = handshake(&e);
            assert_ends_at(&mut c, &mut s, 170, &format!("tie {i},{j}"));
        }
    }

    // Upper boundary: every input at u64::MAX gives not_after = u64::MAX (u64::MAX - 1 is the
    // last usable instant); a delegation at u64::MAX never raises the cert bound.
    #[test]
    fn u64_max_inputs() {
        let mut e = env();
        set_ends(&mut e, [u64::MAX; 5]);
        let (mut c, mut s) = handshake(&e);
        assert_eq!(
            (c.lite().not_after(), s.lite().not_after()),
            (u64::MAX, u64::MAX)
        );
        let m = u64::MAX - 1;
        let b = c.seal(&call(), m, &mut OsRng).unwrap();
        assert_eq!(s.open(&b, m).unwrap(), call());
        assert_eq!(fail(c.seal(&call(), u64::MAX, &mut OsRng)), EXPIRED);
        let b = c.seal(&call(), m, &mut OsRng).unwrap();
        assert_eq!(fail(s.open(&b, u64::MAX)), EXPIRED);
        let mut e = env();
        set_ends(&mut e, [200, 200, 200, 200, u64::MAX]);
        let (c, s) = handshake(&e);
        assert_eq!((c.lite().not_after(), s.lite().not_after()), (200, 200));
    }

    // P3 (proto-M8 restatement): a revoke ingested after the handshake does not end a live
    // session; it keeps working until not_after (200) and ends there. A new handshake after
    // the revoke is refused: agent or user revoked -> the server refuses; server identity
    // revoked -> the client refuses.
    #[test]
    fn revoke_ends_no_live_session_but_refuses_the_next_handshake() {
        for who in ["agent", "user", "server"] {
            let mut e = env();
            let (mut c, mut s) = handshake(&e);
            let id = match who {
                "agent" => e.agent_cert.id.clone(),
                "user" => e.user_cert.id.clone(),
                _ => e.server_identity.id.clone(),
            };
            e.w.trust.revoke(&id);
            assert!(e.w.trust.is_revoked(&id));
            // the live session: documented design, it ends at not_after, not at the revoke
            for now in [NOW, 199] {
                let b = c.seal(&call(), now, &mut OsRng).unwrap();
                assert_eq!(s.open(&b, now).unwrap(), call(), "{who} at {now}");
            }
            let b = c.seal(&call(), 199, &mut OsRng).unwrap();
            assert_eq!(fail(s.open(&b, 200)), EXPIRED, "{who}");
            assert_eq!(fail(c.seal(&call(), 200, &mut OsRng)), EXPIRED, "{who}");
            // the next handshake
            let revoked = FullError::Lite(LiteError::Core(CoreError::Revoked));
            let (fh, secret) = hello(&e);
            match who {
                "server" => {
                    let (sh, _) = server(&e, &fh).unwrap();
                    assert_eq!(fail(client(&e, &fh, &secret, &sh)), revoked, "{who}");
                }
                _ => assert_eq!(fail(server(&e, &fh)), revoked, "{who}"),
            }
        }
    }
}

#[cfg(test)]
mod edge_tests_fw1_36 {
    use super::fixtures::*;
    use super::*;

    fn pair_with_scope(scope: &[&str]) -> (FullSession, FullSession) {
        let e = env();
        let (mut fh, secret) = hello(&e);
        fh.delegation = vec![token(&e.user, &e.agent_cert, scope, 200)];
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        (c, full_accept_finish(pending, &fin).unwrap())
    }

    // M9: Debug prints the sid, the ctx and the directions, never key bytes (hex or array form).
    #[test]
    fn debug_output_redacts_key_material() {
        let (c, s) = full_pair();
        for side in [&c, &s] {
            let dbg = format!("{side:?}");
            let lite_dbg = format!("{:?}", side.lite());
            for k in [side.lite().k_send(), side.lite().k_recv()] {
                for text in [&dbg, &lite_dbg] {
                    assert!(!text.contains(&to_hex(k)), "hex key in {text}");
                    assert!(!text.contains(&format!("{k:?}")), "array key in {text}");
                    assert!(!text.to_lowercase().contains("k_send"), "{text}");
                }
            }
            assert!(dbg.contains(side.lite().sid()));
            assert!(lite_dbg.contains(side.lite().sid()));
            assert!(dbg.contains(&side.ctx().user_id));
        }
    }

    // M9: the getters return what the handshake set.
    #[test]
    fn getters_return_what_the_handshake_set() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        let s = full_accept_finish(pending, &fin).unwrap();
        let h = bind(&fh, &sh);
        for side in [&c, &s] {
            assert_eq!(side.lite().sid(), to_hex(&h[..16]));
            assert_eq!(side.ctx().sid, side.lite().sid());
            assert_eq!(side.server_id(), e.w.cert.server_id);
            assert_eq!(side.lite().server_id(), e.w.cert.server_id);
            assert_eq!(side.ctx().user_id, e.user_cert.id);
            assert_eq!(side.ctx().agent_id, e.agent_cert.id);
            assert_eq!(side.ctx_hash(), to_hex(&side.ctx().hash()));
            assert_eq!(side.lite().not_after(), 200);
        }
        assert_eq!(*c.ctx(), fin.ctx);
        assert_eq!(c.lite().k_send(), s.lite().k_recv());
    }

    // m2: scope matching is exact; "*" is a literal, not a wildcard.
    #[test]
    fn scope_is_an_exact_match() {
        let denied = Err(FullError::ScopeDenied);
        // empty scope list grants nothing
        let (c, s) = pair_with_scope(&[]);
        for side in [&c, &s] {
            assert_eq!(side.check_scope("echo"), denied);
        }
        // "*" does not grant "echo" (or anything else)
        let (c, s) = pair_with_scope(&["*"]);
        for side in [&c, &s] {
            for tool in ["echo", "rm", ""] {
                assert_eq!(side.check_scope(tool), denied, "{tool:?}");
            }
        }
        // case variants, prefixes, suffixes and padding of the one granted name
        let (c, s) = pair_with_scope(&["echo"]);
        for side in [&c, &s] {
            side.check_scope("echo").unwrap();
            for tool in [
                "Echo", "ECHO", "ech", "echo2", " echo", "echo ", "echo*", "*",
            ] {
                assert_eq!(side.check_scope(tool), denied, "{tool:?}");
            }
        }
        // a scope entry with a case or prefix variant does not grant the plain name
        for scope in ["Echo", "ech", "echo*", "ec*", " echo"] {
            let (c, _) = pair_with_scope(&[scope]);
            assert_eq!(c.check_scope("echo"), denied, "{scope:?}");
        }
    }
}

#[cfg(test)]
mod edge_tests_fw1_36_tw {
    use super::fixtures::*;
    use super::*;
    use crate::lite::session::edge_tests_fw1_36_tw::key_leak;

    fn pair_with_scope(scope: &[&str]) -> (FullSession, FullSession) {
        let e = env();
        let (mut fh, secret) = hello(&e);
        fh.delegation = vec![token(&e.user, &e.agent_cert, scope, 200)];
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        (c, full_accept_finish(pending, &fin).unwrap())
    }

    fn assert_no_leak(texts: &[String], keys: &[[u8; 32]; 2], why: &str) {
        for t in texts {
            for k in keys {
                assert_eq!(key_leak(t, k), None, "{why}: {t}");
            }
            assert!(!t.contains("k_send") && !t.contains("k_recv"), "{why}: {t}");
            assert!(!t.contains("replay"), "{why}: {t}");
        }
    }

    // M9: over several handshakes (fresh random keys each), neither PendingFull nor
    // FullSession, alone or nested in Option/Vec, prints the session keys in any form.
    #[test]
    fn full_debug_never_prints_key_bytes() {
        let e = env();
        for round in 0..8 {
            let (fh, secret) = hello(&e);
            let (sh, pending) = server(&e, &fh).unwrap();
            let keys = [*pending.session.k_send(), *pending.session.k_recv()];
            let why = format!("round {round}");
            assert_no_leak(
                &[
                    format!("{pending:?}"),
                    format!("{pending:#?}"),
                    format!("{:?}", Some(&pending)),
                ],
                &keys,
                &why,
            );
            let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
            let s = full_accept_finish(pending, &fin).unwrap();
            assert_eq!([*c.lite().k_recv(), *c.lite().k_send()], keys);
            assert_no_leak(
                &[
                    format!("{c:?}"),
                    format!("{s:#?}"),
                    format!("{:?}", Some(&c)),
                    format!("{:#?}", vec![&c, &s]),
                    format!("{:?}", (Some(&s), vec![Some(&c)])),
                ],
                &keys,
                &why,
            );
        }
    }

    // M9 (the replay window): after traffic, the FULL Debug carries none of the seen nonces.
    #[test]
    fn full_debug_never_prints_the_replay_window() {
        let (mut c, mut s) = full_pair();
        let m = serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}});
        let mut nonces = Vec::new();
        for _ in 0..4 {
            let b = c.seal(&m, NOW, &mut rand::rngs::OsRng).unwrap();
            let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
            nonces.push(v["tmcp"]["nonce"].as_str().unwrap().to_owned());
            s.open(&b, NOW).unwrap();
        }
        for t in [format!("{s:?}"), format!("{s:#?}")] {
            for n in &nonces {
                assert!(!t.to_lowercase().contains(n), "nonce {n} in {t}");
            }
        }
    }

    // m2: exact match means no Unicode normalisation, no NUL or whitespace trimming, no
    // case folding and no confusable folding; "" is an ordinary name.
    #[test]
    fn scope_exact_match_unicode_nul_and_empty() {
        let denied = Err(FullError::ScopeDenied);
        let nfc = "caf\u{e9}";
        let nfd = "cafe\u{301}";
        let cases: [(&[&str], &[&str], &[&str]); 7] = [
            // (scope, granted, denied)
            (&[nfc], &[nfc], &[nfd, "cafe", "CAF\u{c9}"]),
            (&[nfd], &[nfd], &[nfc, "cafe"]),
            (
                &["echo"],
                &["echo"],
                &[
                    "echo\0",
                    "\0echo",
                    "echo\n",
                    "echo\t",
                    "echo\u{200b}",
                    "\u{feff}echo",
                    "\u{ff45}\u{ff43}\u{ff48}\u{ff4f}", // fullwidth
                    "\u{435}cho",                       // Cyrillic e
                    "",
                ],
            ),
            (&["echo\0"], &["echo\0"], &["echo", ""]),
            (&[""], &[""], &["echo", "*", " "]),
            (&["echo", ""], &["echo", ""], &["*", "rm"]),
            (&["*", ""], &["*", ""], &["echo", "rm"]),
        ];
        for (scope, granted, refused) in cases {
            let (c, s) = pair_with_scope(scope);
            for side in [&c, &s] {
                // the scope is the signed token's scope, verbatim: nothing added or folded
                let want: Vec<Vec<String>> = vec![scope.iter().map(|x| x.to_string()).collect()];
                assert_eq!(side.scopes(), want.as_slice(), "{scope:?}");
                for t in granted {
                    assert_eq!(side.check_scope(t), Ok(()), "{scope:?} grants {t:?}");
                }
                for t in refused {
                    assert_eq!(side.check_scope(t), denied, "{scope:?} denies {t:?}");
                }
            }
        }
    }

    // m2: with several scope lists a tool must be in every one; an empty list or a list
    // holding only "" vetoes every other name.
    #[test]
    fn scope_every_list_must_name_the_tool() {
        let e = env();
        let (fh, secret) = hello(&e);
        let s = |scopes: Vec<Vec<&str>>| {
            let (sh, pending) = server(&e, &fh).unwrap();
            let (fin, _) = client(&e, &fh, &secret, &sh).unwrap();
            let scopes = scopes
                .into_iter()
                .map(|l| l.into_iter().map(String::from).collect())
                .collect();
            FullSession::new(pending.session, fin.ctx, scopes)
        };
        let denied = Err(FullError::ScopeDenied);
        assert_eq!(s(vec![vec!["echo"], vec![""]]).check_scope("echo"), denied);
        assert_eq!(s(vec![vec!["echo"], vec![]]).check_scope("echo"), denied);
        assert_eq!(s(vec![vec!["*"], vec!["echo"]]).check_scope("echo"), denied);
        assert_eq!(
            s(vec![vec!["echo", ""], vec!["echo"]]).check_scope(""),
            denied
        );
        assert_eq!(s(vec![vec![]]).check_scope(""), denied);
        assert_eq!(s(vec![]).check_scope(""), denied);
        s(vec![vec!["echo", ""], vec!["echo"]])
            .check_scope("echo")
            .unwrap();
        s(vec![vec![""], vec![""]]).check_scope("").unwrap();
    }

    // M9: the public getters agree with the session; server_id is the capability cert's
    // server and ctx is the finished ctx, on both sides.
    #[test]
    fn public_getters_match_the_handshake() {
        let e = env();
        let (fh, secret) = hello(&e);
        let (sh, pending) = server(&e, &fh).unwrap();
        let (fin, c) = client(&e, &fh, &secret, &sh).unwrap();
        let s = full_accept_finish(pending, &fin).unwrap();
        for side in [&c, &s] {
            assert_eq!(side.server_id(), e.w.cert.server_id);
            assert_eq!(side.server_id(), side.lite().server_id());
            assert_eq!(side.ctx(), &fin.ctx);
            assert_eq!(side.ctx().sid, side.lite().sid());
        }
    }
}
