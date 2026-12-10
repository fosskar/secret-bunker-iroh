//! Client: connects to a bunker by EndpointId and issues requests.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use tokio::time::timeout;
use zeroize::Zeroize;

use crate::proto::{self, Request, Response};

const CLOSE_TIMEOUT: Duration = Duration::from_millis(100);

pub struct Client {
    endpoint: Endpoint,
    conn: iroh::endpoint::Connection,
}

impl Client {
    /// Connect using the n0 preset (relays + DNS/pkarr lookup, so a bare
    /// EndpointId works across NATs) plus mDNS lookup (resolve-only) for
    /// bunkers on the local network with no internet at all. Honors
    /// `IROH_RELAY_URL` / `IROH_RELAY_ACCESS_TOKEN` when set.
    pub async fn connect(secret: SecretKey, addr: impl Into<EndpointAddr>) -> Result<Self> {
        let relay = crate::transport::relay_mode_from_env()?;
        Self::connect_with_relay(secret, addr, relay).await
    }

    /// Connect with an explicit optional [`RelayMode`] override (`None` keeps
    /// n0's default public relays).
    pub async fn connect_with_relay(
        secret: SecretKey,
        addr: impl Into<EndpointAddr>,
        relay: Option<RelayMode>,
    ) -> Result<Self> {
        let mut builder = crate::transport::endpoint_builder(presets::N0)
            .secret_key(secret)
            .address_lookup(MdnsAddressLookup::builder().advertise(false));
        if let Some(mode) = relay {
            builder = builder.relay_mode(mode);
        }
        let endpoint = builder.bind().await.context("binding client endpoint")?;
        Self::with_endpoint(endpoint, addr).await
    }

    /// Connect over an existing endpoint (used by tests and embedders).
    pub async fn with_endpoint(endpoint: Endpoint, addr: impl Into<EndpointAddr>) -> Result<Self> {
        let conn = endpoint
            .connect(addr, proto::ALPN)
            .await
            .context("connecting to bunker")?;
        Ok(Client { endpoint, conn })
    }

    /// One request per bidirectional stream. The encode/decode buffers may
    /// carry secret plaintext (Put and Secret), so they are scrubbed once
    /// used.
    pub async fn request(&self, req: &Request) -> Result<Response> {
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .context("opening request stream")?;
        let mut encoded = proto::encode(req)?;
        let sent = send.write_all(&encoded).await;
        encoded.zeroize();
        sent.context("sending request")?;
        send.finish().context("finishing request stream")?;
        let mut bytes = recv
            .read_to_end(proto::MAX_MSG)
            .await
            .context("reading response")?;
        let response = proto::decode(&bytes).context("decoding response");
        bytes.zeroize();
        response
    }

    /// Sends many requests in few round trips. The replies come in the
    /// order of the requests.
    pub async fn batch(&self, requests: &[Request]) -> Result<Vec<Response>> {
        let mut responses = Vec::with_capacity(requests.len());
        for chunk in requests.chunks(proto::MAX_BATCH) {
            match self.request(&Request::Batch(chunk.to_vec())).await? {
                Response::Batch(replies) if replies.len() == chunk.len() => {
                    responses.extend(replies);
                }
                _ => bail!("batch: unexpected reply from the bunker (is it too old?)"),
            }
        }
        Ok(responses)
    }

    pub async fn close(self) {
        self.conn.close(0u32.into(), b"done");
        // All replies are in, so the close only lets the bunker free the
        // connection early. Waiting for its acknowledgement can take
        // seconds, which a command that runs once should not spend.
        let _ = timeout(CLOSE_TIMEOUT, self.endpoint.close()).await;
    }
}
