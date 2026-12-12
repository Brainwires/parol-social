//! `Connection` adapter that lets gossip/mesh code push CBOR frames
//! back out over an existing relay WebSocket.

use async_trait::async_trait;
use axum::extract::ws::Message;
use rtci_chat_transport::{Connection, TransportError};

use crate::outbound::{Outbound, SendError};

/// Bridges a WebSocket peer's outbound queue to the `Connection` trait so the
/// PeerManager/gossip protocol can push CBOR gossip messages out over the
/// existing relay WebSocket channels.
pub struct WsConnection {
    pub tx: Outbound,
}

#[async_trait]
impl Connection for WsConnection {
    async fn send(&self, data: &[u8]) -> Result<(), TransportError> {
        let hex_data = hex::encode(data);
        let msg = serde_json::json!({
            "type": "gossip",
            "payload": hex_data,
            "from": ""
        })
        .to_string();
        match self.tx.send(Message::Text(msg.into())) {
            Ok(()) => Ok(()),
            // A gossip frame to a client that does not read: dropped, like a lost datagram
            // (RCP-001-MUST-093); the socket is closed by its owner after a run of drops.
            Err(SendError::Dropped) => {
                tracing::debug!("gossip frame dropped: client outbound queue full");
                Ok(())
            }
            Err(SendError::Closed) => Err(TransportError::ConnectionClosed),
        }
    }

    async fn recv(&self) -> Result<Vec<u8>, TransportError> {
        // The relay server is push-based, not pull-based.
        // Gossip messages arrive via handle_socket, not via recv().
        Err(TransportError::NotAvailable(
            "relay uses push-based messaging".into(),
        ))
    }

    async fn close(&self) -> Result<(), TransportError> {
        Ok(())
    }

    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        None
    }
}
