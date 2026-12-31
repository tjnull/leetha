/// Wire protocol matching the Python side:
/// 4 bytes: packet length (u32 big-endian)
/// 8 bytes: timestamp nanoseconds (i64 big-endian)
/// 4 bytes: interface index (u32 big-endian)
/// N bytes: raw packet

pub const HEADER_SIZE: usize = 16;

pub fn serialize_frame(packet: &[u8], timestamp_ns: i64, iface_index: u32) -> Vec<u8> {
    let pkt_len = packet.len() as u32;
    let mut buf = Vec::with_capacity(HEADER_SIZE + packet.len());
    buf.extend_from_slice(&pkt_len.to_be_bytes());
    buf.extend_from_slice(&timestamp_ns.to_be_bytes());
    buf.extend_from_slice(&iface_index.to_be_bytes());
    buf.extend_from_slice(packet);
    buf
}

/// The receiver already decodes concatenated length-prefixed frames.
/// 32 frames at the 16 KiB snaplen fit within the 1 MiB message limit.
pub async fn frame_batch(
    mut first: Vec<u8>,
    rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
) -> Vec<u8> {
    use tokio::time::{timeout_at, Duration, Instant};
    let deadline = Instant::now() + Duration::from_millis(2);
    for _ in 1..32 {
        match timeout_at(deadline, rx.recv()).await {
            Ok(Some(next)) => first.extend_from_slice(&next),
            _ => break,
        }
    }
    first
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn batch_preserves_headers_and_leaves_excess_queued() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(40);
        let frames: Vec<_> = (0..33).map(|n| serialize_frame(&[n], n as i64, 1)).collect();
        for frame in &frames[1..] {
            tx.send(frame.clone()).await.unwrap();
        }
        let bytes = frame_batch(frames[0].clone(), &mut rx).await;
        assert_eq!(bytes, frames[..32].concat());
        assert_eq!(rx.try_recv().unwrap(), frames[32]);
        let single = frame_batch(frames[0].clone(), &mut rx).await;
        assert_eq!(single, frames[0]);
    }

    #[test]
    fn test_serialize_frame_header_size() {
        let frame = serialize_frame(b"hello", 1000, 0);
        assert_eq!(frame.len(), HEADER_SIZE + 5);
    }

    #[test]
    fn test_serialize_frame_round_trip() {
        let pkt = vec![0xffu8; 60];
        let ts: i64 = 1_700_000_000_000_000_000;
        let frame = serialize_frame(&pkt, ts, 2);

        let pkt_len = u32::from_be_bytes(frame[0..4].try_into().unwrap());
        let ts_back = i64::from_be_bytes(frame[4..12].try_into().unwrap());
        let idx = u32::from_be_bytes(frame[12..16].try_into().unwrap());

        assert_eq!(pkt_len, 60);
        assert_eq!(ts_back, ts);
        assert_eq!(idx, 2);
        assert_eq!(&frame[16..], &pkt[..]);
    }
}
