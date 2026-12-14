//! Bounded drop-tail FIFO used for every egress port.

use crate::ports::PortId;
use std::collections::VecDeque;

/// A packet copy waiting for (or undergoing) transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueuedPacket {
    /// Arrival index of the original packet.
    pub packet: u32,
    /// Copy number (flooding); 0 for unicast.
    pub copy: u8,
    /// Index of the frame bytes in the workload.
    pub frame: u32,
    /// Frame length in bytes (without wire overhead).
    pub len: u32,
    pub ingress: PortId,
    /// When the last bit arrived at the ingress port.
    pub arrival_ps: u64,
}

/// A FIFO with a packet limit and an optional byte limit.
///
/// [`BoundedFifo::try_push`] is the only way in, and it refuses any packet that
/// would take the queue past either limit, so the limits hold by construction.
#[derive(Debug, Clone)]
pub struct BoundedFifo {
    buf: VecDeque<QueuedPacket>,
    bytes: u64,
    cap_packets: u32,
    cap_bytes: Option<u64>,
}

impl BoundedFifo {
    pub fn new(cap_packets: u32, cap_bytes: Option<u64>) -> Self {
        BoundedFifo {
            buf: VecDeque::with_capacity((cap_packets as usize).min(4096)),
            bytes: 0,
            cap_packets,
            cap_bytes,
        }
    }

    /// Appends `p` if both limits allow it; otherwise hands it back (drop-tail).
    pub fn try_push(&mut self, p: QueuedPacket) -> Result<(), QueuedPacket> {
        if self.buf.len() >= self.cap_packets as usize {
            return Err(p);
        }
        if let Some(cap) = self.cap_bytes {
            if self.bytes + u64::from(p.len) > cap {
                return Err(p);
            }
        }
        self.bytes += u64::from(p.len);
        self.buf.push_back(p);
        debug_assert!(self.buf.len() <= self.cap_packets as usize);
        Ok(())
    }

    pub fn pop(&mut self) -> Option<QueuedPacket> {
        let p = self.buf.pop_front()?;
        self.bytes -= u64::from(p.len);
        Some(p)
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn cap_packets(&self) -> u32 {
        self.cap_packets
    }

    pub fn cap_bytes(&self) -> Option<u64> {
        self.cap_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkt(i: u32, len: u32) -> QueuedPacket {
        QueuedPacket {
            packet: i,
            copy: 0,
            frame: 0,
            len,
            ingress: 0,
            arrival_ps: 0,
        }
    }

    #[test]
    fn packet_limit_and_fifo() {
        let mut q = BoundedFifo::new(3, None);
        for i in 0..3 {
            q.try_push(pkt(i, 100)).unwrap();
        }
        assert_eq!(q.try_push(pkt(3, 100)).unwrap_err().packet, 3);
        assert_eq!(q.len(), 3);
        assert_eq!(q.bytes(), 300);
        assert_eq!(q.pop().unwrap().packet, 0);
        q.try_push(pkt(4, 100)).unwrap();
        let order: Vec<u32> = std::iter::from_fn(|| q.pop()).map(|p| p.packet).collect();
        assert_eq!(order, vec![1, 2, 4]);
        assert_eq!(q.bytes(), 0);
    }

    #[test]
    fn byte_limit() {
        let mut q = BoundedFifo::new(100, Some(250));
        q.try_push(pkt(0, 100)).unwrap();
        q.try_push(pkt(1, 100)).unwrap();
        assert!(q.try_push(pkt(2, 100)).is_err());
        q.try_push(pkt(3, 50)).unwrap();
        assert_eq!(q.bytes(), 250);
    }
}
