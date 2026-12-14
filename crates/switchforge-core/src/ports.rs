//! Port identifiers and compact port sets.

use std::fmt;

/// Maximum number of ports on one switch.
pub const MAX_PORTS: usize = 16;

/// A port number in `0..MAX_PORTS`.
pub type PortId = u8;

/// A set of ports stored as a 16-bit mask. Iteration is always in ascending port order.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct PortSet(u16);

impl PortSet {
    pub const EMPTY: PortSet = PortSet(0);

    pub fn from_bits(bits: u16) -> Self {
        PortSet(bits)
    }

    pub fn bits(self) -> u16 {
        self.0
    }

    /// Inserts `port`. Panics in debug builds if `port >= MAX_PORTS`; callers validate first.
    pub fn insert(&mut self, port: PortId) {
        debug_assert!((port as usize) < MAX_PORTS);
        self.0 |= 1u16 << (port as u32 % MAX_PORTS as u32);
    }

    pub fn remove(&mut self, port: PortId) {
        if (port as usize) < MAX_PORTS {
            self.0 &= !(1u16 << port);
        }
    }

    pub fn contains(self, port: PortId) -> bool {
        (port as usize) < MAX_PORTS && self.0 & (1u16 << port) != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn len(self) -> usize {
        self.0.count_ones() as usize
    }

    pub fn intersection(self, other: PortSet) -> PortSet {
        PortSet(self.0 & other.0)
    }

    pub fn without(self, port: PortId) -> PortSet {
        let mut s = self;
        s.remove(port);
        s
    }

    /// Ports in ascending order.
    pub fn iter(self) -> impl Iterator<Item = PortId> {
        (0..MAX_PORTS as u8).filter(move |p| self.contains(*p))
    }

    pub fn to_vec(self) -> Vec<PortId> {
        self.iter().collect()
    }
}

impl FromIterator<PortId> for PortSet {
    fn from_iter<T: IntoIterator<Item = PortId>>(iter: T) -> Self {
        let mut s = PortSet::EMPTY;
        for p in iter {
            s.insert(p);
        }
        s
    }
}

impl fmt::Debug for PortSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_ops() {
        let s: PortSet = [3, 0, 15, 3].into_iter().collect();
        assert_eq!(s.to_vec(), vec![0, 3, 15]);
        assert_eq!(s.len(), 3);
        assert!(s.contains(15));
        assert!(!s.contains(16));
        assert_eq!(s.without(3).to_vec(), vec![0, 15]);
    }
}
