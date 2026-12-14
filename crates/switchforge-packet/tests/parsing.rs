//! Ethernet / IPv4 / TCP / UDP parsing, including malformed and truncated input.

use std::net::Ipv4Addr;
use switchforge_packet::*;

fn mac(s: &str) -> MacAddr {
    s.parse().unwrap()
}

fn opts() -> ParseOptions {
    ParseOptions::default()
}

fn lax() -> ParseOptions {
    ParseOptions {
        min_frame_len: 14,
        ..ParseOptions::default()
    }
}

fn tcp_frame(payload: usize) -> Vec<u8> {
    build_ipv4_frame(
        mac("02:00:00:00:00:02"),
        mac("02:00:00:00:00:01"),
        &Ipv4Spec::new(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 1, 2)),
        &L4Spec::Tcp {
            src_port: 12345,
            dst_port: 443,
            flags: 0x12,
        },
        payload,
    )
    .unwrap()
}

fn udp_frame(payload: usize) -> Vec<u8> {
    build_ipv4_frame(
        mac("02:00:00:00:00:02"),
        mac("02:00:00:00:00:01"),
        &Ipv4Spec::new(Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 1, 2)),
        &L4Spec::Udp {
            src_port: 5353,
            dst_port: 53,
        },
        payload,
    )
    .unwrap()
}

/// Recomputes the IPv4 header checksum after a test edits the header.
fn fix_ip_checksum(f: &mut [u8]) {
    let ihl = usize::from(f[14] & 0x0f) * 4;
    f[24] = 0;
    f[25] = 0;
    let c = internet_checksum(&f[14..14 + ihl.min(f.len() - 14)]);
    f[24..26].copy_from_slice(&c.to_be_bytes());
}

fn err_kind(f: &[u8], o: &ParseOptions) -> &'static str {
    parse(f, o).expect_err("frame should be rejected").kind()
}

#[test]
fn parses_tcp_frame_fields() {
    let f = tcp_frame(100);
    let p = parse(&f, &opts()).unwrap();
    assert_eq!(p.frame_len, 14 + 20 + 20 + 100);
    assert_eq!(p.ethernet.dst, mac("02:00:00:00:00:02"));
    assert_eq!(p.ethernet.src, mac("02:00:00:00:00:01"));
    assert_eq!(p.ethernet.ethertype, ETHERTYPE_IPV4);
    let Network::Ipv4 { header, transport } = p.network else {
        panic!("not IPv4")
    };
    assert_eq!(header.ihl, 5);
    assert_eq!(header.total_length, 140);
    assert_eq!(header.ttl, 64);
    assert_eq!(header.protocol, IPPROTO_TCP);
    assert_eq!(header.src, Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(header.dst, Ipv4Addr::new(10, 0, 1, 2));
    assert!(!header.is_fragment());
    let Transport::Tcp(t) = transport else {
        panic!("not TCP")
    };
    assert_eq!((t.src_port, t.dst_port), (12345, 443));
    assert_eq!(t.data_offset, 5);
    assert_eq!(t.flags, 0x12);
    assert_eq!(t.seq, 1);
    let fields = p.fields();
    assert_eq!(fields.ip_proto, Some(6));
    assert_eq!(fields.src_port, Some(12345));
    assert_eq!(fields.dst_port, Some(443));
}

#[test]
fn parses_udp_frame_fields() {
    let f = udp_frame(10);
    let p = parse(&f, &opts()).unwrap();
    // 14 + 20 + 8 + 10 = 52, padded to 60.
    assert_eq!(f.len(), 60);
    let Network::Ipv4 { header, transport } = p.network else {
        panic!()
    };
    assert_eq!(header.total_length, 38);
    let Transport::Udp(u) = transport else {
        panic!("not UDP")
    };
    assert_eq!((u.src_port, u.dst_port, u.length), (5353, 53, 18));
    let fields = p.fields();
    assert_eq!(fields.src_ip, Some(Ipv4Addr::new(192, 168, 1, 1)));
    assert_eq!(fields.dst_port, Some(53));
}

#[test]
fn builder_checksums_verify() {
    for f in [tcp_frame(0), tcp_frame(1001), udp_frame(0), udp_frame(333)] {
        assert_eq!(internet_checksum(&f[14..34]), 0, "IPv4 header checksum");
        // L4 checksum over pseudo-header + segment must verify to zero.
        let tl = usize::from(u16::from_be_bytes([f[16], f[17]]));
        let seg = &f[34..14 + tl];
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&f[26..34]);
        pseudo.push(0);
        pseudo.push(f[23]);
        pseudo.extend_from_slice(&(seg.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(seg);
        assert_eq!(internet_checksum(&pseudo), 0, "L4 checksum");
    }
}

#[test]
fn non_ipv4_ethertypes_are_l2_only() {
    for et in [ETHERTYPE_ARP, ETHERTYPE_IPV6, 0x88cc] {
        let f = build_ethernet_frame(MacAddr::BROADCAST, mac("02:00:00:00:00:01"), et, &[1, 2, 3]);
        let p = parse(&f, &opts()).unwrap();
        assert_eq!(p.network, Network::Other);
        let fields = p.fields();
        assert_eq!(fields.ethertype, et);
        assert_eq!(
            (fields.src_ip, fields.ip_proto, fields.dst_port),
            (None, None, None)
        );
    }
}

#[test]
fn other_ip_protocols_have_no_ports() {
    let f = build_ipv4_frame(
        mac("02:00:00:00:00:02"),
        mac("02:00:00:00:00:01"),
        &Ipv4Spec::new(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(2, 2, 2, 2)),
        &L4Spec::Raw {
            protocol: IPPROTO_ICMP,
        },
        8,
    )
    .unwrap();
    let p = parse(&f, &opts()).unwrap();
    let Network::Ipv4 { transport, .. } = p.network else {
        panic!()
    };
    assert_eq!(transport, Transport::Other);
    assert_eq!(p.fields().ip_proto, Some(1));
    assert_eq!(p.fields().src_port, None);
}

#[test]
fn ipv4_options_and_tcp_options_are_skipped() {
    // Build a frame with IHL=6 (4 bytes of options) and TCP data offset 6.
    let mut ip = vec![
        0x46, 0, 0, 0, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 1, 1, 1, 0,
    ];
    let mut tcp = vec![0u8; 24];
    tcp[0..2].copy_from_slice(&1000u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&2000u16.to_be_bytes());
    tcp[12] = 6 << 4;
    let total = (ip.len() + tcp.len()) as u16;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip.extend_from_slice(&tcp);
    let mut f = build_ethernet_frame(
        mac("02:00:00:00:00:02"),
        mac("02:00:00:00:00:01"),
        0x0800,
        &ip,
    );
    fix_ip_checksum(&mut f);
    let p = parse(&f, &opts()).unwrap();
    let Network::Ipv4 {
        header,
        transport: Transport::Tcp(t),
    } = p.network
    else {
        panic!()
    };
    assert_eq!(header.header_len(), 24);
    assert_eq!(t.data_offset, 6);
    assert_eq!((t.src_port, t.dst_port), (1000, 2000));
}

#[test]
fn ethernet_padding_after_ipv4_is_accepted() {
    let f = udp_frame(0); // 42 bytes of real data, 18 bytes of padding
    assert_eq!(f.len(), 60);
    assert!(parse(&f, &opts()).is_ok());
}

#[test]
fn frame_length_limits() {
    assert_eq!(err_kind(&[], &opts()), "ethernet_truncated");
    assert_eq!(err_kind(&[0u8; 13], &opts()), "ethernet_truncated");
    let short = &udp_frame(0)[..42];
    assert_eq!(err_kind(short, &opts()), "frame_too_short");
    assert!(parse(short, &lax()).is_ok());
    let big = tcp_frame(9216);
    assert_eq!(err_kind(&big, &opts()), "frame_too_long");
    let exact = tcp_frame(9216 - 54);
    assert_eq!(exact.len(), 9216);
    assert!(parse(&exact, &opts()).is_ok());
}

#[test]
fn unsupported_ethertypes() {
    for et in [0x0000, 0x05dc, 0x05ff, 0x8100, 0x88a8, 0x9100] {
        let f = build_ethernet_frame(MacAddr::BROADCAST, MacAddr::ZERO, et, &[]);
        assert_eq!(err_kind(&f, &opts()), "unsupported_ethertype", "0x{et:04x}");
    }
    let f = build_ethernet_frame(MacAddr::BROADCAST, MacAddr::ZERO, 0x0600, &[]);
    assert!(parse(&f, &opts()).is_ok());
}

#[test]
fn ipv4_header_errors() {
    // Truncated: EtherType IPv4 with < 20 bytes after the Ethernet header.
    let mut f = tcp_frame(0);
    f.truncate(14 + 19);
    assert_eq!(err_kind(&f, &lax()), "ipv4_truncated");

    let mut f = tcp_frame(0);
    f[14] = 0x65;
    assert_eq!(err_kind(&f, &opts()), "ipv4_bad_version");

    for ihl in 0..5u8 {
        let mut f = tcp_frame(0);
        f[14] = 0x40 | ihl;
        assert_eq!(err_kind(&f, &opts()), "ipv4_bad_ihl");
    }

    // IHL = 15 (60 bytes) with fewer bytes available.
    let mut f = tcp_frame(0);
    f[14] = 0x4f;
    f.truncate(14 + 40);
    assert_eq!(err_kind(&f, &lax()), "ipv4_header_truncated");

    // Total length shorter than the header, and longer than the frame.
    let mut f = tcp_frame(0);
    f[16..18].copy_from_slice(&19u16.to_be_bytes());
    fix_ip_checksum(&mut f);
    assert_eq!(err_kind(&f, &opts()), "ipv4_bad_total_length");
    let mut f = tcp_frame(0);
    let too_long = (f.len() - 14 + 1) as u16;
    f[16..18].copy_from_slice(&too_long.to_be_bytes());
    fix_ip_checksum(&mut f);
    assert_eq!(err_kind(&f, &opts()), "ipv4_bad_total_length");

    // Checksum mismatch, and the option that disables the check.
    let mut f = tcp_frame(0);
    f[22] ^= 0x01; // TTL changed without fixing the checksum
    match parse(&f, &opts()) {
        Err(ParseError::Ipv4BadChecksum { stored, computed }) => assert_ne!(stored, computed),
        other => panic!("expected checksum error, got {other:?}"),
    }
    let no_verify = ParseOptions {
        verify_ipv4_checksum: false,
        ..opts()
    };
    assert!(parse(&f, &no_verify).is_ok());
}

#[test]
fn tcp_header_errors() {
    // IPv4 total length leaves only 19 bytes of TCP.
    let mut f = tcp_frame(0);
    f[16..18].copy_from_slice(&39u16.to_be_bytes());
    fix_ip_checksum(&mut f);
    assert_eq!(err_kind(&f, &opts()), "tcp_truncated");

    for doff in 0..5u8 {
        let mut f = tcp_frame(10);
        f[14 + 20 + 12] = doff << 4;
        assert_eq!(err_kind(&f, &opts()), "tcp_bad_data_offset");
    }

    let mut f = tcp_frame(10);
    f[14 + 20 + 12] = 15 << 4; // 60-byte header, 30 bytes available
    assert_eq!(err_kind(&f, &opts()), "tcp_header_truncated");
}

#[test]
fn udp_header_errors() {
    let mut f = udp_frame(0);
    f[16..18].copy_from_slice(&27u16.to_be_bytes()); // 7 bytes of UDP
    fix_ip_checksum(&mut f);
    assert_eq!(err_kind(&f, &opts()), "udp_truncated");

    let mut f = udp_frame(10);
    f[14 + 20 + 4..14 + 20 + 6].copy_from_slice(&7u16.to_be_bytes());
    assert_eq!(err_kind(&f, &opts()), "udp_bad_length");

    let mut f = udp_frame(10);
    f[14 + 20 + 4..14 + 20 + 6].copy_from_slice(&19u16.to_be_bytes()); // payload is 18
    assert_eq!(err_kind(&f, &opts()), "udp_bad_length");
}

#[test]
fn fragments() {
    // Non-initial fragment: no transport header is read even if the bytes are garbage.
    let mut f = udp_frame(20);
    f[20..22].copy_from_slice(&0x0010u16.to_be_bytes()); // offset 16*8
    f[14 + 20 + 4..14 + 20 + 6].copy_from_slice(&0u16.to_be_bytes()); // would be a bad UDP length
    fix_ip_checksum(&mut f);
    let p = parse(&f, &opts()).unwrap();
    let Network::Ipv4 { header, transport } = p.network else {
        panic!()
    };
    assert!(header.is_fragment());
    assert_eq!(transport, Transport::NonInitialFragment);
    assert_eq!(p.fields().src_port, None);

    // First fragment (MF set): the UDP length may exceed this fragment's payload.
    let mut f = udp_frame(20);
    f[20..22].copy_from_slice(&0x2000u16.to_be_bytes());
    f[14 + 20 + 4..14 + 20 + 6].copy_from_slice(&1000u16.to_be_bytes());
    fix_ip_checksum(&mut f);
    let p = parse(&f, &opts()).unwrap();
    assert_eq!(p.fields().dst_port, Some(53));
}

/// Tiny xorshift for fuzz-style tests (kept local so this crate has no dependencies).
struct XorShift(u64);
impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn every_truncation_is_rejected_or_parsed_without_panicking() {
    for f in [tcp_frame(40), udp_frame(40), tcp_frame(0)] {
        for cut in 0..=f.len() {
            let prefix = &f[..cut];
            let r = parse(prefix, &lax());
            if let Ok(p) = r {
                assert_eq!(p.frame_len, cut);
            }
        }
    }
}

#[test]
fn random_mutations_never_panic_and_never_modify_input() {
    let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
    let seeds = [tcp_frame(64), udp_frame(64), tcp_frame(0)];
    let mut parsed = 0;
    for i in 0..200_000 {
        let mut f = seeds[i % seeds.len()].clone();
        let n = 1 + rng.next() % 4;
        for _ in 0..n {
            let at = (rng.next() as usize) % f.len();
            f[at] = rng.next() as u8;
        }
        if rng.next() % 4 == 0 {
            let cut = (rng.next() as usize) % (f.len() + 1);
            f.truncate(cut);
        }
        let before = f.clone();
        let o = if i % 2 == 0 { opts() } else { lax() };
        if parse(&f, &o).is_ok() {
            parsed += 1;
        }
        assert_eq!(f, before);
    }
    assert!(parsed > 0, "some mutated frames should still parse");
}

#[test]
fn fully_random_bytes_never_panic() {
    let mut rng = XorShift(42);
    for _ in 0..100_000 {
        let len = (rng.next() % 200) as usize;
        let mut f: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        if len > 14 && rng.next() % 2 == 0 {
            f[12] = 0x08;
            f[13] = 0x00;
            f[14] = 0x45;
        }
        let _ = parse(&f, &lax());
    }
}
