use std::{
    net::{Ipv6Addr, SocketAddrV6},
    time::{Duration, Instant},
};

use bytes::BytesMut;
use qorynth_proto::{
    AcceptBody, Candidate, CandidateKind, CandidateScope, ClientMsg, ConnectBody, FrameError,
    NodeId, NonceCache, NonceError, PeerRecordBody, ProtocolConfig, RecordSigner, RejectReason,
    RingSigner, Role, ServerMsg, SignatureError, SyncMsg, decode_frame, encode_frame, sign_accept,
    sign_connect, sign_record, verify_accept, verify_connect, verify_record,
};

fn record_body(signer: &dyn RecordSigner) -> PeerRecordBody {
    let node_id = NodeId::from_spki(signer.spki_der());
    PeerRecordBody {
        node_id,
        role: Role::Node,
        seq: 1,
        candidates: vec![Candidate {
            kind: CandidateKind::Host,
            scope: CandidateScope::LinkLocal,
            addr: SocketAddrV6::new("fe80::1".parse::<Ipv6Addr>().unwrap(), 4000, 2, 3).into(),
            priority: 300,
            observed_by: Some(node_id),
        }],
        ttl_secs: 60,
        tombstone: false,
    }
}

#[test]
fn signed_messages_round_trip() {
    let sender = RingSigner::generate().unwrap();
    let receiver = RingSigner::generate().unwrap();
    let body = record_body(&sender);
    let record = sign_record(&body, &sender).unwrap();
    assert_eq!(verify_record(&record).unwrap(), body);
    let signed_again = sign_record(&body, &sender).unwrap();
    assert_eq!(record.body_hash(), signed_again.body_hash());
    assert_eq!(record.body, signed_again.body);

    let connect = ConnectBody {
        from: body.node_id,
        to: NodeId::from_spki(receiver.spki_der()),
        nonce: [7; 16],
        seq: 49,
        candidates: body.candidates,
    };
    let mut signed = sign_connect(&connect, &sender).unwrap();
    assert_eq!(signed.expires_secs, 0);
    signed.expires_secs = 30;
    assert_eq!(verify_connect(&signed).unwrap(), connect);
    let accept = AcceptBody {
        from: connect.to,
        to: connect.from,
        in_reply_to: connect.nonce,
        candidates: Vec::new(),
    };
    let signed = sign_accept(&accept, &receiver).unwrap();
    assert_eq!(verify_accept(&signed).unwrap(), accept);
}

#[test]
fn one_bit_tampering_is_rejected() {
    let signer = RingSigner::generate().unwrap();
    let body = record_body(&signer);
    let original = sign_record(&body, &signer).unwrap();

    let mut changed = original.clone();
    changed.body[32] ^= 1;
    assert!(matches!(
        verify_record(&changed),
        Err(SignatureError::InvalidSignature)
    ));

    let mut changed = original.clone();
    changed.spki[5] ^= 1;
    assert!(matches!(
        verify_record(&changed),
        Err(SignatureError::InvalidSpki)
    ));

    let mut changed = original;
    *changed.signature.last_mut().unwrap() ^= 1;
    assert!(matches!(
        verify_record(&changed),
        Err(SignatureError::InvalidSignature)
    ));
}

#[test]
fn a_valid_signature_cannot_claim_another_node_id() {
    let signer = RingSigner::generate().unwrap();
    let other = RingSigner::generate().unwrap();
    let mut body = record_body(&signer);
    let mut signed = sign_record(&body, &signer).unwrap();
    body.node_id = NodeId::from_spki(other.spki_der());
    assert!(matches!(
        sign_record(&body, &signer),
        Err(SignatureError::IdentityMismatch)
    ));

    signed.body = postcard::to_allocvec(&body).unwrap();
    signed.signature = signer
        .sign(&[b"qorynth/peer-record/v1\0", signed.body.as_slice()].concat())
        .unwrap();
    assert!(matches!(
        verify_record(&signed),
        Err(SignatureError::IdentityMismatch)
    ));
}

#[test]
fn verification_uses_received_bytes_before_decoding() {
    let signer = RingSigner::generate().unwrap();
    let body = record_body(&signer);
    let mut signed = sign_record(&body, &signer).unwrap();
    // The sequence follows the 32-byte ID and 1-byte role. This represents
    // the same sequence using a non-minimal postcard varint.
    signed.body.splice(33..34, [0x81, 0]);
    assert_eq!(
        postcard::from_bytes::<PeerRecordBody>(&signed.body).unwrap(),
        body
    );
    assert!(matches!(
        verify_record(&signed),
        Err(SignatureError::InvalidSignature)
    ));

    signed.signature = signer
        .sign(&[b"qorynth/peer-record/v1\0", signed.body.as_slice()].concat())
        .unwrap();
    assert_eq!(verify_record(&signed).unwrap(), body);

    signed.body.push(0);
    signed.signature = signer
        .sign(&[b"qorynth/peer-record/v1\0", signed.body.as_slice()].concat())
        .unwrap();
    assert!(matches!(
        verify_record(&signed),
        Err(SignatureError::Postcard(_))
    ));
}

#[test]
fn signatures_are_domain_separated() {
    let signer = RingSigner::generate().unwrap();
    let body = record_body(&signer);
    let mut record = sign_record(&body, &signer).unwrap();
    let mut connect = sign_connect(
        &ConnectBody {
            from: body.node_id,
            to: body.node_id,
            nonce: [0; 16],
            seq: 0,
            candidates: Vec::new(),
        },
        &signer,
    )
    .unwrap();
    let mut accept = sign_accept(
        &AcceptBody {
            from: body.node_id,
            to: body.node_id,
            in_reply_to: [0; 16],
            candidates: Vec::new(),
        },
        &signer,
    )
    .unwrap();

    for (domain, check) in [
        (b"qorynth/peer-record/v1\0".as_slice(), 0),
        (b"qorynth/connect/v1\0".as_slice(), 1),
        (b"qorynth/accept/v1\0".as_slice(), 2),
        (b"qorynth/peer-record/v2\0".as_slice(), 3),
    ] {
        if check != 0 {
            record.signature = signer.sign(&[domain, &record.body].concat()).unwrap();
            assert!(matches!(
                verify_record(&record),
                Err(SignatureError::InvalidSignature)
            ));
        }
        if check != 1 {
            connect.signature = signer.sign(&[domain, &connect.body].concat()).unwrap();
            assert!(matches!(
                verify_connect(&connect),
                Err(SignatureError::InvalidSignature)
            ));
        }
        if check != 2 {
            accept.signature = signer.sign(&[domain, &accept.body].concat()).unwrap();
            assert!(matches!(
                verify_accept(&accept),
                Err(SignatureError::InvalidSignature)
            ));
        }
    }
}

#[test]
fn nonce_cache_rejects_duplicates_and_expired_deadlines() {
    let mut cache = NonceCache::default();
    let sender = NodeId::from_bytes([1; 32]);
    let other = NodeId::from_bytes([2; 32]);
    let nonce = [9; 16];
    let now = Instant::now();
    let expiry = now + Duration::from_secs(30);
    let later = expiry + Duration::from_secs(30);
    assert_eq!(cache.check_and_insert(sender, nonce, now, expiry), Ok(()));
    assert_eq!(cache.check_and_insert(other, nonce, now, expiry), Ok(()));
    assert_eq!(
        cache.check_and_insert(sender, nonce, now, later),
        Err(NonceError::Duplicate)
    );
    assert_eq!(
        cache.check_and_insert(sender, nonce, expiry, expiry),
        Err(NonceError::Expired)
    );
    assert_eq!(cache.check_and_insert(sender, nonce, expiry, later), Ok(()));
}

#[test]
fn framing_handles_fragmentation_multiple_messages_and_limits() {
    let sender = RingSigner::generate().unwrap();
    let body = record_body(&sender);
    let signed = sign_record(&body, &sender).unwrap();
    let messages = [
        ClientMsg::Register(signed.clone()),
        ClientMsg::Lookup(body.node_id),
    ];
    let first = encode_frame(&messages[0], 1024).unwrap();
    let second = encode_frame(&messages[1], 1024).unwrap();
    assert_eq!(
        u32::from_be_bytes(first[..4].try_into().unwrap()) as usize,
        first.len() - 4
    );
    let mut buf = BytesMut::from(&first[..2]);
    assert_eq!(decode_frame::<ClientMsg>(&mut buf, 1024).unwrap(), None);
    buf.extend_from_slice(&first[2..5]);
    assert_eq!(decode_frame::<ClientMsg>(&mut buf, 1024).unwrap(), None);
    buf.extend_from_slice(&first[5..]);
    buf.extend_from_slice(&second);
    for message in messages {
        assert_eq!(decode_frame(&mut buf, 1024).unwrap(), Some(message));
    }
    assert!(buf.is_empty());

    let response = ServerMsg::Record(Some(signed.clone()));
    let frame = encode_frame(&response, 1024).unwrap();
    buf.extend_from_slice(&frame);
    assert_eq!(decode_frame(&mut buf, 1024).unwrap(), Some(response));

    let sync = SyncMsg::Digest(vec![(body.node_id, body.seq, signed.body_hash())]);
    let frame = encode_frame(&sync, 1024).unwrap();
    buf.extend_from_slice(&frame);
    assert_eq!(decode_frame(&mut buf, 1024).unwrap(), Some(sync));

    assert!(matches!(
        encode_frame(&ClientMsg::Observe, 0),
        Err(FrameError::TooLarge { .. })
    ));
    buf.extend_from_slice(&1025u32.to_be_bytes());
    assert!(matches!(
        decode_frame::<ClientMsg>(&mut buf, 1024),
        Err(FrameError::TooLarge { .. })
    ));
    assert_eq!(&buf[..], &1025u32.to_be_bytes());
    let mut bad = BytesMut::from(&[0, 0, 0, 2, 4, 0][..]);
    assert!(matches!(
        decode_frame::<ClientMsg>(&mut bad, 1024),
        Err(FrameError::Postcard(_))
    ));
    assert_eq!(&bad[..], &[0, 0, 0, 2, 4, 0]);
}

#[test]
fn identity_role_and_defaults_are_stable() {
    let a = NodeId::from_bytes([1; 32]);
    let b = NodeId::from_bytes([2; 32]);
    assert_eq!(a.to_string(), "01".repeat(32));
    assert!(a < b);
    for (role, tag) in [(Role::Node, 0), (Role::Seal, 1), (Role::Signal, 2)] {
        assert_eq!(postcard::to_allocvec(&role).unwrap(), [tag]);
    }

    let config = ProtocolConfig::default();
    assert_eq!(config.keep_alive, Duration::from_secs(7));
    assert_eq!(config.idle_timeout, Duration::from_secs(25));
    assert_eq!(config.heartbeat_interval, Duration::from_secs(20));
    assert_eq!(config.record_ttl, Duration::from_secs(60));
    assert_eq!(config.probe_interval, Duration::from_millis(150));
    assert_eq!(config.probe_timeout, Duration::from_secs(7));
    assert_eq!(config.connect_ttl, Duration::from_secs(30));
    assert_eq!(config.max_seq_jump, 100_000);
}

#[test]
fn client_msg_variant_indexes_are_stable_and_subscribe_is_last() {
    assert_eq!(
        &encode_frame(&ClientMsg::Observe, 16).unwrap()[..],
        &[0, 0, 0, 1, 4]
    );
    assert_eq!(
        &encode_frame(&ClientMsg::Subscribe, 16).unwrap()[..],
        &[0, 0, 0, 1, 5]
    );
}

#[test]
fn rejected_message_and_reason_variant_indexes_are_stable() {
    let reasons = [
        (RejectReason::RateLimited, 0),
        (RejectReason::Unauthorized, 1),
        (RejectReason::IdentityMismatch, 2),
        (RejectReason::Stale, 3),
        (RejectReason::InvalidSignature, 4),
        (RejectReason::NotSubscribed, 5),
        (RejectReason::QueueFull, 6),
        (RejectReason::Unsupported, 7),
    ];
    for (reason, index) in reasons {
        let msg = ServerMsg::Rejected(reason);
        let bytes = encode_frame(&msg, 16).unwrap();
        assert_eq!(&bytes[..], &[0, 0, 0, 2, 4, index]);
        assert_eq!(
            decode_frame::<ServerMsg>(&mut BytesMut::from(&bytes[..]), 16).unwrap(),
            Some(msg)
        );
    }
}

#[test]
fn server_and_sync_message_variant_indexes_are_stable() {
    let sender = RingSigner::generate().unwrap();
    let id = NodeId::from_spki(sender.spki_der());
    let signed = sign_record(&record_body(&sender), &sender).unwrap();
    let connect = sign_connect(
        &qorynth_proto::ConnectBody {
            from: id,
            to: NodeId::from_bytes([9; 32]),
            nonce: [1; 16],
            seq: 1,
            candidates: Vec::new(),
        },
        &sender,
    )
    .unwrap();
    let accept = sign_accept(
        &qorynth_proto::AcceptBody {
            from: id,
            to: NodeId::from_bytes([9; 32]),
            in_reply_to: [1; 16],
            candidates: Vec::new(),
        },
        &sender,
    )
    .unwrap();
    let server_messages = [
        (ServerMsg::Registered, 0),
        (ServerMsg::Record(Some(signed.clone())), 1),
        (ServerMsg::Observed("127.0.0.1:5000".parse().unwrap()), 2),
        (ServerMsg::Acknowledged, 3),
        (ServerMsg::IncomingConnect(connect.clone()), 5),
        (ServerMsg::IncomingAccept(accept.clone()), 6),
    ];
    for (message, index) in server_messages {
        let bytes = postcard::to_allocvec(&message).unwrap();
        assert_eq!(bytes[0], index, "{message:?}");
        assert_eq!(postcard::from_bytes::<ServerMsg>(&bytes).unwrap(), message);
    }
    let messages = [
        (SyncMsg::Digest(Vec::new()), 0u8),
        (SyncMsg::Records(vec![signed]), 1),
        (SyncMsg::Want(vec![id]), 2),
        (SyncMsg::ForwardConnect(connect), 3),
        (SyncMsg::ForwardAccept(accept), 4),
    ];
    for (message, index) in messages {
        let bytes = postcard::to_allocvec(&message).unwrap();
        assert_eq!(bytes[0], index, "{message:?}");
        assert_eq!(postcard::from_bytes::<SyncMsg>(&bytes).unwrap(), message);
    }
}
