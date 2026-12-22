//! The peer wire format is a compatibility contract: tags never change meaning, and what an older
//! or newer peer might send is refused cleanly, never mistaken for something else.
use gv_edge::live::{PipeMsg, Signed};

#[test]
fn message_tags_keep_their_meaning() {
    assert_eq!(PipeMsg::AnchorReq.encode().unwrap(), vec![12]);
    assert_eq!(PipeMsg::Anchor(None).encode().unwrap(), vec![13]);
    assert!(matches!(PipeMsg::decode(&[12]), Ok(PipeMsg::AnchorReq)));
    assert!(matches!(PipeMsg::decode(&[13]), Ok(PipeMsg::Anchor(None))));
    let proposal = PipeMsg::CloseProposal {
        epoch_start: 40,
        attempt: 2,
    };
    let bytes = proposal.encode().unwrap();
    assert_eq!(bytes, [&[16u8][..], &40u64.to_le_bytes(), &[2]].concat());
    assert!(matches!(
        PipeMsg::decode(&bytes),
        Ok(PipeMsg::CloseProposal {
            epoch_start: 40,
            attempt: 2
        })
    ));
    // A promise: epoch start, attempt, then 0 for "signed nothing".
    let promise = [&[17u8][..], &40u64.to_le_bytes(), &[2, 0]].concat();
    let ack = PipeMsg::decode(&promise).unwrap();
    assert!(matches!(
        &ack,
        PipeMsg::CloseAck(a)
            if a.epoch_start == 40 && a.attempt == 2 && matches!(a.signed, Signed::Nothing)
    ));
    assert_eq!(ack.encode().unwrap(), promise);
    let trailing = [&promise[..], &[0]].concat();
    assert!(
        PipeMsg::decode(&trailing).is_err(),
        "no body after a promise"
    );
}

#[test]
fn unknown_empty_and_truncated_messages_are_refused_without_panicking() {
    assert!(PipeMsg::decode(&[]).is_err());
    assert!(PipeMsg::decode(&[0]).is_err());
    for newer in [18u8, 99, 255] {
        assert!(
            PipeMsg::decode(&[newer, 1, 2, 3]).is_err(),
            "tag {newer} is from a protocol this build does not speak"
        );
    }
    for tag in 1..=17u8 {
        let _ = PipeMsg::decode(&[tag]);
        let _ = PipeMsg::decode(&[tag, 0xff, 0xff, 0xff, 0xff, 0xff]);
    }
}
