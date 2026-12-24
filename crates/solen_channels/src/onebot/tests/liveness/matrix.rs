use serde_json::{Value, json};

pub(super) fn r3() -> [Value; 3] {
    [
        json!({"post_type":"message","message_type":"private","self_id":10001,"user_id":10002,"message_id":1}),
        json!({"post_type":"message","message_type":"private","self_id":10001,"user_id":"  ","message_id":1,"message":"test"}),
        json!({"post_type":"message","message_type":"group","self_id":10001,"user_id":10002,"group_id":"  ","message_id":1,"message":"test"}),
    ]
}

fn invalid_fields(out: &mut Vec<Value>, base: &Value, keys: &[&str], invalid: &[Value]) {
    for key in keys {
        let mut frame = base.clone();
        let removed = frame.as_object_mut().expect("object").remove(*key);
        assert!(removed.is_some());
        out.push(frame);
        for value in invalid {
            let mut frame = base.clone();
            frame
                .as_object_mut()
                .expect("object")
                .insert((*key).to_owned(), value.clone());
            out.push(frame);
        }
    }
}

pub(super) fn malformed() -> Vec<Value> {
    let mut out = Vec::from(r3());
    let invalid = [
        json!(null),
        json!(false),
        json!([]),
        json!({}),
        json!(""),
        json!("  "),
        json!("invalid"),
        json!(0),
        json!(-1),
        json!(1.5),
    ];
    let group = json!({"post_type":"message","message_type":"group","sub_type":"normal","self_id":10001,"user_id":10002,"group_id":10003,"message_id":1,"message":"test"});
    let private = json!({"post_type":"message","message_type":"private","self_id":10001,"user_id":10002,"message_id":1,"raw_message":"test"});
    let notice = json!({"post_type":"notice","notice_type":"group_increase","sub_type":"invite","self_id":10001,"group_id":10003,"user_id":10002,"operator_id":10004});
    let request = json!({"post_type":"request","request_type":"group","sub_type":"add","self_id":10001,"group_id":10003,"user_id":10002,"flag":"flag"});
    let lifecycle = json!({"post_type":"meta_event","meta_event_type":"lifecycle","self_id":10001,"sub_type":"connect"});
    let heartbeat = super::heartbeat(&json!({"online":true}));
    for frame in [&group, &private, &notice, &request, &lifecycle, &heartbeat] {
        invalid_fields(&mut out, frame, &["post_type", "self_id"], &invalid);
    }
    for frame in [&group, &private] {
        invalid_fields(&mut out, frame, &["user_id", "message_type"], &invalid);
        invalid_fields(
            &mut out,
            frame,
            &["message_id"],
            &[
                json!(0),
                json!(false),
                json!(1.5),
                json!(null),
                json!(" "),
                json!([]),
                json!({}),
            ],
        );
    }
    invalid_fields(&mut out, &group, &["group_id"], &invalid);
    invalid_fields(
        &mut out,
        &notice,
        &[
            "notice_type",
            "sub_type",
            "user_id",
            "group_id",
            "operator_id",
        ],
        &invalid,
    );
    invalid_fields(
        &mut out,
        &request,
        &["request_type", "sub_type", "user_id", "group_id"],
        &invalid,
    );
    invalid_fields(
        &mut out,
        &request,
        &["flag"],
        &[json!(" "), json!(null), json!(false), json!([])],
    );
    invalid_fields(
        &mut out,
        &heartbeat,
        &["meta_event_type", "status", "interval"],
        &invalid,
    );
    invalid_fields(
        &mut out,
        &lifecycle,
        &["meta_event_type", "sub_type"],
        &invalid,
    );
    invalid_messages(&mut out, &group, &private);
    for status in [
        json!({"online":"false","good":true}),
        json!({"online":[],"good":true}),
        json!({"online":true,"good":null}),
    ] {
        out.push(super::heartbeat(&status));
    }
    out
}

fn invalid_messages(out: &mut Vec<Value>, group: &Value, private: &Value) {
    let bodies = [
        json!(null),
        json!(false),
        json!([]),
        json!({}),
        json!(""),
        json!("  "),
        json!(0),
        json!(-1),
        json!(1.5),
        json!("[CQ:at,qq=0]"),
        json!("[CQ:reply,id=]"),
        json!("[CQ:image]"),
    ];
    invalid_fields(out, group, &["message"], &bodies);
    invalid_fields(out, private, &["raw_message"], &bodies);
    for fields in [
        json!({"message":null,"raw_message":"fallback"}),
        json!({"message":"  ","raw_message":"fallback"}),
        json!({"message":[{"type":"text","data":{"text":" "}}]}),
        json!({"message":[{"type":"text","data":{"text":"ok"}},{"type":"at","data":{"qq":[]}}]}),
        json!({"message":[{"type":"reply","data":{"id":" "}}]}),
        json!({"message":[{"type":"image","data":{}}]}),
        json!({"message":[[{"type":"text","data":{"text":"test"}}]]}),
        json!({"user_id":" 10001"}),
        json!({"group_id":"10001 "}),
        json!({"message_id":"1.5"}),
        json!({"sub_type":"friend"}),
        json!({"sub_type":null}),
        json!({"time":0}),
        json!({"font":[]}),
        json!({"sender":{"user_id":10003}}),
        json!({"sender":{"age":-1}}),
        json!({"sender":{"role":false}}),
        json!({"anonymous":[]}),
        json!({"sub_type":"anonymous","anonymous":null}),
    ] {
        let mut frame = group.clone();
        frame
            .as_object_mut()
            .expect("object")
            .extend(fields.as_object().expect("object").clone());
        out.push(frame);
    }
}

#[test]
fn valid_variants_are_not_dropped() {
    use crate::onebot::protocol::{OneBotFrame, parse_onebot_frame};
    for frame in [
        json!({"post_type":"message","message_type":"private","sub_type":"friend","self_id":"10001","user_id":"10002","message_id":-1,"raw_message":"[CQ:at,qq=all]"}),
        json!({"post_type":"message","message_type":"group","self_id":10001,"user_id":10002,"group_id":"10003","message_id":"1","message":[{"type":"reply","data":{"id":-1}}]}),
    ] {
        assert!(matches!(
            parse_onebot_frame(&frame.to_string()),
            OneBotFrame::Message(_)
        ));
    }
    for mut fields in [
        json!({"post_type":"request","request_type":"friend","flag":"flag","comment":""}),
        json!({"post_type":"request","request_type":"group","flag":"flag","group_id":10003,"sub_type":"invite"}),
        json!({"post_type":"notice","notice_type":"friend_add"}),
        json!({"post_type":"notice","notice_type":"friend_recall","message_id":-1}),
        json!({"post_type":"notice","notice_type":"group_upload","group_id":10003,"file":{"name":"sample","id":"test","busid":0,"size":0}}),
        json!({"post_type":"notice","notice_type":"group_recall","group_id":10003,"message_id":-1,"operator_id":10004}),
        json!({"post_type":"notice","notice_type":"group_admin","group_id":10003,"sub_type":"set"}),
        json!({"post_type":"notice","notice_type":"group_decrease","group_id":10003,"sub_type":"leave","operator_id":10002}),
        json!({"post_type":"notice","notice_type":"group_ban","group_id":10003,"sub_type":"lift_ban","operator_id":10004,"duration":0}),
        // Private poke extension only. Standard group poke carries group_id.
        json!({"post_type":"notice","notice_type":"notify","sub_type":"poke","target_id":10001}),
    ] {
        let obj = fields.as_object_mut().expect("object");
        obj.insert("self_id".into(), json!(10001));
        obj.insert("user_id".into(), json!(10002));
        assert_eq!(
            parse_onebot_frame(&fields.to_string()),
            OneBotFrame::NonMessage,
            "{fields}"
        );
    }
}
