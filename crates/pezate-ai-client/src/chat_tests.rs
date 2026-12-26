// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

//! Hand-made bodies, written from the public Chat Completions field names
//! only. No provider is called.

use serde_json::{json, Value};

use super::*;

fn code(r: Result<ChatAnswer, ModelError>) -> &'static str {
    r.expect_err("must be refused").code
}

fn answer(v: Value) -> Result<ChatAnswer, ModelError> {
    read_answer(v.to_string().as_bytes())
}

fn good() -> Value {
    json!({
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "created": 1,
        "model": "example-model-1",
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": "{\"schema\":\"procedure/v1\"}", "refusal": null},
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 1200, "completion_tokens": 340, "total_tokens": 1540}
    })
}

// ---- answer ----

#[test]
fn good_answer_is_read() {
    let a = answer(good()).unwrap();
    assert_eq!(a.text, "{\"schema\":\"procedure/v1\"}");
    assert_eq!(a.input_tokens, 1200);
    assert_eq!(a.output_tokens, 340);
    assert!(!a.usage_missing);
}

#[test]
fn content_is_passed_through_untouched() {
    let text = "  ```json\n{\"a\":\"\\u0000\"}\n```  \u{2028} \u{1f600} trailing\t";
    let mut v = good();
    v["choices"][0]["message"]["content"] = json!(text);
    assert_eq!(answer(v).unwrap().text, text);
    let mut v = good();
    v["choices"][0]["message"]["content"] = json!("");
    assert_eq!(answer(v).unwrap().text, "");
}

#[test]
fn unknown_fields_are_ignored() {
    let mut v = good();
    v["system_fingerprint"] = json!("fp");
    v["choices"][0]["logprobs"] = Value::Null;
    v["choices"][0]["message"]["annotations"] = json!([]);
    v["usage"]["prompt_tokens_details"] = json!({"cached_tokens": 0});
    assert_eq!(answer(v).unwrap().text, "{\"schema\":\"procedure/v1\"}");
}

#[test]
fn more_than_one_choice_is_refused_whatever_the_first_is() {
    let second = json!({"message": {"content": "second"}, "finish_reason": "stop"});
    for first in [
        good()["choices"][0].clone(),
        json!("broken"),
        Value::Null,
        json!({"message": null}),
        json!({"message": {"content": "x", "refusal": "no"}, "finish_reason": "length"}),
    ] {
        let mut v = good();
        v["choices"] = json!([first.clone(), second.clone()]);
        assert_eq!(code(answer(v)), AI_CHOICES_MANY, "{first}");
    }
}

#[test]
fn duplicate_keys_equal_after_unescaping_are_refused() {
    let good_text = good().to_string();
    for (from, to) in [
        ("\"usage\":", "\"usage\":null,\"us\\u0061ge\":"),
        ("\"choices\":", "\"ch\\u006fices\":[],\"choices\":"),
        (
            "\"finish_reason\":",
            "\"finish\\u005freason\":\"stop\",\"finish_reason\":",
        ),
        ("\"refusal\":", "\"refusal\":null,\"\\u0072efusal\":"),
    ] {
        assert!(good_text.contains(from), "{from}");
        let body = good_text.replacen(from, to, 1);
        assert_eq!(
            code(read_answer(body.as_bytes())),
            AI_RESPONSE_DUPLICATE_KEY,
            "{to}"
        );
    }
}

#[test]
fn missing_usage_reads_as_zero() {
    let mut v = good();
    v.as_object_mut().unwrap().remove("usage");
    let a = answer(v).unwrap();
    assert_eq!(
        (a.input_tokens, a.output_tokens, a.usage_missing),
        (0, 0, true)
    );

    let mut v = good();
    v["usage"] = Value::Null;
    assert!(answer(v).unwrap().usage_missing);

    let mut v = good();
    v["usage"] = json!({"prompt_tokens": 7});
    let a = answer(v).unwrap();
    assert_eq!(
        (a.input_tokens, a.output_tokens, a.usage_missing),
        (7, 0, true)
    );

    let mut v = good();
    v["usage"] = json!({"prompt_tokens": 0, "completion_tokens": 0});
    let a = answer(v).unwrap();
    assert_eq!(
        (a.input_tokens, a.output_tokens, a.usage_missing),
        (0, 0, false)
    );
}

#[test]
fn bad_usage_is_refused() {
    for bad in [
        json!([]),
        json!("10"),
        json!(5),
        json!({"prompt_tokens": -1, "completion_tokens": 1}),
        json!({"prompt_tokens": 1.5, "completion_tokens": 1}),
        json!({"prompt_tokens": 1, "completion_tokens": "2"}),
        json!({"prompt_tokens": 1, "completion_tokens": true}),
    ] {
        let mut v = good();
        v["usage"] = bad.clone();
        assert_eq!(code(answer(v)), AI_USAGE_BAD, "{bad}");
    }
    // The largest 64-bit count is read; one more is refused.
    let body = good()
        .to_string()
        .replace(
            "\"prompt_tokens\":1200",
            &format!("\"prompt_tokens\":{}", u64::MAX),
        )
        .replace(
            "\"completion_tokens\":340",
            &format!("\"completion_tokens\":{}", u64::MAX - 1),
        );
    let a = read_answer(body.as_bytes()).unwrap();
    assert_eq!((a.input_tokens, a.output_tokens), (u64::MAX, u64::MAX - 1));
    // Larger than 64 bits.
    let body = good().to_string().replace(
        "\"prompt_tokens\":1200",
        "\"prompt_tokens\":18446744073709551616",
    );
    assert!(body.contains("18446744073709551616"));
    assert_eq!(code(read_answer(body.as_bytes())), AI_USAGE_BAD);
}

#[test]
fn refusal_is_refused() {
    for r in [
        json!("I cannot help"),
        json!(" "),
        json!({}),
        json!([]),
        json!(false),
        json!(0),
    ] {
        let mut v = good();
        v["choices"][0]["message"]["refusal"] = r.clone();
        assert_eq!(code(answer(v)), AI_MODEL_REFUSED, "{r}");
    }
    // A refusal wins even with content and any finish_reason.
    let mut v = good();
    v["choices"][0]["message"]["refusal"] = json!("no");
    v["choices"][0]["finish_reason"] = json!("length");
    assert_eq!(code(answer(v)), AI_MODEL_REFUSED);
    // Null (in good()) and the empty string mean no refusal.
    assert!(answer(good()).is_ok());
    let mut v = good();
    v["choices"][0]["message"]["refusal"] = json!("");
    assert_eq!(answer(v).unwrap().text, "{\"schema\":\"procedure/v1\"}");
    // Absent is the same as null.
    let mut v = good();
    v["choices"][0]["message"]
        .as_object_mut()
        .unwrap()
        .remove("refusal");
    assert!(answer(v).is_ok());
}

#[test]
fn finish_reason_other_than_stop_is_refused() {
    let cases = [
        (json!("length"), AI_ANSWER_TRUNCATED),
        (json!("content_filter"), AI_FINISH_REASON),
        (json!("tool_calls"), AI_FINISH_REASON),
        (json!("function_call"), AI_FINISH_REASON),
        (json!("STOP"), AI_FINISH_REASON),
        (json!(""), AI_FINISH_REASON),
        (Value::Null, AI_FINISH_REASON_BAD),
        (json!(1), AI_FINISH_REASON_BAD),
        (json!(["stop"]), AI_FINISH_REASON_BAD),
    ];
    for (reason, want) in cases {
        let mut v = good();
        v["choices"][0]["finish_reason"] = reason.clone();
        assert_eq!(code(answer(v)), want, "{reason}");
    }
    let mut v = good();
    v["choices"][0]
        .as_object_mut()
        .unwrap()
        .remove("finish_reason");
    assert_eq!(code(answer(v)), AI_FINISH_REASON_BAD);
}

#[test]
fn content_shapes() {
    let mut v = good();
    v["choices"][0]["message"]["content"] = Value::Null;
    assert_eq!(code(answer(v)), AI_CONTENT_MISSING);
    let mut v = good();
    v["choices"][0]["message"]
        .as_object_mut()
        .unwrap()
        .remove("content");
    assert_eq!(code(answer(v)), AI_CONTENT_MISSING);
    for bad in [json!(1), json!(["x"]), json!({"type": "text"}), json!(true)] {
        let mut v = good();
        v["choices"][0]["message"]["content"] = bad.clone();
        assert_eq!(code(answer(v)), AI_CONTENT_BAD, "{bad}");
    }
}

#[test]
fn envelope_shapes() {
    for top in [json!([]), json!("x"), json!(1), Value::Null] {
        assert_eq!(code(answer(top)), AI_RESPONSE_NOT_OBJECT);
    }
    for choices in [None, Some(json!([])), Some(json!({})), Some(Value::Null)] {
        let mut v = good();
        match choices {
            None => {
                v.as_object_mut().unwrap().remove("choices");
            }
            Some(c) => v["choices"] = c,
        }
        assert_eq!(code(answer(v)), AI_CHOICES_MISSING);
    }
    for first in [json!("x"), json!([]), Value::Null] {
        let mut v = good();
        v["choices"][0] = first;
        assert_eq!(code(answer(v)), AI_CHOICE_BAD);
    }
    for message in [
        None,
        Some(Value::Null),
        Some(json!("text")),
        Some(json!([])),
    ] {
        let mut v = good();
        match message {
            None => {
                v["choices"][0].as_object_mut().unwrap().remove("message");
            }
            Some(m) => v["choices"][0]["message"] = m,
        }
        assert_eq!(code(answer(v)), AI_CHOICE_BAD);
    }
}

#[test]
fn syntax_and_strictness() {
    let good_text = good().to_string();
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (b"".to_vec(), AI_RESPONSE_NOT_JSON),
        (b"not json".to_vec(), AI_RESPONSE_NOT_JSON),
        (vec![b'{', 0xff, b'}'], AI_RESPONSE_NOT_JSON),
        (
            format!("{good_text}{good_text}").into_bytes(),
            AI_RESPONSE_NOT_JSON,
        ),
        (format!("{good_text} x").into_bytes(), AI_RESPONSE_NOT_JSON),
        (
            br#"{"choices":[],"choices":[]}"#.to_vec(),
            AI_RESPONSE_DUPLICATE_KEY,
        ),
        (
            good_text
                .replace(
                    "\"finish_reason\":\"stop\"",
                    "\"finish_reason\":\"stop\",\"finish_reason\":\"stop\"",
                )
                .into_bytes(),
            AI_RESPONSE_DUPLICATE_KEY,
        ),
    ];
    for (body, want) in cases {
        assert_eq!(code(read_answer(&body)), want);
    }
    // Whitespace around the one value is fine.
    assert!(read_answer(format!("\n {good_text} \n").as_bytes()).is_ok());
}

#[test]
fn depth_limit() {
    // The envelope itself is 4 deep (top, choices, choice, message).
    // Four more levels in an ignored field reach 8 and are accepted.
    let mut v = good();
    v["choices"][0]["message"]["extra"] = json!([[[[]]]]);
    assert!(answer(v).is_ok());
    let mut v = good();
    v["choices"][0]["message"]["extra"] = json!([[[[[]]]]]);
    assert_eq!(code(answer(v)), AI_RESPONSE_TOO_DEEP);
}

#[test]
fn size_limit() {
    let mut v = good();
    let base = v.to_string().len();
    v["pad"] = json!("");
    let overhead = v.to_string().len() - base;
    let fill = MAX_ANSWER_BODY - base - overhead;
    v["pad"] = json!("a".repeat(fill));
    let body = v.to_string();
    assert_eq!(body.len(), MAX_ANSWER_BODY);
    assert!(read_answer(body.as_bytes()).is_ok());
    let over = format!("{body} ");
    assert_eq!(code(read_answer(over.as_bytes())), AI_RESPONSE_TOO_LARGE);
}

#[test]
fn errors_never_carry_answer_text() {
    let marker = "HIDDEN-MARKER-41";
    let mut cases = Vec::new();
    let mut v = good();
    v["choices"][0]["message"]["refusal"] = json!(marker);
    cases.push(v.to_string());
    let mut v = good();
    v["choices"][0]["finish_reason"] = json!(marker);
    cases.push(v.to_string());
    let mut v = good();
    v["choices"][0]["message"]["content"] = json!([marker]);
    cases.push(v.to_string());
    let mut v = good();
    v["usage"]["prompt_tokens"] = json!(marker);
    cases.push(v.to_string());
    cases.push(format!("{{\"{marker}\":1,\"{marker}\":2}}"));
    cases.push(marker.to_string());
    for body in cases {
        let e = read_answer(body.as_bytes()).unwrap_err();
        assert!(!format!("{e} {e:?}").contains(marker));
        assert!(e.code.starts_with("ai_"));
        assert!(e.code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
    }
}
