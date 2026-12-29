//! The reader against `serde_json`, which is another.

use serde_json::Value;

use super::*;

/// What was read, as `serde_json` has it. `None` for a number that it may have another
/// way.
fn value(json: &Json<'_>) -> Option<Value> {
    Some(match json {
        Json::Null => Value::Null,
        Json::Boolean(is) => (*is).into(),
        Json::Number(number) => (*number).into(),
        Json::OtherNumber => return None,
        Json::Text(text) => (**text).into(),
        Json::List(items) => items.iter().map(value).collect::<Option<Vec<_>>>()?.into(),
        Json::Object(fields) => {
            let fields = fields
                .iter()
                .map(|(name, json)| Some(((**name).to_owned(), value(json)?)));
            Value::Object(fields.collect::<Option<_>>()?)
        }
    })
}

#[test]
fn it_reads_what_another_reader_does_and_refuses_the_same() {
    for text in [
        "{}",
        " [ ] ",
        "\t{ \"a\" : [ 1 , -2 , true , false , null , \"\" ] ,\r\n \"b\" : { \"c\" : \"d\" } }\n",
        "0",
        "9223372036854775807",
        "-9223372036854775808",
        r#""a\"b\\c\/d\b\f\n\r\t\u0041\u00e9\u20AC\ud83d\ude00é€😀""#,
        r#""\\""#,
        r#"{"\u0041":"\\\"","a\nb":["\\"]}"#,
        // What is not JSON.
        "",
        " ",
        "{",
        "}",
        "[1,]",
        "[,1]",
        "[1 2]",
        "{\"a\"}",
        "{\"a\":}",
        "{\"a\":1,}",
        "{a:1}",
        "{1:1}",
        "{\"a\" 1}",
        "{} {}",
        "nul",
        "nulll",
        "True",
        "\u{feff}{}",
        "\"",
        "\"a",
        "\"a\\\"",
        "\"\n\"",
        "\"\\\n\"",
        r#""\x41""#,
        r#""\u004""#,
        r#""\u+041""#,
        r#""\u00é""#,
        r#""\ud83d""#,
        r#""\ud83dA""#,
        r#""\ud83d\u0041""#,
        r#""\ud83d\ud83d""#,
        r#""\ude00""#,
        "/**/{}",
        "'a'",
    ] {
        let other: Option<Value> = serde_json::from_str(text).ok();
        let read = read(text.as_bytes()).ok();
        let read = read.map(|json| value(&json).expect("no other number"));
        assert_eq!(read, other, "{text}");
    }
    assert!(read(b"\"\xff\"").is_err());
}

#[test]
fn a_number_is_whole_or_is_another() {
    for (text, number) in [("12", 12), ("-7", -7), ("0", 0), ("-0", 0)] {
        assert!(matches!(read(text.as_bytes()), Ok(Json::Number(read)) if read == number));
    }
    let others = [
        "1.0",
        "1e3",
        "1.5",
        "-",
        "007",
        "-01",
        "9223372036854775808",
        "1-1",
        "1+",
        "0x10",
    ];
    for text in others {
        let read = read(text.as_bytes());
        assert!(matches!(read, Ok(Json::OtherNumber) | Err(_)), "{text}");
    }
}

#[test]
fn it_goes_no_deeper_than_it_says() {
    let deep = |levels: usize| "[".repeat(levels) + &"]".repeat(levels);
    assert!(read(deep(DEEPEST).as_bytes()).is_ok());
    for levels in [DEEPEST + 1, 100_000] {
        let why = read(deep(levels).as_bytes()).err();
        assert_eq!(why, Some("the body nests too deep"));
    }
}

/// A text with no escape is the body itself, and one with them was given all its room
/// at once.
#[test]
fn a_text_is_copied_only_if_it_has_escapes() {
    let body = br#"["plain","a\u0041\n"]"#;
    let Ok(Json::List(items)) = read(body) else {
        panic!()
    };
    let [
        Json::Text(Text::AsItCame(plain)),
        Json::Text(Text::Read(read)),
    ] = &items[..]
    else {
        panic!()
    };
    assert!(body.as_ptr_range().contains(&plain.as_ptr()));
    assert_eq!(&***read, "aA\n");
    assert_eq!(read.capacity(), r"a\u0041\n".len());
}
