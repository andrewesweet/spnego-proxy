use proptest::prelude::*;
use verify_spike::framing::*;

const CL_TOKENS: &[&str] = &[
    "0",
    "1",
    "2",
    "5",
    "5,5",
    "5,7",
    "5, 7",
    "+5",
    "-1",
    " 5",
    "5 ",
    "0x5",
    "abc",
    "",
    "18446744073709551615",
    "18446744073709551616",
];

const TE_TOKENS: &[&str] = &[
    "chunked",
    "gzip, chunked",
    "gzip",
    "chunked, gzip",
    "chunked, chunked",
    "deflate, chunked",
    "",
    " chunked ",
    "Chunked",
    "identity",
];

fn lines(tokens: &'static [&'static str]) -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(tokens), 0..4)
        .prop_map(|v| v.join("\n"))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]
    #[test]
    fn p1_property_good(cl in lines(CL_TOKENS), te in lines(TE_TOKENS)) {
        let r = decide_encoded(&cl, &te, false);
        if let Err(e) = check_invariants(&cl, &te, r) {
            prop_assert!(false, "cl={:?} te={:?}: {}", cl, te, e);
        }
    }

    #[test]
    fn p1_property_bug(cl in lines(CL_TOKENS), te in lines(TE_TOKENS)) {
        if std::env::var("SPIKE_BUG").as_deref() != Ok("1") {
            return Ok(());
        }
        let r = decide_encoded(&cl, &te, true);
        if let Err(e) = check_invariants(&cl, &te, r) {
            prop_assert!(false, "cl={:?} te={:?}: {}", cl, te, e);
        }
    }
}

#[test]
fn p1_table_good() {
    let cases: &[(&str, &str, Framing)] = &[
        ("", "", Framing::None),
        ("5", "", Framing::Length(5)),
        ("5\n5", "", Framing::Length(5)),
        ("5,5", "", Framing::Length(5)),
        ("5, 5", "", Framing::Invalid),
        ("5\n7", "", Framing::Invalid),
        ("+5", "", Framing::Invalid),
        ("-1", "", Framing::Invalid),
        (" 5", "", Framing::Invalid),
        ("5 ", "", Framing::Invalid),
        ("18446744073709551616", "", Framing::Invalid),
        ("", "chunked", Framing::Chunked),
        ("", "gzip, chunked", Framing::Chunked),
        ("", "chunked, gzip", Framing::Invalid),
        ("", "chunked, chunked", Framing::Invalid),
        ("5", "chunked", Framing::Invalid),
    ];
    for (cl, te, want) in cases {
        assert_eq!(decide_encoded(cl, te, false), *want, "cl={cl:?} te={te:?}");
    }
}
