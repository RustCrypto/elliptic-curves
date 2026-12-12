//! Test against the Wycheproof test vectors.

use serde::Deserialize;
use std::fs::File;
use x448::{PublicKey, x448, x448_unchecked};

/// Non-canonical encodings of low order points, fixed by #1947.
const IGNORED: [usize; 2] = [70, 71];

#[derive(Deserialize, Debug)]
struct TestFile {
    #[serde(rename(deserialize = "numberOfTests"))]
    number_of_tests: usize,
    #[serde(rename(deserialize = "testGroups"))]
    groups: Vec<TestGroup>,
}

#[derive(Deserialize, Debug)]
struct TestGroup {
    tests: Vec<Test>,
}

#[derive(Deserialize, Debug)]
struct Test {
    #[serde(rename(deserialize = "tcId"))]
    id: usize,
    flags: Vec<Flag>,
    #[serde(with = "hex::serde")]
    public: Vec<u8>,
    #[serde(with = "hex::serde")]
    private: Vec<u8>,
    #[serde(with = "hex::serde")]
    shared: Vec<u8>,
    result: ExpectedResult,
}

#[derive(Copy, Clone, Deserialize, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
enum ExpectedResult {
    Valid,
    Invalid,
    Acceptable,
}

#[derive(Copy, Clone, Deserialize, Debug, PartialEq)]
enum Flag {
    ZeroSharedSecret,
    #[serde(other)]
    Other,
}

fn load_tests() -> Vec<Test> {
    let path = "../thirdparty/wycheproof/testvectors_v1/x448_test.json";
    let data_file = File::open(path)
        .expect("failed to open data file (try running `git submodule update --init`)");
    let file: TestFile = serde_json::from_reader(data_file).expect("invalid test JSON");

    let tests: Vec<Test> = file.groups.into_iter().flat_map(|g| g.tests).collect();
    assert_eq!(tests.len(), file.number_of_tests);
    tests
}

fn assert_agrees(test: &Test) {
    let private = <[u8; 56]>::try_from(test.private.as_slice()).unwrap();
    let Ok(public) = <[u8; 56]>::try_from(test.public.as_slice()) else {
        assert_eq!(test.result, ExpectedResult::Invalid, "tcId {}", test.id);
        assert!(
            PublicKey::from_bytes(&test.public).is_none(),
            "tcId {}",
            test.id
        );
        return;
    };
    assert_ne!(test.result, ExpectedResult::Invalid, "tcId {}", test.id);
    assert_eq!(
        x448_unchecked(private, public).as_slice(),
        test.shared,
        "tcId {}",
        test.id
    );

    let expected =
        (!test.flags.contains(&Flag::ZeroSharedSecret)).then_some(test.shared.as_slice());
    let checked = x448(private, public);
    assert_eq!(
        checked.as_ref().map(<[u8; 56]>::as_slice),
        expected,
        "tcId {}",
        test.id
    );
}

#[test]
fn x448_shared_secret() {
    for test in load_tests() {
        if !IGNORED.contains(&test.id) {
            assert_agrees(&test);
        }
    }
}

#[test]
#[ignore = "fixed by #1947"]
fn x448_shared_secret_of_non_canonical_low_order_point() {
    for test in load_tests() {
        if IGNORED.contains(&test.id) {
            assert_agrees(&test);
        }
    }
}
