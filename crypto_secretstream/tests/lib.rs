#![cfg(all(feature = "rand_core", feature = "std"))]

use crypto_secretstream::*;
use rand_core::OsRng;

const PLAINTEXT: &[u8] = b"personal privacy is paramount";
const ASSOCIATED_DATA: &[u8] = b"beware of giving it away";

#[test]
#[cfg(feature = "heapless")]
fn two_pushstreams_dont_generate_same_ciphertext() {
    use aead::arrayvec::ArrayVec;
    use rand_core::TryRngCore;

    let key = Key::generate(OsRng.unwrap_err());

    let (_, mut first_stream) = PushStream::init(OsRng.unwrap_err(), &key);
    let (_, mut second_stream) = PushStream::init(OsRng.unwrap_err(), &key);

    let mut first_ciphertext = ArrayVec::<u8, 256>::try_from(PLAINTEXT).expect("create first vec");
    first_stream
        .push(&mut first_ciphertext, ASSOCIATED_DATA, Tag::Message)
        .expect("push in first stream");

    let mut second_ciphertext =
        ArrayVec::<u8, 256>::try_from(PLAINTEXT).expect("create second vec");
    second_stream
        .push(&mut second_ciphertext, ASSOCIATED_DATA, Tag::Message)
        .expect("push in second stream");

    assert_ne!(first_ciphertext, second_ciphertext);
}

#[test]
#[cfg(feature = "alloc")]
fn pushstream_doesnt_generate_same_ciphertext_for_same_plaintext() {
    use rand_core::TryRngCore;

    let key = Key::generate(OsRng.unwrap_err());

    let (_, mut stream) = PushStream::init(OsRng.unwrap_err(), &key);

    let mut first_ciphertext = Vec::from(PLAINTEXT);
    stream
        .push(&mut first_ciphertext, ASSOCIATED_DATA, Tag::Message)
        .expect("first push");

    let mut second_ciphertext = Vec::from(PLAINTEXT);
    stream
        .push(&mut second_ciphertext, ASSOCIATED_DATA, Tag::Message)
        .expect("second push");

    assert_ne!(first_ciphertext, second_ciphertext);
}

#[test]
#[cfg(feature = "alloc")]
fn pushed_can_be_pulled() {
    use rand_core::TryRngCore;

    let key = Key::generate(OsRng.unwrap_err());

    let (header, mut push_stream) = PushStream::init(rand_core::OsRng.unwrap_err(), &key);
    let mut pull_stream = PullStream::init(header, &key);

    let mut message = Vec::from(PLAINTEXT);
    push_stream
        .push(&mut message, ASSOCIATED_DATA, Tag::Message)
        .expect("push in stream");
    let tag = pull_stream
        .pull(&mut message, ASSOCIATED_DATA)
        .expect("pull in stream");

    assert_eq!(Tag::Message, tag);
    assert_eq!(PLAINTEXT, message);
}
