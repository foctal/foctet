#![no_main]
use foctet_discovery::{EndpointId, GuestCard, MAX_RECORD, Record};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_RECORD + 1 {
        return;
    }
    if let Ok(record) = Record::decode(data) {
        assert_eq!(record.encode().unwrap(), data);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(id) = text.parse::<EndpointId>() {
            assert_eq!(id.to_string(), text);
        }
        if let Ok(card) = GuestCard::import(text, [16; 16], [32; 16], 1_800_000_000) {
            assert_eq!(card.export().as_str(), text);
        }
    }
});
