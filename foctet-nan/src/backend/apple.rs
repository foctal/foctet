use super::*;
type Command = extern "C" fn(u64, i32, u64, *const u8, i32);
pub(super) struct Host(Command);
impl Host {
    pub fn command(&self, key: u64, kind: i32, op: u64, bytes: &[u8]) -> Result<(), NanError> {
        (self.0)(key, kind, op, bytes.as_ptr(), bytes.len() as i32);
        Ok(())
    }
}
#[unsafe(no_mangle)]
extern "C" fn foctet_nan_install(command: Command) {
    install(Host(command))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn foctet_nan_event(key: u64, code: i32, op: u64, data: *const u8, len: i32) {
    if len < 0 || len as usize > BLOCK || (len != 0 && data.is_null()) {
        return event(key, -1, op, vec![]);
    }
    let bytes = if len == 0 {
        Vec::new()
    } else {
        // SAFETY: Swift lends a contiguous buffer for this callback only.
        unsafe { std::slice::from_raw_parts(data, len as usize) }.to_vec()
    };
    event(key, code, op, bytes)
}
