use std::panic::{UnwindSafe, catch_unwind};
mod snapshot;

#[repr(C)]
pub struct BorrowedBuffer {
    version: u32,
    reserved: u32,
    data: *const u8,
    length: u64,
}

#[repr(u32)]
#[derive(Debug, PartialEq)]
enum Status {
    Valid = 0,
    Unsupported = 1,
    InvalidBuffer = 2,
    InvalidUtf8 = 3,
    LimitExceeded = 4,
    Internal = 5,
    InvalidStructure = 6,
}

fn guarded(operation: impl FnOnce() -> Status + UnwindSafe) -> Status {
    match catch_unwind(operation) {
        Ok(status) => status,
        Err(payload) => {
            std::mem::forget(payload);
            Status::Internal
        }
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn agent_validate_utf8(input: BorrowedBuffer) -> u32 {
    guarded(|| {
        if input.version != 1 || input.reserved != 0 {
            return Status::Unsupported;
        }
        if input.length > 1024 * 1024 {
            return Status::LimitExceeded;
        }
        if input.length == 0 {
            return Status::Valid;
        }
        if input.data.is_null()
            || (input.data as usize)
                .checked_add(input.length as usize)
                .is_none()
        {
            return Status::InvalidBuffer;
        }
        let bytes = unsafe { std::slice::from_raw_parts(input.data, input.length as usize) };
        if std::str::from_utf8(bytes).is_ok() {
            Status::Valid
        } else {
            Status::InvalidUtf8
        }
    }) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout() {
        assert_eq!(size_of::<BorrowedBuffer>(), 24);
        assert_eq!(align_of::<BorrowedBuffer>(), 8);
        assert_eq!(std::mem::offset_of!(BorrowedBuffer, data), 8);
        assert_eq!(std::mem::offset_of!(BorrowedBuffer, length), 16);
    }

    #[test]
    fn traps_panics() {
        assert_eq!(guarded(|| panic!()), Status::Internal);
    }

    #[test]
    fn validates_borrowed_bytes() {
        for (bytes, expected) in [
            (b"ok".as_slice(), Status::Valid),
            (&[0xff], Status::InvalidUtf8),
        ] {
            let buffer = BorrowedBuffer {
                version: 1,
                reserved: 0,
                data: bytes.as_ptr(),
                length: bytes.len() as u64,
            };
            assert_eq!(unsafe { agent_validate_utf8(buffer) }, expected as u32);
        }
    }
}
