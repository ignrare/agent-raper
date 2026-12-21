use super::{BorrowedBuffer, Status, guarded};

#[repr(C)]
#[derive(Clone, Copy)]
struct Layout {
    offsets: [u64; 6],
    stride: u64,
}

#[repr(C)]
#[derive(Default, Debug)]
struct Entry {
    owner: u64,
    name: u64,
    kind: u64,
    location: u64,
    is_static: u32,
    end: u32,
}

fn decode(bytes: &[u8], layout: Layout, base: u64, size: u64) -> Option<Entry> {
    let end = base.checked_add(size)?;
    if base < 65536
        || !base.is_multiple_of(4096)
        || end > 1 << 47
        || size == 0
        || layout.stride != bytes.len() as u64
        || !(48..=256).contains(&layout.stride)
        || !layout.stride.is_multiple_of(8)
    {
        return None;
    }
    let mut values = [0u64; 6];
    for (index, offset) in layout.offsets.iter().copied().enumerate() {
        if offset % 8 != 0 || layout.offsets[..index].contains(&offset) {
            return None;
        }
        let start = usize::try_from(offset).ok()?;
        let word = bytes.get(start..start.checked_add(8)?)?;
        values[index] = u64::from_le_bytes(word.try_into().ok()?);
    }
    let [owner, name, kind, flag, offset, address] = values;
    let flag = flag as u32;
    if owner == 0 && name == 0 && kind == 0 && flag == 0 && offset == 0 && address == 0 {
        return Some(Entry {
            end: 1,
            ..Entry::default()
        });
    }
    let inside = |pointer| (base..end).contains(&pointer);
    if !inside(owner) || !inside(name) || (kind != 0 && !inside(kind)) {
        return None;
    }
    let location = match flag {
        0 if address == 0 && offset < 1 << 30 => offset,
        1 if offset == 0 && inside(address) => address,
        _ => return None,
    };
    Some(Entry {
        owner,
        name,
        kind,
        location,
        is_static: flag,
        end: 0,
    })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn agent_decode_entry(
    input: BorrowedBuffer,
    layout: Layout,
    base: u64,
    size: u64,
    output: *mut Entry,
) -> u32 {
    guarded(|| {
        if input.version != 1 || input.reserved != 0 {
            return Status::Unsupported;
        }
        if input.length > 256 {
            return Status::LimitExceeded;
        }
        if input.data.is_null()
            || output.is_null()
            || !output.is_aligned()
            || (input.data as usize)
                .checked_add(input.length as usize)
                .is_none()
        {
            return Status::InvalidBuffer;
        }
        let bytes = unsafe { std::slice::from_raw_parts(input.data, input.length as usize) };
        let Some(entry) = decode(bytes, layout, base, size) else {
            return Status::InvalidStructure;
        };
        unsafe { output.write(entry) };
        Status::Valid
    }) as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    const LAYOUT: Layout = Layout {
        offsets: [0, 8, 16, 24, 32, 40],
        stride: 48,
    };
    const BASE: u64 = 0x10000;
    #[test]
    fn rejects_broken_layouts() {
        assert_eq!(size_of::<Entry>(), 40);
        assert_eq!(size_of::<Layout>(), 56);
        let mut bytes = [0u8; 48];
        assert_eq!(decode(&bytes, LAYOUT, BASE, 4096).unwrap().end, 1);
        bytes[..8].copy_from_slice(&BASE.to_le_bytes());
        assert!(decode(&bytes, LAYOUT, BASE, 4096).is_none());
        bytes[8..16].copy_from_slice(&(BASE + 1).to_le_bytes());
        assert!(decode(&bytes, LAYOUT, BASE, 4096).is_some());
        assert!(decode(&bytes, LAYOUT, BASE, u64::MAX).is_none());
        for n in 0..48 {
            assert!(decode(&bytes[..n], LAYOUT, BASE, 4096).is_none());
        }
        for value in [0, 3, 48, u64::MAX] {
            let mut layout = LAYOUT;
            layout.offsets[1] = value;
            assert!(decode(&bytes, layout, BASE, 4096).is_none());
        }
    }
    #[test]
    fn malformed_snapshots() {
        let mut seed = 47u64;
        let mut bytes = [0u8; 256];
        for iteration in 0..4096 {
            for byte in &mut bytes {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                *byte = (seed >> 32) as u8;
            }
            let len = if iteration % 2 == 0 {
                48
            } else {
                iteration % 257
            };
            let mut layout = LAYOUT;
            if iteration % 3 == 0 {
                layout.offsets[iteration % 6] = seed;
            }
            let mut output = Entry::default();
            let input = BorrowedBuffer {
                version: 1,
                reserved: 0,
                data: bytes.as_ptr(),
                length: len as u64,
            };
            let status = unsafe { agent_decode_entry(input, layout, BASE, 4096, &mut output) };
            assert_eq!(status, Status::InvalidStructure as u32);
        }
    }
}
