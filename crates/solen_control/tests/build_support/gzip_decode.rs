// Minimal gzip decoder (stored + fixed Huffman) used to round-trip build-time assets in tests.
struct BitReader<'a> {
    data: &'a [u8],
    position: usize,
    bit: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8], position: usize) -> Self {
        Self {
            data,
            position,
            bit: 0,
        }
    }

    fn read_bit(&mut self) -> Result<u32, String> {
        let byte = self
            .data
            .get(self.position)
            .copied()
            .ok_or_else(|| "unexpected end of deflate stream".to_owned())?;
        let value = u32::from((byte >> self.bit) & 1);
        self.bit = self.bit.saturating_add(1);
        if self.bit == 8 {
            self.bit = 0;
            self.position = self.position.saturating_add(1);
        }
        Ok(value)
    }

    fn read_bits(&mut self, count: u32) -> Result<u32, String> {
        let mut value = 0u32;
        for index in 0..count {
            let bit = self.read_bit()?;
            value |= bit << index;
        }
        Ok(value)
    }

    fn align_to_byte(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.position = self.position.saturating_add(1);
        }
    }

    fn read_byte(&mut self) -> Result<u8, String> {
        let byte = self
            .data
            .get(self.position)
            .copied()
            .ok_or_else(|| "unexpected end of stored block".to_owned())?;
        self.position = self.position.saturating_add(1);
        Ok(byte)
    }

    fn read_u16_le(&mut self) -> Result<u16, String> {
        let low = u16::from(self.read_byte()?);
        let high = u16::from(self.read_byte()?);
        Ok(low | (high << 8))
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn decode_fixed_symbol(reader: &mut BitReader<'_>) -> Result<u16, String> {
    let mut code = 0u32;
    for length in 1..=9u32 {
        code = (code << 1) | reader.read_bit()?;
        match length {
            7 if code <= 0x17 => {
                return u16::try_from(code.saturating_add(256)).map_err(|_err| "symbol".to_owned());
            }
            8 if (0x30..=0xBF).contains(&code) => {
                return u16::try_from(code.saturating_sub(0x30)).map_err(|_err| "literal".to_owned());
            }
            8 if (0xC0..=0xC7).contains(&code) => {
                return u16::try_from(code.saturating_sub(0xC0).saturating_add(280))
                    .map_err(|_err| "symbol".to_owned());
            }
            9 if (0x190..=0x1FF).contains(&code) => {
                return u16::try_from(code.saturating_sub(0x190).saturating_add(144))
                    .map_err(|_err| "literal".to_owned());
            }
            _ => {}
        }
    }
    Err("invalid fixed Huffman symbol".to_owned())
}

fn decode_fixed_block(reader: &mut BitReader<'_>, out: &mut Vec<u8>) -> Result<(), String> {
    loop {
        let symbol = decode_fixed_symbol(reader)?;
        match symbol {
            0..=255 => out.push(u8::try_from(symbol).unwrap_or(0)),
            256 => return Ok(()),
            257..=285 => {
                let index = usize::from(symbol.saturating_sub(257));
                let base = LENGTH_BASE
                    .get(index)
                    .copied()
                    .ok_or_else(|| "invalid length code".to_owned())?;
                let extra = LENGTH_EXTRA.get(index).copied().unwrap_or(0);
                let extra_value = reader.read_bits(extra)?;
                let length = usize::try_from(
                    u32::from(base).saturating_add(extra_value),
                )
                .map_err(|_err| "length".to_owned())?;
                let mut distance_code = 0u32;
                for _ in 0..5 {
                    distance_code = (distance_code << 1) | reader.read_bit()?;
                }
                let distance_index = usize::try_from(distance_code)
                    .map_err(|_err| "distance".to_owned())?;
                let distance_base = DISTANCE_BASE
                    .get(distance_index)
                    .copied()
                    .ok_or_else(|| "invalid distance code".to_owned())?;
                let distance_extra = DISTANCE_EXTRA.get(distance_index).copied().unwrap_or(0);
                let distance_extra_value = reader.read_bits(distance_extra)?;
                let distance = usize::try_from(
                    u32::from(distance_base).saturating_add(distance_extra_value),
                )
                .map_err(|_err| "distance".to_owned())?;
                if distance == 0 || distance > out.len() {
                    return Err("distance beyond window".to_owned());
                }
                for _ in 0..length {
                    let source = out
                        .len()
                        .checked_sub(distance)
                        .and_then(|index| out.get(index).copied())
                        .ok_or_else(|| "invalid back-reference".to_owned())?;
                    out.push(source);
                }
            }
            _ => return Err("invalid length symbol".to_owned()),
        }
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (position, slot) in table.iter_mut().enumerate() {
        let mut value = u32::try_from(position).unwrap_or(0);
        for _ in 0..8 {
            value = if value & 1 == 0 {
                value >> 1
            } else {
                0xEDB8_8320 ^ (value >> 1)
            };
        }
        *slot = value;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        let index = usize::from(u8::try_from((crc ^ u32::from(byte)) & 0xFF).unwrap_or(0));
        let entry = table.get(index).copied().unwrap_or(0);
        crc = entry ^ (crc >> 8);
    }
    !crc
}

/// Decodes a single-member gzip stream produced by the build-time encoder.
pub fn decode_gzip(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 18 {
        return Err("gzip stream too short".to_owned());
    }
    let magic = data.get(0..2).unwrap_or_default();
    let method = data.get(2).copied().unwrap_or(0);
    let flags = data.get(3).copied().unwrap_or(0);
    if magic != [0x1F, 0x8B] || method != 8 || flags != 0 {
        return Err("unexpected gzip header".to_owned());
    }
    let mut reader = BitReader::new(data, 10);
    let mut out = Vec::new();
    loop {
        let is_final = reader.read_bit()?;
        let block_type = reader.read_bits(2)?;
        match block_type {
            0 => {
                reader.align_to_byte();
                let len = reader.read_u16_le()?;
                let nlen = reader.read_u16_le()?;
                if nlen != !len {
                    return Err("stored block length mismatch".to_owned());
                }
                for _ in 0..len {
                    out.push(reader.read_byte()?);
                }
            }
            1 => decode_fixed_block(&mut reader, &mut out)?,
            _ => return Err("unsupported deflate block type".to_owned()),
        }
        if is_final == 1 {
            break;
        }
    }
    reader.align_to_byte();
    let trailer_start = reader.position;
    let crc = data
        .get(trailer_start..trailer_start.saturating_add(4))
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| "missing gzip crc".to_owned())?;
    let size = data
        .get(trailer_start.saturating_add(4)..trailer_start.saturating_add(8))
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| "missing gzip size".to_owned())?;
    if trailer_start.saturating_add(8) != data.len() {
        return Err("trailing bytes after gzip stream".to_owned());
    }
    if crc != crc32(&out) {
        return Err("gzip crc mismatch".to_owned());
    }
    if size != u32::try_from(out.len()).unwrap_or(u32::MAX) {
        return Err("gzip size mismatch".to_owned());
    }
    Ok(out)
}
