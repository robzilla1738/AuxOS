//! Canonical fixed-width encoding for signed update metadata and checksummed update state.

use crate::{
    ComponentDescriptor, KeyRecord, KeyState, MAX_COMPONENTS, MAX_KEYRING_KEYS, MAX_STATE_BYTES,
    METADATA_BYTES, METADATA_FORMAT_VERSION, METADATA_MAGIC, ReleaseMetadata, STATE_MAGIC,
    STATE_SCHEMA_VERSION, SchemaCheckpoint, SlotRecord, SlotStatus, UpdateError, UpdateState,
    validate_metadata_structural, validate_state,
};
use auxos_boot_handoff::sha256::Sha256;

struct Writer<'a> {
    out: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    fn new(out: &'a mut [u8]) -> Self {
        Self { out, pos: 0 }
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), UpdateError> {
        let end = self
            .pos
            .checked_add(bytes.len())
            .ok_or(UpdateError::BufferTooSmall)?;
        if end > self.out.len() {
            return Err(UpdateError::BufferTooSmall);
        }
        self.out[self.pos..end].copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }

    fn write_u8(&mut self, value: u8) -> Result<(), UpdateError> {
        self.write(&[value])
    }

    fn write_u16(&mut self, value: u16) -> Result<(), UpdateError> {
        self.write(&value.to_le_bytes())
    }

    fn write_u32(&mut self, value: u32) -> Result<(), UpdateError> {
        self.write(&value.to_le_bytes())
    }

    fn write_u64(&mut self, value: u64) -> Result<(), UpdateError> {
        self.write(&value.to_le_bytes())
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read(&mut self, len: usize) -> Result<&'a [u8], UpdateError> {
        let end = self.pos.checked_add(len).ok_or(UpdateError::CorruptState)?;
        if end > self.data.len() {
            return Err(UpdateError::CorruptState);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, UpdateError> {
        Ok(self.read(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, UpdateError> {
        let bytes = self.read(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, UpdateError> {
        let bytes = self.read(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, UpdateError> {
        let bytes = self.read(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn read_array32(&mut self) -> Result<[u8; 32], UpdateError> {
        let bytes = self.read(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
}

pub(crate) fn encode_metadata(
    metadata: &ReleaseMetadata,
) -> Result<[u8; METADATA_BYTES], UpdateError> {
    validate_metadata_structural(metadata)?;
    let mut out = [0u8; METADATA_BYTES];
    {
        let mut writer = Writer::new(&mut out);
        writer.write(&METADATA_MAGIC)?;
        writer.write_u32(METADATA_FORMAT_VERSION)?;
        writer.write_u64(metadata.version)?;
        writer.write_u64(metadata.metadata_serial)?;
        writer.write_u64(metadata.issued_at)?;
        writer.write_u64(metadata.expires_at)?;
        writer.write_u32(metadata.key_id)?;
        writer.write_u32(metadata.boot_abi)?;
        writer.write_u32(metadata.schema_version)?;
        writer.write_u32(metadata.min_schema)?;
        writer.write_u32(metadata.max_schema)?;
        writer.write_u32(u32::from(metadata.component_count))?;
        let count = usize::from(metadata.component_count);
        let mut index = 0usize;
        while index < MAX_COMPONENTS {
            if index < count {
                let component = metadata.components[index];
                writer.write_u16(component.id)?;
                writer.write_u64(component.version)?;
                writer.write_u32(component.length)?;
                writer.write(&component.sha256)?;
            } else {
                writer.write(&[0u8; 46])?;
            }
            index += 1;
        }
    }
    Ok(out)
}

fn decode_metadata(bytes: &[u8]) -> Result<ReleaseMetadata, UpdateError> {
    if bytes.len() != METADATA_BYTES {
        return Err(UpdateError::CorruptState);
    }
    let mut reader = Reader::new(bytes);
    if reader.read(8)? != METADATA_MAGIC {
        return Err(UpdateError::CorruptState);
    }
    if reader.read_u32()? != METADATA_FORMAT_VERSION {
        return Err(UpdateError::UnsupportedMetadataFormat);
    }
    let version = reader.read_u64()?;
    let metadata_serial = reader.read_u64()?;
    let issued_at = reader.read_u64()?;
    let expires_at = reader.read_u64()?;
    let key_id = reader.read_u32()?;
    let boot_abi = reader.read_u32()?;
    let schema_version = reader.read_u32()?;
    let min_schema = reader.read_u32()?;
    let max_schema = reader.read_u32()?;
    let count = reader.read_u32()?;
    if count > MAX_COMPONENTS as u32 {
        return Err(UpdateError::CorruptState);
    }
    let mut components = [ComponentDescriptor::empty(); MAX_COMPONENTS];
    let mut index = 0usize;
    while index < MAX_COMPONENTS {
        let id = reader.read_u16()?;
        let component_version = reader.read_u64()?;
        let length = reader.read_u32()?;
        let sha256 = reader.read_array32()?;
        components[index] = ComponentDescriptor {
            id,
            version: component_version,
            length,
            sha256,
        };
        index += 1;
    }
    if reader.remaining() != 0 {
        return Err(UpdateError::CorruptState);
    }
    let metadata = ReleaseMetadata {
        version,
        metadata_serial,
        issued_at,
        expires_at,
        key_id,
        boot_abi,
        schema_version,
        min_schema,
        max_schema,
        component_count: count as u8,
        components,
    };
    validate_metadata_structural(&metadata).map_err(|_| UpdateError::CorruptState)?;
    Ok(metadata)
}

pub(crate) fn encode_state(state: &UpdateState, out: &mut [u8]) -> Result<usize, UpdateError> {
    if out.len() < 16 + 32 {
        return Err(UpdateError::BufferTooSmall);
    }
    let mut writer = Writer::new(&mut out[16..]);
    writer.write_u64(state.highest_activated_version)?;
    writer.write_u64(state.highest_metadata_serial)?;
    writer.write_u64(state.highest_slot_generation)?;
    writer.write_u32(state.checkpoint.schema_version)?;
    writer.write_u64(state.checkpoint.serial)?;
    writer.write_u8(state.key_count)?;

    let key_count = usize::from(state.key_count);
    let mut key_index = 0usize;
    while key_index < MAX_KEYRING_KEYS {
        if key_index < key_count {
            let key = state.keys[key_index];
            writer.write_u32(key.id)?;
            writer.write_u8(match key.state {
                KeyState::Active => 0,
                KeyState::Retired => 1,
                KeyState::Revoked => 2,
            })?;
            writer.write_u64(key.valid_from)?;
            writer.write_u64(key.valid_until)?;
            writer.write(&key.key)?;
        } else {
            writer.write(&[0u8; 53])?;
        }
        key_index += 1;
    }

    let mut slot_index = 0usize;
    while slot_index < 2 {
        let slot = state.slots[slot_index];
        writer.write_u8(match slot.status {
            SlotStatus::Empty => 0,
            SlotStatus::Staged => 1,
            SlotStatus::Active => 2,
            SlotStatus::Previous => 3,
        })?;
        if slot.status == SlotStatus::Empty {
            writer.write(&[0u8; 216])?;
        } else {
            writer.write_u64(slot.generation)?;
            writer.write_u64(slot.staged_at)?;
            writer.write_u64(slot.activated_at)?;
            let metadata_bytes = encode_metadata(&slot.metadata)?;
            writer.write(&metadata_bytes)?;
            writer.write(&slot.signature)?;
        }
        slot_index += 1;
    }

    let payload_len = writer.pos;
    let total = 16usize
        .checked_add(payload_len)
        .and_then(|value| value.checked_add(32))
        .ok_or(UpdateError::BufferTooSmall)?;
    if total > MAX_STATE_BYTES || total > out.len() {
        return Err(UpdateError::BufferTooSmall);
    }
    out[..8].copy_from_slice(&STATE_MAGIC);
    out[8..12].copy_from_slice(&STATE_SCHEMA_VERSION.to_le_bytes());
    let payload_len_u32 = u32::try_from(payload_len).map_err(|_| UpdateError::BufferTooSmall)?;
    out[12..16].copy_from_slice(&payload_len_u32.to_le_bytes());
    let checksum = Sha256::digest(&out[..16 + payload_len]);
    out[16 + payload_len..16 + payload_len + 32].copy_from_slice(&checksum);
    Ok(total)
}

pub(crate) fn decode_state(data: &[u8]) -> Result<UpdateState, UpdateError> {
    if data.len() < 16 + 32 {
        return Err(UpdateError::CorruptState);
    }
    if data[..8] != STATE_MAGIC {
        return Err(UpdateError::CorruptState);
    }
    let schema = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    if schema != STATE_SCHEMA_VERSION {
        return Err(UpdateError::UnsupportedStateSchema);
    }
    let payload_len = u32::from_le_bytes([data[12], data[13], data[14], data[15]]) as usize;
    let checksum_start = 16usize
        .checked_add(payload_len)
        .ok_or(UpdateError::CorruptState)?;
    let total = checksum_start
        .checked_add(32)
        .ok_or(UpdateError::CorruptState)?;
    if total != data.len() || total > MAX_STATE_BYTES {
        return Err(UpdateError::CorruptState);
    }
    let expected = Sha256::digest(&data[..checksum_start]);
    if expected != data[checksum_start..checksum_start + 32] {
        return Err(UpdateError::CorruptState);
    }
    let mut reader = Reader::new(&data[16..checksum_start]);
    let highest_activated_version = reader.read_u64()?;
    let highest_metadata_serial = reader.read_u64()?;
    let highest_slot_generation = reader.read_u64()?;
    let checkpoint_schema = reader.read_u32()?;
    let checkpoint_serial = reader.read_u64()?;
    let key_count = reader.read_u8()?;
    if key_count == 0 || usize::from(key_count) > MAX_KEYRING_KEYS {
        return Err(UpdateError::CorruptState);
    }
    let mut keys = [KeyRecord::empty(); MAX_KEYRING_KEYS];
    let mut key_index = 0usize;
    while key_index < MAX_KEYRING_KEYS {
        let id = reader.read_u32()?;
        let state_byte = reader.read_u8()?;
        let valid_from = reader.read_u64()?;
        let valid_until = reader.read_u64()?;
        let key = reader.read_array32()?;
        if key_index < usize::from(key_count) {
            let key_state = match state_byte {
                0 => KeyState::Active,
                1 => KeyState::Retired,
                2 => KeyState::Revoked,
                _ => return Err(UpdateError::CorruptState),
            };
            keys[key_index] = KeyRecord {
                id,
                state: key_state,
                valid_from,
                valid_until,
                key,
            };
        } else if id != 0
            || state_byte != 0
            || valid_from != 0
            || valid_until != 0
            || key != [0u8; 32]
        {
            return Err(UpdateError::CorruptState);
        }
        key_index += 1;
    }

    let mut slots = [SlotRecord::empty(); 2];
    let mut slot_index = 0usize;
    while slot_index < 2 {
        let status_byte = reader.read_u8()?;
        let status = match status_byte {
            0 => SlotStatus::Empty,
            1 => SlotStatus::Staged,
            2 => SlotStatus::Active,
            3 => SlotStatus::Previous,
            _ => return Err(UpdateError::CorruptState),
        };
        let generation = reader.read_u64()?;
        let staged_at = reader.read_u64()?;
        let activated_at = reader.read_u64()?;
        let metadata_bytes = reader.read(METADATA_BYTES)?;
        let signature = reader.read_array32()?;
        if status == SlotStatus::Empty {
            let mut all_zero =
                generation == 0 && staged_at == 0 && activated_at == 0 && signature == [0u8; 32];
            let mut index = 0usize;
            while index < METADATA_BYTES {
                if metadata_bytes[index] != 0 {
                    all_zero = false;
                }
                index += 1;
            }
            if !all_zero {
                return Err(UpdateError::CorruptState);
            }
            slots[slot_index] = SlotRecord::empty();
        } else {
            let metadata = decode_metadata(metadata_bytes)?;
            slots[slot_index] = SlotRecord {
                status,
                generation,
                staged_at,
                activated_at,
                metadata,
                signature,
            };
        }
        slot_index += 1;
    }
    if reader.remaining() != 0 {
        return Err(UpdateError::CorruptState);
    }
    let state = UpdateState {
        slots,
        keys,
        key_count,
        highest_activated_version,
        highest_metadata_serial,
        highest_slot_generation,
        checkpoint: SchemaCheckpoint {
            schema_version: checkpoint_schema,
            serial: checkpoint_serial,
        },
    };
    validate_state(&state)?;
    Ok(state)
}
